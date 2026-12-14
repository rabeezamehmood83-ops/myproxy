"""
The mitmproxy addon — the heart of the proxy.

Hooks used:
  request            — scope, match&replace, optional intercept (URL regex gated)
  response           — match&replace, optional response intercept, save, scan, discover
  error              — failed flows are recorded too (status 0 + reason)
  websocket_message  — WebSocket frames are captured into `ws_messages`; when WS
                       intercept is armed the hook is an ASYNC coroutine that
                       parks the frame on an asyncio.Event until the console
                       forwards, edits or drops it (mitmproxy awaits hooks, so
                       the frame is genuinely held — other traffic keeps
                       flowing because we share one event loop)
  tls_clienthello    — per-host TLS passthrough (certificate-pinning workflows)

Additions and corrections over the original prototype:
  * Held RESPONSES are now persisted after forwarding.
  * Response/request bodies are stored DECODED (readable gzip/brotli pages).
  * Intercept can be narrowed with a URL regex instead of all-or-nothing.
  * Match & Replace rules (session-handling lite) applied to in-scope traffic.
  * Failed (DNS/TLS/timeout) flows show up in History with the error.
  * Every connected UI queue is bounded — a stalled client can't leak memory.
"""
import asyncio
import json

from mitmproxy import http, tls

from . import db, discover, scope, scanner, tlsfp

MAX_QUEUED_EVENTS = 500
# A held WS frame stalls that WebSocket conversation. If the console never
# answers (laptop closed, tab closed), auto-forward after this many seconds so
# a forgotten hold can't freeze an app silently.
WS_HOLD_TIMEOUT = 300


def strip_alt_svc(response) -> bool:
    """remove `alt-svc` (and the RFC 8470
    `alt-used`) from a proxied response. Returns True when a header was
    stripped. The proxy speaks TCP only — it cannot honor an h3 upgrade,
    so every alt-svc it forwards is an instruction to LEAVE the perimeter
    (the client dials UDP/443 directly and is never seen again). mitmproxy
    only rewrites these headers in ReverseMode; in regular proxy mode the
    advertisement passed verbatim (measured live: cloudflare + google h3
    delivered through the proxy). Split into a function for testability."""
    if response is None:
        return False
    stripped = False
    for h in ("alt-svc", "alt-used"):
        try:
            if h in response.headers:
                response.headers.pop(h)
                stripped = True
        except Exception:
            pass
    return stripped


class MyProxyCore:
    def __init__(self):
        self.intercept_on = False
        self.intercept_responses = False
        self.pending: dict[str, http.HTTPFlow] = {}
        # WebSocket interception: hold_id -> {flow, msg, event, action, text}
        self.ws_intercept_on = False
        self.ws_intercept_dirs = ["c2s", "s2c"]   # which directions to hold
        self.pending_ws: dict[str, dict] = {}
        self.listeners: set = set()
        # match & replace rules: [{enabled, target, match, replace}]
        self.mnr_rules: list[dict] = []
        # TLS passthrough host regexes (matched on SNI)
        self.tls_passthrough: list = []
        # "trust any upstream cert" host regexes (opt-in, OFF by default).
        # For a matching upstream, myproxy still MITMs the connection but does
        # not verify the server's certificate — so a lab with a self-signed
        # cert can be intercepted. Never on unless the user adds a host.
        self.tls_insecure: list = []
        # JA4 client fingerprints keyed by client-connection id (bounded)
        self.client_ja4: dict[str, str] = {}
        self.client_ja4_seen: dict[str, dict] = {}   # ja4 → {sni, count, ts}

    # ------------------------------------------------------------ lifecycle
    def load_state(self):
        """Restore persisted settings (scope is handled in scope.load_persisted)."""
        self.intercept_on = db.get_setting("intercept_on") == "1"
        self.intercept_responses = db.get_setting("intercept_responses") == "1"
        self.ws_intercept_on = db.get_setting("ws_intercept_on") == "1"
        try:
            dirs = json.loads(db.get_setting("ws_intercept_dirs", '["c2s","s2c"]'))
            if isinstance(dirs, list) and dirs:
                self.ws_intercept_dirs = [d for d in dirs if d in ("c2s", "s2c")]
        except json.JSONDecodeError:
            pass
        try:
            self.mnr_rules = json.loads(db.get_setting("mnr_rules", "[]"))
        except json.JSONDecodeError:
            self.mnr_rules = []
        self.compile_passthrough(db.get_setting("tls_passthrough", "[]"))
        self.compile_insecure(db.get_setting("tls_insecure", "[]"))
        # (ws_intercept_* restored above, before the mnr try-block)

    def compile_passthrough(self, raw_json: str):
        import re
        try:
            patterns = json.loads(raw_json)
        except json.JSONDecodeError:
            patterns = []
        self.tls_passthrough = []
        for p in patterns:
            try:
                self.tls_passthrough.append(re.compile(p, re.I))
            except re.error:
                continue

    def compile_insecure(self, raw_json: str):
        """Compile the 'trust any upstream cert' host regexes."""
        import re
        try:
            patterns = json.loads(raw_json)
        except json.JSONDecodeError:
            patterns = []
        self.tls_insecure = []
        for p in patterns:
            try:
                self.tls_insecure.append(re.compile(p, re.I))
            except re.error:
                continue

    # -------------------------------------------------------- mitmproxy hooks
    def tls_clienthello(self, data: tls.ClientHelloData):
        sni = data.client_hello.sni or ""
        # fingerprint EVERY ClientHello (JA4) — who is talking to us
        try:
            fp = tlsfp.ja4_of_client_hello(data.client_hello)
            # mitmproxy >= 7 exposes the client as data.context.client; the old
            # data.client_conn attribute no longer exists, so this line raised
            # on EVERY handshake and the bare except below hid it — JA4 was
            # never recorded and the console's "certificate" setup step never
            # ticked (field finding 2026-11-18). Support both shapes.
            conn = (getattr(getattr(data, "context", None), "client", None)
                    or getattr(data, "client_conn", None))
            cid = getattr(conn, "id", None)
            if cid and fp:
                if len(self.client_ja4) > 5000:
                    self.client_ja4.clear()          # bounded, cheap reset
                self.client_ja4[cid] = fp
                seen = self.client_ja4_seen.setdefault(
                    fp, {"sni": sni, "count": 0, "ts": 0.0})
                seen["count"] += 1
                import time as _t
                seen["ts"] = _t.time()
        except Exception:
            pass                                     # fingerprinting never breaks proxying
        if any(p.search(sni) for p in self.tls_passthrough):
            data.ignore_connection = True  # forward encrypted bytes unmodified

    def tls_start_server(self, tls_start):
        """per-host 'trust any upstream certificate'.

        myproxy (via mitmproxy's TlsConfig) verifies the upstream server's
        cert by default and 502s a self-signed one — correct for the open
        internet, but it blocks intercepting a local lab that uses a
        self-signed cert. This addon runs AFTER TlsConfig, so TlsConfig has
        already built ``tls_start.ssl_conn`` with VERIFY_PEER. For a host the
        user has explicitly opted in, we rebuild that connection with
        VERIFY_NONE using mitmproxy's own context helper (same arguments as
        TlsConfig, verification turned off). OFF unless a host is listed; any
        failure falls through to the secure default rather than breaking TLS.
        """
        if not self.tls_insecure or tls_start.ssl_conn is None:
            return
        try:
            server = tls_start.conn
            host = ""
            if getattr(server, "address", None):
                host = server.address[0] or ""
            if not host:
                host = getattr(server, "sni", "") or ""
            if not any(p.search(host) for p in self.tls_insecure):
                return
            # TlsConfig already built a fully-configured connection (SNI,
            # ciphers, ALPN, connect state). We keep all of that and only flip
            # verification off on its context — the minimal, robust change.
            from OpenSSL import SSL
            # Set verify on the Connection itself: OpenSSL copies the context's
            # verify mode into the SSL object at creation, so changing the
            # context after TlsConfig built the connection would not take.
            tls_start.ssl_conn.set_verify(SSL.VERIFY_NONE)
            # visible confirmation the rule fired (helps diagnose a mis-typed
            # host regex — "I added it but it still 502s") without needing the
            # ledger open
            try:
                import logging as _lg
                _lg.getLogger("myproxy").info(
                    "insecure upstream: not verifying server cert for %s", host)
            except Exception:
                pass
            # A trust downgrade is a firewall decision — it belongs in the ledger.
            try:
                from . import vault as _vault
                _vault.record("insecure_upstream", {"host": host.lower()})
            except Exception:
                pass
        except Exception:
            return      # never break proxying; fall back to the secure default

    def request(self, flow: http.HTTPFlow):
        # agent firewall FIRST — a request carrying a session grant is
        # evaluated before anything else. Allowed → cookies injected, header
        # stripped, request continues. Denied → 403 served HERE, the target
        # never sees it. Either way the decision lands in the vault.
        from . import grants as _grants
        if flow.request.headers.get(_grants.GRANT_HEADER):
            if _grants.enforce_on_flow(flow, self):
                return                          # blocked — response already set
        #  TELOS: intent contracts. Scope-independent, like the grant
        # firewall — signed authority is enforced before any scope gate can
        # shield it. Missing/undeclared intent under a require_intent
        # contract → 403 here, the target never sees it; a declared intent
        # is signed into the vault and the header never reaches upstream.
        from . import telos as _telos
        if _telos.enforce_request(flow, self):
            return                              # blocked — response already set
        # MCP-aware agent firewall — a JSON body that parses as a
        # tool call (MCP tools/call, Anthropic tool_use, OpenAI tool_calls,
        # simple {"tool": ...}) is evaluated against the capability manifest;
        # a deny under `enforce` mode is answered HERE as a JSON-RPC error.
        # Every decision becomes a signed `agent_action` receipt.
        try:
            from . import mcp as _mcp
            if _mcp.enforce_request(flow, self):
                return                          # blocked — receipt already signed
        except Exception:
            pass                                # the firewall must never break traffic
        # request-direction alt-svc/alt-used strip — a client that
        # already learned an h3 endpoint advertises it back on every request.
        try:
            from . import quic as _quic
            _quic.strip_request_headers(flow.request)
        except Exception:
            pass
        if not scope.in_scope(flow.request.pretty_url):
            return
        self._apply_mnr(flow, direction="request")
        if self.intercept_on and self._should_intercept(flow.request.pretty_url):
            flow.intercept()
            self.pending[flow.id] = flow
            self.broadcast({"type": "intercepted", "id": flow.id})

    #  field correct (2026-11-18): live streams were held until they ENDED.
    # mitmproxy buffers every body by default, so a Server-Sent-Events reply
    # (claude.ai / ChatGPT token streams, live dashboards) reached the browser
    # all at once when the server closed it — measured: first event after
    # 5.02 s through the proxy vs 0.05 s direct. Stream those content types
    # through as they arrive, keep a bounded copy for History, and NEVER
    # stream past anything that must see the whole body first.
    STREAM_TYPES = ("text/event-stream", "application/x-ndjson",
                    "application/stream+json", "multipart/x-mixed-replace")
    STREAM_KEEP = 2 * 1024 * 1024        # bytes kept for History per stream

    def _must_buffer(self, flow: http.HTTPFlow) -> bool:
        """True when a firewall, fuse, intercept or rewrite needs the full
        response before the client may see a byte of it."""
        if flow.metadata.get("mpx_grant_token"):
            return True                  # byte/harm fuses withhold mid-flight
        url = flow.request.pretty_url
        try:
            from . import telos as _telos
            if _telos.match_contracts(url, None):
                return True              # instruction firewall scans bodies
        except Exception:
            return True                  # unsure → fail closed (buffer)
        if (self.intercept_on and self.intercept_responses
                and scope.in_scope(url) and self._should_intercept(url)):
            return True                  # operator wants to edit responses
        if any(r.get("enabled", True) and r.get("target") == "response_body"
               for r in (self.mnr_rules or [])):
            return True                  # match & replace rewrites bodies
        return False

    def responseheaders(self, flow: http.HTTPFlow):
        try:
            ct = (flow.response.headers.get("content-type") or "").lower()
            if not any(t in ct for t in self.STREAM_TYPES):
                return
            if self._must_buffer(flow):
                return
            keep = bytearray()
            cap = self.STREAM_KEEP
            #  (F3+F4): the tap no longer forwards blind. A per-flow
            # StreamScanner reassembles a sliding window across chunks —
            # drip-fragmented payloads below per-chunk granularity are
            # scanned AS ASSEMBLED — in monitor mode it signs evidence
            # (vault `stream_hit`), in enforce mode the stream is mangled:
            # a final `event: myproxy-blocked` frame (SSE) or JSON line
            # (ndjson) is injected and later chunks are dropped. Already-
            # delivered bytes cannot be recalled; the evidence says so.
            from . import streamscan as _ss
            if _ss.mode() != "off":
                scanner = _ss.for_flow(flow.id, is_sse="event-stream" in ct)

                def tap(chunk: bytes) -> bytes:
                    if len(keep) < cap:
                        keep.extend(chunk[: cap - len(keep)])
                    try:
                        hits = scanner.feed(chunk)
                        if hits and not scanner.blocked:
                            scanner.trip()
                            _ss.note_broadcast(self, hits,
                                               _ss.mode() == "enforce")
                        out = scanner.transform(chunk)
                        if out is not chunk and out != chunk:
                            return out          # block frame / dropped tail
                    except Exception:
                        pass                    # scanning must not break streaming
                    return chunk                # forwarded immediately

                flow.metadata["mpx_stream_scan"] = True
            else:
                def tap(chunk: bytes) -> bytes:
                    if len(keep) < cap:
                        keep.extend(chunk[: cap - len(keep)])
                    return chunk                # forwarded unchanged, immediately

            flow.metadata["mpx_stream_keep"] = keep
            flow.response.stream = tap
        except Exception:
            pass                         # streaming is an optimisation only

    def response(self, flow: http.HTTPFlow):
        # a streamed body already reached the client; give History the copy
        keep = flow.metadata.pop("mpx_stream_keep", None)
        if keep is not None and flow.response is not None:
            try:
                flow.response.raw_content = bytes(keep)
                flow.metadata["mpx_streamed"] = True
                #  (F3+F4): release the per-flow stream scanner
                from . import streamscan as _ss
                _ss.release(flow.id)
            except Exception:
                pass
        # strip alt-svc BEFORE anything else. In
        # regular proxy mode mitmproxy leaves alt-svc untouched (its
        # updater only runs in ReverseMode), so a proxied response taught
        # the client the origin's QUIC endpoint — the browser then dials
        # UDP/443 DIRECTLY and the perimeter never sees a byte (measured
        # live: cloudflare and google h3 advertisements delivered
        # verbatim; the proxy has no UDP listener at all). The proxy
        # cannot honor h3, so advertising it is always a lie here.
        # Runs before the scope gate: the firewall is scope-independent.
        try:
            if strip_alt_svc(flow.response):
                # a strip is a firewall decision — it belongs in the ledger
                from . import vault as _vault
                _vault.record("alt_svc_stripped", {
                    "host": (flow.request.host or "").lower()})
        except Exception:
            pass                      # the firewall must never break traffic
        # pay the grant's byte budget with the
        # REAL response size. Nothing called grants.spend before — the exfil
        # cap was dead code (1.2 MB pulled through a 2 KB budget in the live
        # attack). Must run before the scope gate: the firewall is
        # independent of scope.
        try:
            tok = flow.metadata.get("mpx_grant_token")
        except Exception:
            tok = None
        if tok and flow.response is not None:
            try:
                from . import grants as _grants
                from . import vault as _vault
                body = flow.response.raw_content or b""
                state = _grants.spend(tok, len(body), body)
                # the fuse now trips
                # MID-FLIGHT. The response hook runs before the client
                # receives the body — a response that pushed the grant
                # over its byte budget is REPLACED here, so a thief with a
                # borrowed session receives nothing exfil-sized (:
                # the full 150 KB reached the agent through a 2 KB budget).
                if state and state.get("over"):
                    flow.response = http.Response.make(
                        403,
                        json.dumps({"blocked_by": "myproxy agent firewall",
                                    "reason": "byte budget exhausted — "
                                              "response withheld (exfil "
                                              "fuse)"}).encode(),
                        {"content-type": "application/json"})
                    self.broadcast({"type": "grant_fuse",
                                    "bytes_out": state["bytes_out"],
                                    "budget_kb": state["budget_kb"]})
                    _vault.record("grant_fuse_tripped", {
                        "bytes_out": state["bytes_out"],
                        "budget_kb": state["budget_kb"]})
                #  harm metering: the SECOND fuse. Same mid-flight shape,
                # orthogonal currency — a response that pushed the grant
                # past its HARM budget (weighted content classes + size)
                # is withheld before the client receives it.
                hstate = (state or {}).get("harm") or {}
                if hstate.get("over"):
                    flow.response = http.Response.make(
                        403,
                        json.dumps({"blocked_by": "myproxy harm meter",
                                    "reason": "harm budget exhausted — "
                                              "response withheld "
                                              "(harm fuse)",
                                    "harm_out": hstate.get("harm_out"),
                                    "harm_budget": hstate.get(
                                        "harm_budget")}).encode(),
                        {"content-type": "application/json"})
                    self.broadcast({"type": "harm_fuse",
                                    "grant_id": hstate.get("grant_id"),
                                    "harm_out": hstate.get("harm_out"),
                                    "harm_budget": hstate.get("harm_budget")})
            except Exception:
                pass                      # accounting must never break traffic
        #  TELOS: the instruction firewall. Runs on every response whose
        # flow matches an active contract (grant-bound or standalone) —
        # scope-independent. A `block` contract REPLACES the body before the
        # client receives it: injected instructions reach no agent silently.
        try:
            from . import telos as _telos
            _telos.enforce_response_flow(flow, self)
        except Exception:
            pass                          # the firewall must never break traffic
        if not scope.in_scope(flow.request.pretty_url):
            return
        self._apply_mnr(flow, direction="response")
        if (self.intercept_responses and self.intercept_on
                and self._should_intercept(flow.request.pretty_url)):
            flow.intercept()
            self.pending[flow.id] = flow
            self.broadcast({"type": "intercepted_response", "id": flow.id})
            return
        self._store(flow)

    def error(self, flow: http.HTTPFlow):
        """Record connection failures (DNS, TLS, timeout) —  dropped these."""
        # a died request never reaches the response hook —
        # release the byte reservation or the fuse would permanently deny
        # the grant after one failed connection.
        try:
            tok = flow.metadata.get("mpx_grant_token")
        except Exception:
            tok = None
        if tok:
            try:
                from . import grants as _grants
                _grants.release_reserve(tok)
            except Exception:
                pass
        if not scope.in_scope(flow.request.pretty_url):
            return
        msg = flow.error.msg if flow.error else "unknown error"
        if flow.id in self.pending:
            self.pending.pop(flow.id, None)
        db.save_flow(flow, error=msg)
        self.broadcast({"type": "history", "id": -1})

    async def websocket_message(self, flow: http.HTTPFlow):
        """Capture every frame; optionally HOLD it for console inspection.

        The hook is a coroutine on purpose: mitmproxy awaits addon hooks, so
        while we sit on `await ev.wait()` the frame is not forwarded anywhere.
        The rest of the proxy keeps working — we share the API's event loop.
        A safety timeout (WS_HOLD_TIMEOUT) auto-forwards forgotten holds.
        """
        ws = getattr(flow, "websocket", None)
        if ws is None or not ws.messages:
            return
        m = ws.messages[-1]
        direction = "client→server" if m.from_client else "server→client"
        dir_key = "c2s" if m.from_client else "s2c"

        if self.ws_intercept_on and dir_key in self.ws_intercept_dirs:
            hold_id = f"{flow.id}:{len(ws.messages) - 1}"
            ev = asyncio.Event()
            self.pending_ws[hold_id] = {"flow": flow, "msg": m, "event": ev,
                                        "action": None, "text": None,
                                        "direction": direction, "dir_key": dir_key,
                                        "held_at": asyncio.get_running_loop().time()}
            self.broadcast({"type": "ws_intercepted", "id": hold_id})
            try:
                await asyncio.wait_for(ev.wait(), timeout=WS_HOLD_TIMEOUT)
            except asyncio.TimeoutError:
                pass                                  # auto-forward unchanged
            state = self.pending_ws.pop(hold_id, None)
            if state is None:
                return
            if state["action"] == "drop":
                m.drop()
                db.save_ws_message(flow.id, flow.request.host, flow.request.path,
                                   direction + " (dropped)", m.is_text,
                                   m.text if m.is_text else m.content[:500].hex())
                self.broadcast({"type": "ws"})
                return
            # forward — apply an edit if the console sent one (text frames only)
            if state["text"] is not None and m.is_text:
                m.text = state["text"]

        # instruction firewall for WebSocket frames.
        # The firewall was HTTP-only —  measured a ws:// text frame
        # carrying the exact payload that a request body blocks with 403
        # ECHOED BACK with zero detector hits. Text frames are now scanned
        # (both directions) after any console edit, before capture/forward;
        # a block contract drops the frame. Binary frames are a measured
        # boundary (recorded as hex, never scanned). Never raises.
        try:
            from . import telos as _telos
            if _telos.enforce_ws_frame(flow, self, m):
                db.save_ws_message(flow.id, flow.request.host,
                                   flow.request.path,
                                   direction + " (dropped by firewall)",
                                   m.is_text,
                                   m.text if m.is_text
                                   else m.content[:500].hex())
                self.broadcast({"type": "ws"})
                return
        except Exception:
            pass          # the firewall must never break traffic

        # the grant fuses were blind on WebSocket —
        # the upgrade was evaluated once and every frame after it flowed
        # outside byte budget and harm meter (measured live: 800 KB
        # through a 16 KB budget, bytes_out stuck at 0). Frames now accrue
        # in BOTH directions; a frame that pushes the grant past the cap
        # is DROPPED mid-flight (same fail-closed shape as the  HTTP
        # fuse). Runs after the telos scan: a frame the instruction
        # firewall already dropped must not also pay the meter.
        try:
            tok = flow.metadata.get("mpx_grant_token")
        except Exception:
            tok = None
        if tok:
            try:
                from . import grants as _grants
                raw = m.content if not m.is_text else\
                    (m.text or "").encode("utf-8", "replace")
                st = _grants.spend_ws(tok, len(raw or b""), raw or b"")
                if st and st.get("over"):
                    m.drop()
                    db.save_ws_message(
                        flow.id, flow.request.host, flow.request.path,
                        direction + " (dropped by grant fuse)", m.is_text,
                        m.text if m.is_text else m.content[:500].hex())
                    self.broadcast({"type": "grant_fuse",
                                    "bytes_out": st["bytes_out"],
                                    "budget_kb": st["budget_kb"],
                                    "ws_frame": True})
                    from . import vault as _vault
                    _vault.record("grant_fuse_tripped", {
                        "ws_frame": True, "bytes_out": st["bytes_out"],
                        "budget_kb": st["budget_kb"]})
                    return
            except Exception:
                pass          # metering must never break traffic

        text = m.text if m.is_text else m.content[:500].hex()
        db.save_ws_message(flow.id, flow.request.host, flow.request.path,
                           direction, m.is_text, text)
        self.broadcast({"type": "ws"})

    # ------------------------------------------------------- WS intercept helpers
    def release_all_ws(self):
        """Forward every held frame unchanged (toggle off / drop-all)."""
        for state in list(self.pending_ws.values()):
            state["action"] = "forward"
            state["event"].set()
        n = len(self.pending_ws)
        self.pending_ws.clear()
        return n

    # ------------------------------------------------------------- helpers
    def _should_intercept(self, url: str) -> bool:
        import re
        rx = db.get_setting("intercept_url_regex", "").strip()
        if not rx:
            return True
        try:
            return re.search(rx, url) is not None
        except re.error:
            return True

    def _apply_mnr(self, flow: http.HTTPFlow, direction: str):
        import re
        for r in self.mnr_rules:
            if not r.get("enabled", True):
                continue
            if direction not in r.get("target", ""):
                continue
            try:
                rx = re.compile(r["match"])
            except re.error:
                continue
            rep = r.get("replace", "")
            target = r["target"]
            if target == "request_url":
                flow.request.url = rx.sub(rep, flow.request.url)
            elif target == "request_header":
                for k, v in flow.request.headers.items(multi=True):
                    if rx.search(v):
                        flow.request.headers[k] = rx.sub(rep, v)
            elif target == "request_body":
                if flow.request.content:
                    try:
                        body = flow.request.content.decode("utf-8", "replace")
                        flow.request.text = rx.sub(rep, body)
                    except ValueError:
                        pass
            elif target == "response_header":
                if flow.response:
                    for k, v in flow.response.headers.items(multi=True):
                        if rx.search(v):
                            flow.response.headers[k] = rx.sub(rep, v)
            elif target == "response_body":
                if flow.response and flow.response.content:
                    try:
                        body = flow.response.content.decode("utf-8", "replace")
                        flow.response.text = rx.sub(rep, body)
                    except ValueError:
                        pass

    def finish(self, flow: http.HTTPFlow):
        """Persist a flow whose response was held and then forwarded.

         bug: this existed but was never called, so response-intercepted
        flows vanished from history. The API calls it now.
        """
        self._store(flow)

    def _store(self, flow: http.HTTPFlow):
        import logging
        # stamp the flow with the JA4 of the client connection that made it
        tags = None
        try:
            fp = self.client_ja4.get(getattr(flow.client_conn, "id", None))
            if fp:
                import json as _json
                tags = _json.dumps({"ja4": fp})
        except Exception:
            tags = None
        row_id = db.save_flow(flow, tags=tags)
        if row_id:
            db.save_issues(row_id, scanner.passive_scan(flow))
            if flow.response:
                ctype = flow.response.headers.get("content-type", "")
                if "javascript" in ctype or "json" in ctype:
                    # discovery must never break traffic storage
                    try:
                        eps = discover.extract_endpoints(
                            flow.response.get_text(strict=False))
                        db.upsert_endpoints(flow.request.host, eps, source=ctype)
                    except Exception as e:
                        logging.getLogger("mitmproxy").warning(
                            "endpoint discovery failed: %s", e)
        self.broadcast({"type": "history", "id": row_id or -1})

    def broadcast(self, msg: dict):
        """Fan a message out to every connected UI client (bounded queues)."""
        for q in list(self.listeners):
            try:
                q.put_nowait(msg)
            except Exception:  # queue full or gone — drop for that client
                self.listeners.discard(q)
