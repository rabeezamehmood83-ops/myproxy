"""
HTTP Request Smuggling detector (CWE-444) — raw-socket, timing + differential.

The classic desync happens when one HTTP hop uses Content-Length to frame the
body and the next hop uses Transfer-Encoding: chunked. Kettle's (PortSwigger)
detection methodology, implemented here:

  cl_te_timing     CL + TE:chunked with an INCOMPLETE chunk ("1\r\nZ\r\nQ" —
                   no terminator). A front-end that honours CL forwards the
                   bytes; a back-end that honours TE then waits forever for
                   the terminating 0-chunk → the response is delayed or the
                   socket times out. Fast response = framed identically.
  te_cl_differential  obfuscated TE + CL:4 with a full `0\r\n\r\n` terminator
                   plus a smuggled request appended. A front-end honouring TE
                   treats the tail as the NEXT pipelined request; the back-end
                   answers it. On one connection we then send a normal request
                   and count responses: 3+ responses (or a 404 for the marker
                   path) where we sent 2 requests = desync.
  cl_cl_dup        two conflicting Content-Length headers. Secure stacks 400;
                   lenient ones pick one — combined with the timing payload
                   this becomes another desync oracle.
  te_obfuscation   `Transfer-Encoding : chunked` (space before colon) and
                   `xchunked` variants — parsers that disagree on these land
                   on different framings. Same incomplete-chunk timing oracle
                   as cl_te_timing.
  h2cl             HTTP/2 request whose declared content-length is SHORTER
                   than the body actually sent. A front-end that downgrades
                   to HTTP/1.1 with its own framing leaves the surplus bytes
                   in the back-end's buffer → next request desyncs. Verdict
                   is conservative (suspicious/anomaly) because H2 desyncs
                   depend on the exact downgrade behaviour.

Every probe uses a unique marker path, small timeouts and never re-issues an
actual poisoning request more than once — detection only, no exploitation.

Only point these at systems you are authorised to test — this module SENDS
raw sockets and deliberately ambiguous HTTP.
"""
import asyncio
import re
import ssl
import time
import uuid

import httpx

H1 = "HTTP/1.1"
MARKER = "myproxy-smuggle"

# verdicts
VULN = "vulnerable"
SUSPECT = "suspicious"
SAFE = "not_vulnerable"
ERROR = "error"

SEV_ORDER = {VULN: 0, SUSPECT: 1, SAFE: 2, ERROR: 3}


def parse_target(url: str) -> tuple[str, str, int]:
    """'http://host:port/x' → (scheme, host, port). Defaults per scheme."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    scheme, _, rest = url.partition("://")
    scheme = scheme.lower()
    host, _, port_s = rest.partition(":")
    if "/" in host:
        host = host.split("/", 1)[0]
    host = host or "127.0.0.1"
    try:
        port = int(port_s.split("/", 1)[0])
    except ValueError:
        port = 443 if scheme == "https" else 80
    if port == 0:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


async def _open(scheme: str, host: str, port: int, timeout: float = 5.0):
    """Raw TCP (optionally TLS) connection with a total timeout."""
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # speak HTTP/1.1 only — h2cl negotiates its own h2 connection
        ctx.set_alpn_protocols(["http/1.1"])
        return await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx), timeout)
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout)


def _chunked_end(buf: bytes, start: int) -> int | None:
    """Exact end offset of a chunked body starting at `start`, or None while
    incomplete. Parses size lines instead of pattern-matching the terminator,
    so chunk DATA containing '0\r\n\r\n' cannot end the body early."""
    i = start
    while True:
        j = buf.find(b"\r\n", i)
        if j < 0:
            return None
        try:
            size = int(buf[i:j].split(b";")[0].strip() or b"zz", 16)
        except ValueError:
            return None
        data_at = j + 2
        if size == 0:
            return data_at + 2 if len(buf) >= data_at + 2 else None
        if len(buf) < data_at + size + 2:
            return None
        i = data_at + size + 2


async def _read_response(reader: asyncio.StreamReader, timeout: float = 5.0,
                         want_headers_only: bool = False,
                         leftover: bytearray | None = None) -> tuple[str, float]:
    """Read exactly ONE HTTP/1.x response (+ body when cheap). Returns (raw, ms).

    We read by bytes with a deadline; framing is resolved from the head:
    Content-Length → exact body length; chunked → parsed to the terminator
    (size-line parsing, not a byte pattern); otherwise read-until-close with
    the remaining budget.

    `leftover` — a bytearray carrying bytes read past THIS response. Pipelined
    replies often arrive COALESCED in one TCP read, especially under CPU load
    (the lab's own relay has the same hazard and frames exactly for it). Pass
    the SAME bytearray to consecutive reads on one connection: each call
    consumes exactly one framed response and keeps the tail for the next.
    Without it, response#2 can silently merge into response#1 — the
    differential probe then reads the follow-up's 200 as response#2 and the
    verdict flips to SAFE. That was the flaky TE.CL test on slow machines.
    """
    t0 = time.perf_counter()
    buf = leftover if leftover is not None else bytearray()

    async def _until(pred, hard):
        while not pred() and (time.perf_counter() - t0) < hard:
            try:
                chunk = await asyncio.wait_for(reader.read(4096),
                                               timeout=max(0.05, hard - (time.perf_counter() - t0)))
            except (asyncio.TimeoutError, ConnectionError):
                break
            if not chunk:
                break
            buf.extend(chunk)

    def _consume() -> str:
        # No exact framing available (no CL, no chunked terminator, or the
        # deadline ran out): everything buffered IS the response — hand back
        # the whole buffer and leave nothing for the next read.
        raw = bytes(buf)
        if leftover is not None:
            del buf[:]
        return raw.decode("utf-8", "replace")

    # headers first
    await _until(lambda: b"\r\n\r\n" in bytes(buf), timeout)
    head_end = bytes(buf).find(b"\r\n\r\n")
    if head_end < 0:
        return _consume(), (time.perf_counter() - t0) * 1000

    head = bytes(buf[:head_end + 4]).decode("utf-8", "replace")
    low = head.lower()
    body_deadline = timeout if not want_headers_only else min(1.0, timeout)

    target = None
    if "content-length:" in low:
        try:
            cl = int(low.split("content-length:", 1)[1].split("\r\n", 1)[0].strip())
            target = head_end + 4 + cl
            await _until(lambda: len(buf) >= target, body_deadline)
        except ValueError:
            pass
    elif "transfer-encoding:" in low and "chunked" in low:
        body_at = head_end + 4
        await _until(lambda: _chunked_end(bytes(buf), body_at) is not None,
                     body_deadline)
        target = _chunked_end(bytes(buf), body_at)
    # else: read-until-close with the remaining budget

    if target is not None and target <= len(buf):
        raw = bytes(buf[:target])
        if leftover is not None:
            tail = bytes(buf[target:])
            del buf[:]
            buf.extend(tail)
        return raw.decode("utf-8", "replace"), (time.perf_counter() - t0) * 1000

    return _consume(), (time.perf_counter() - t0) * 1000


async def _baseline_get(scheme: str, host: str, port: int, path: str = "/",
                        timeout: float = 5.0) -> tuple[str | None, float]:
    """One normal GET — the reference timing/status for every probe."""
    try:
        reader, writer = await _open(scheme, host, port, timeout)
        req = (f"GET {path} {H1}\r\nHost: {host}\r\n"
               f"User-Agent: myproxy-smuggle-probe\r\n"
               f"Connection: close\r\n\r\n")
        writer.write(req.encode())
        await writer.drain()
        raw, ms = await _read_response(reader, timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return raw, ms
    except Exception:
        return None, -1.0


def _status_of(raw: str | None) -> int:
    if not raw:
        return 0
    try:
        return int(raw.split(" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def _smuggled_request(host: str, path: str, pad_to: int = 0) -> str:
    pad = f"X-Pad: {'a' * pad_to}\r\n" if pad_to else ""
    return (f"GET {path} {H1}\r\nHost: {host}\r\n{pad}"
            f"User-Agent: {MARKER}\r\n\r\n")


# ------------------------------------------------------------------ probes
async def probe_cl_te_timing(scheme: str, host: str, port: int,
                             baseline_ms: float, timeout: float = 6.0) -> dict:
    """CL + TE:chunked, incomplete chunk → TE-parser waits for the terminator."""
    rid = uuid.uuid4().hex[:8]
    req = (f"POST /?probe=clte-{rid} {H1}\r\n"
           f"Host: {host}\r\n"
           f"Content-Length: 4\r\n"
           f"Transfer-Encoding: chunked\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\n"
           f"\r\n"
           f"1\r\nZ\r\nQ\r\n")          # chunk '1' byte 'Z', then garbage 'Q' — no terminator
    try:
        reader, writer = await _open(scheme, host, port, timeout)
        writer.write(req.encode())
        await writer.drain()
        try:
            raw, ms = await _read_response(reader, timeout)
        except (asyncio.TimeoutError, ConnectionError):
            raw, ms = None, timeout * 1000
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except Exception as e:
        return {"probe": "cl_te_timing", "verdict": ERROR,
                "detail": f"connection failed: {e}", "evidence": "", "ms": 0}

    floor = max(1200.0, baseline_ms * 3.0)
    if raw is None or not raw:
        verdict = VULN if ms >= floor * 0.9 else SUSPECT
        detail = (f"no response within {ms:.0f} ms (baseline {baseline_ms:.0f} ms) — "
                  f"a parser on the way through is waiting for the chunk terminator")
        evidence = req
    elif ms >= floor:
        verdict = VULN
        detail = (f"response delayed {ms:.0f} ms vs baseline {baseline_ms:.0f} ms — "
                  f"the back-end honoured Transfer-Encoding and stalled on the "
                  f"incomplete chunk")
        evidence = req + "\n--- response head ---\n" + raw.split("\r\n\r\n")[0]
    elif _status_of(raw) in (400, 501):
        verdict = SAFE
        detail = (f"request rejected with {_status_of(raw)} — the front-end "
                  f"refuses CL+TE ambiguity outright")
        evidence = raw.split("\r\n\r\n")[0]
    else:
        verdict = SAFE
        detail = (f"answered immediately ({ms:.0f} ms vs baseline "
                  f"{baseline_ms:.0f} ms) — framings agree")
        evidence = raw.split("\r\n\r\n")[0]
    return {"probe": "cl_te_timing", "verdict": verdict, "detail": detail,
            "evidence": evidence, "ms": round(ms)}


async def probe_te_cl_differential(scheme: str, host: str, port: int,
                                   baseline_ms: float, baseline_status: int,
                                   timeout: float = 8.0) -> dict:
    """Obfuscated TE + smuggled request + normal pipelined request.

    If the front-end honours TE, the bytes after `0\\r\\n\\r\\n` become the next
    request and the back-end answers them; the client then sees MORE
    responses than requests it sent (or the follow-up response is actually
    the smuggled one).
    """
    rid = uuid.uuid4().hex[:8]
    smuggled_path = f"/{MARKER}-{rid}"
    smuggled = _smuggled_request(host, smuggled_path, pad_to=24)
    body = "0\r\n\r\n" + smuggled
    req = (f"POST /?probe=tecl-{rid} {H1}\r\n"
           f"Host: {host}\r\n"
           f"Content-Length: 4\r\n"
           f"Transfer-Encoding: chunked\r\n"
           f"Transfer-Encoding: cow\r\n"          # obfuscation: parser disagreement
           f"Content-Type: application/x-www-form-urlencoded\r\n"
           f"\r\n" + body)
    try:
        reader, writer = await _open(scheme, host, port, timeout)
        # The three replies on THIS connection are pipelined and can arrive
        # coalesced in one TCP read (deterministically under load — that was
        # the flaky TE.CL test). One shared leftover buffer keeps each
        # _read_response call consuming exactly ONE framed response.
        pipe = bytearray()
        # request 1: the smuggling attempt (honouring TE it is a complete
        # empty-body POST followed by a pipelined smuggled request)
        writer.write(req.encode())
        await writer.drain()
        r1, ms1 = await _read_response(reader, timeout, leftover=pipe)
        # request 2: the normal follow-up on the SAME connection
        writer.write(f"GET /?followup={rid} {H1}\r\nHost: {host}\r\n"
                     f"Connection: close\r\n\r\n".encode())
        await writer.drain()
        try:
            r2, ms2 = await _read_response(reader, timeout,
                                           want_headers_only=True,
                                           leftover=pipe)
        except (asyncio.TimeoutError, ConnectionError):
            r2, ms2 = None, timeout * 1000
        peer_closed = False
        try:
            peer_closed = reader.at_eof()
        except Exception:
            pass
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    except Exception as e:
        return {"probe": "te_cl_differential", "verdict": ERROR,
                "detail": f"connection failed: {e}", "evidence": "", "ms": 0}

    s1, s2 = _status_of(r1), _status_of(r2)
    evidence = (f"smuggled path: {smuggled_path}\n"
                f"response#1: {s1} ({ms1:.0f} ms)\n"
                f"response#2 (to normal GET): {r2.split(chr(13))[0] if r2 else 'none'}"
                f" ({ms2:.0f} ms)")
    detail_tail = (f"sent 2 requests on one connection; response#2 status "
                   f"{s2 or 'timeout'} (baseline {baseline_status})")

    # classification — honest to the methodology: a response that explicitly
    # references the smuggled path is desync confirmed; an in-band 400 for
    # the leftover garbage means every hop framed identically (in sync).
    # NOTE: many stacks QUOTE the offending request line inside a 400 error
    # page ("Bad request syntax ('\nGET /myproxy-smuggle…')") — that echo is
    # a rejection, not an answer, so 400 always classifies as in-sync.
    r2_text = r2 or ""
    if smuggled_path in r2_text and s2 not in (0, 400):
        verdict = VULN
        detail = ("response#2 is the SMUGGLED request's answer — the back-end "
                  "processed a request whose reply arrived out of order; the "
                  "hop chain is desynced. " + detail_tail)
    elif r2 is None or not r2:
        if peer_closed:
            verdict = SAFE
            detail = ("the server closed the connection after the first "
                      "response — nothing was left hanging to be displaced. "
                      + detail_tail)
        else:
            verdict = SUSPECT
            detail = ("follow-up request got no answer while the connection "
                      "stayed open — it was consumed by something we did not "
                      "send (classic desync symptom). " + detail_tail)
    elif s2 == 400 and smuggled_path not in r2_text:
        verdict = SAFE
        detail = ("the leftover bytes were rejected in-band (400) — every hop "
                  "framed the request identically, nothing got displaced. "
                  + detail_tail)
    elif s1 and s2 and s2 != baseline_status and s1 != s2:
        verdict = SUSPECT
        detail = ("response pairing is off (status differs from both the "
                  "baseline and the first response) — verify manually whether "
                  "a hop displaced it. " + detail_tail)
    else:
        verdict = SAFE
        detail = ("response pairing is consistent — no desync observed. "
                  + detail_tail)
    return {"probe": "te_cl_differential", "verdict": verdict,
            "detail": detail, "evidence": evidence, "ms": round(ms1 + ms2)}


async def probe_cl_cl_dup(scheme: str, host: str, port: int,
                          baseline_status: int, timeout: float = 6.0) -> dict:
    """Two conflicting Content-Length headers — how lenient is the front-end?"""
    rid = uuid.uuid4().hex[:8]
    req = (f"POST /?probe=clcl-{rid} {H1}\r\n"
           f"Host: {host}\r\n"
           f"Content-Length: 5\r\n"
           f"Content-Length: 1\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\n"
           f"\r\n"
           f"ZZZZZ")
    try:
        reader, writer = await _open(scheme, host, port, timeout)
        writer.write(req.encode())
        await writer.drain()
        raw, ms = await _read_response(reader, timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except Exception as e:
        return {"probe": "cl_cl_dup", "verdict": ERROR,
                "detail": f"connection failed: {e}", "evidence": "", "ms": 0}

    status = _status_of(raw)
    if status in (400,):
        verdict = SAFE
        detail = ("duplicate Content-Length rejected with 400 — the stack "
                  "refuses ambiguous framing (RFC 9112 compliant)")
    elif status == 0:
        verdict = SUSPECT
        detail = ("no response to conflicting Content-Length headers — the "
                  "front-end may be picking one silently")
    else:
        verdict = SUSPECT
        detail = (f"duplicate Content-Length accepted (status {status}) — some "
                  f"component tolerated the ambiguity; combined with a "
                  f"downstream parser that disagrees this becomes a desync")
    return {"probe": "cl_cl_dup", "verdict": verdict,
            "detail": detail,
            "evidence": req + "\n--- response head ---\n" +
                        (raw.split("\r\n\r\n")[0] if raw else "(none)"),
            "ms": round(ms)}


async def probe_te_obfuscation(scheme: str, host: str, port: int,
                               baseline_ms: float, timeout: float = 6.0) -> dict:
    """`Transfer-Encoding : chunked` (space before colon) + incomplete chunk.

    Parsers that strip the space treat it as chunked; RFC-strict ones see an
    unknown header and fall back to Content-Length. Disagreement = desync.
    """
    rid = uuid.uuid4().hex[:8]
    req = (f"POST /?probe=teobf-{rid} {H1}\r\n"
           f"Host: {host}\r\n"
           f"Content-Length: 5\r\n"
           f"Transfer-Encoding : chunked\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\n"
           f"\r\n"
           f"1\r\nZ\r\nQ\r\n")
    try:
        reader, writer = await _open(scheme, host, port, timeout)
        writer.write(req.encode())
        await writer.drain()
        try:
            raw, ms = await _read_response(reader, timeout)
        except (asyncio.TimeoutError, ConnectionError):
            raw, ms = None, timeout * 1000
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except Exception as e:
        return {"probe": "te_obfuscation", "verdict": ERROR,
                "detail": f"connection failed: {e}", "evidence": "", "ms": 0}

    floor = max(1200.0, baseline_ms * 3.0)
    if raw is None or not raw:
        verdict = VULN if ms >= floor * 0.9 else SUSPECT
        detail = (f"no response within {ms:.0f} ms — the obfuscated header WAS "
                  f"honoured by one parser which now waits for the terminator")
        evidence = req
    elif ms >= floor:
        verdict = VULN
        detail = (f"delayed {ms:.0f} ms vs baseline {baseline_ms:.0f} ms — the "
                  f"space-before-colon header is accepted as chunked by one "
                  f"hop and rejected (→ CL framing) by another")
        evidence = raw.split("\r\n\r\n")[0]
    elif _status_of(raw) in (400, 501):
        verdict = SAFE
        detail = (f"obfuscated header rejected with {_status_of(raw)} — strict "
                  f"parser, no ambiguity survives")
        evidence = raw.split("\r\n\r\n")[0]
    else:
        verdict = SAFE
        detail = ("answered immediately — both hops framed the request the "
                  "same way")
        evidence = raw.split("\r\n\r\n")[0]
    return {"probe": "te_obfuscation", "verdict": verdict, "detail": detail,
            "evidence": evidence, "ms": round(ms)}


async def probe_h2cl(scheme: str, host: str, port: int,
                     baseline_ms: float, timeout: float = 8.0) -> dict:
    """HTTP/2 request whose content-length is SHORTER than the body sent.

    A front-end that downgrades to HTTP/1.1 re-frames the body; the surplus
    bytes can desync the back-end. Detection is behavioural: connection
    errors (GOAWAY/PROTOCOL_ERROR) right after such a request are the usual
    hard-fail signal; accepted-but-weird (two answers / reset mid-body) is
    suspicious. Conservative by design — no h2 desync is claimed without a
    clear anomaly.
    """
    rid = uuid.uuid4().hex[:8]
    smuggled_path = f"/{MARKER}-h2-{rid}"
    try:
        import h2.connection
        import h2.config
        import h2.exceptions
    except ImportError:
        return {"probe": "h2_cl", "verdict": ERROR,
                "detail": "h2 library not available (pip install h2)",
                "evidence": "", "ms": 0}

    body = ("0\r\n\r\n" + _smuggled_request(host, smuggled_path, pad_to=16)
            ).encode()
    declared = max(1, len(body) - len(body))     # claim EMPTY body…
    declared = 0                                  # …while sending a full one

    try:
        reader, writer = await _open(scheme, host, port, timeout)
    except Exception as e:
        if "aborted" in str(e).lower() or "handshake" in str(e).lower():
            return {"probe": "h2_cl", "verdict": SAFE,
                    "detail": f"server refused h2-capable TLS handshake ({e}) — "
                              f"no HTTP/2 endpoint, probe not applicable",
                    "evidence": "", "ms": 0}
        return {"probe": "h2_cl", "verdict": ERROR,
                "detail": f"connection failed: {e}", "evidence": "", "ms": 0}

    # check ALPN actually negotiated h2 — if not, H2.CL is not applicable
    negotiated = ""
    try:
        negotiated = writer.get_extra_info("ssl_object").selected_alpn_protocol()
    except Exception:
        pass
    if negotiated != "h2":
        writer.close()
        return {"probe": "h2_cl", "verdict": SAFE,
                "detail": f"ALPN negotiated '{negotiated or 'nothing'}', not h2 — "
                          f"no HTTP/2 frontend, probe not applicable",
                "evidence": "", "ms": 0}

    t0 = time.perf_counter()
    events_seen: list[str] = []
    anomaly = ""
    try:
        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        await writer.drain()

        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [
            (":method", "POST"),
            (":path", f"/?probe=h2cl-{rid}"),
            (":authority", host),
            (":scheme", scheme),
            ("content-length", str(declared)),       # the lie
            ("content-type", "application/x-www-form-urlencoded"),
        ])
        conn.send_data(sid, body, end_stream=True)   # …the truth
        writer.write(conn.data_to_send())
        await writer.drain()

        deadline = time.perf_counter() + timeout
        got_response = False
        while time.perf_counter() < deadline:
            try:
                data = await asyncio.wait_for(
                    reader.read(4096), timeout=max(0.05, deadline - time.perf_counter()))
            except (asyncio.TimeoutError, ConnectionError):
                break
            if not data:
                break
            try:
                events = conn.receive_data(data)
            except h2.exceptions.ProtocolError as e:
                events_seen.append(f"ProtocolError: {e}")
                anomaly = f"server raised a protocol error: {e}"
                break
            writer.write(conn.data_to_send())
            await writer.drain()
            for ev in events:
                events_seen.append(type(ev).__name__)
                if type(ev).__name__ == "ResponseReceived":
                    got_response = True
                if type(ev).__name__ == "GoawayReceived":
                    anomaly = f"GOAWAY: {getattr(ev, 'error_code', '')}"
        ms = (time.perf_counter() - t0) * 1000
    except Exception as e:
        writer.close()
        return {"probe": "h2_cl", "verdict": ERROR,
                "detail": f"h2 exchange failed: {e}", "evidence": "", "ms": 0}
    writer.close()

    floor = max(1500.0, baseline_ms * 3.0)
    if anomaly and "GOAWAY" in anomaly:
        verdict = SAFE
        detail = (f"server tore the h2 connection down on the lying CL "
                  f"({anomaly}) — strict, the surplus never reaches a "
                  f"back-end with different framing")
    elif anomaly:
        verdict = SUSPECT
        detail = (f"h2 protocol anomaly after a short content-length: "
                  f"{anomaly} — worth manual verification")
    elif got_response and ms >= floor:
        verdict = SUSPECT
        detail = (f"h2 response took {ms:.0f} ms vs baseline "
                  f"{baseline_ms:.0f} ms — the oversized body stalled the "
                  f"pipeline somewhere")
    elif got_response:
        verdict = SAFE
        detail = "server framed the h2 request by its own counters — no anomaly"
    else:
        verdict = SUSPECT
        detail = (f"no h2 response within {timeout:.0f}s after a short "
                  f"content-length — the surplus body bytes were consumed "
                  f"by something that is still waiting")
    return {"probe": "h2_cl", "verdict": verdict, "detail": detail,
            "evidence": f"declared content-length: {declared}, body {len(body)} B; "
                        f"events: {events_seen[:8]}", "ms": round(ms)}


# ------------------------------------------------------------------ runner
async def run_smuggle(url: str, probes: list[str] | None = None,
                      timeout: float = 6.0,
                      on_result=None) -> list[dict]:
    """Run the probe suite against one target. Returns list of result dicts,
    each: {probe, verdict, detail, evidence, ms}."""
    scheme, host, port = parse_target(url)
    wanted = probes or ["cl_te_timing", "te_cl_differential", "cl_cl_dup",
                        "te_obfuscation", "h2cl"]

    base_raw, base_ms = await _baseline_get(scheme, host, port, timeout=timeout)
    if base_raw is None:
        return [{"probe": "baseline", "verdict": ERROR,
                 "detail": f"target {host}:{port} did not answer a plain GET — "
                           f"nothing to smuggle against",
                 "evidence": "", "ms": 0}]
    baseline_status = _status_of(base_raw)

    results: list[dict] = [{"probe": "baseline", "verdict": SAFE,
                            "detail": f"GET / → {baseline_status} in {base_ms:.0f} ms",
                            "evidence": base_raw.split("\r\n\r\n")[0],
                            "ms": round(base_ms)}]
    runners = {
        "cl_te_timing": lambda: probe_cl_te_timing(
            scheme, host, port, base_ms, timeout),
        "te_cl_differential": lambda: probe_te_cl_differential(
            scheme, host, port, base_ms, baseline_status, timeout),
        "cl_cl_dup": lambda: probe_cl_cl_dup(
            scheme, host, port, baseline_status, timeout),
        "te_obfuscation": lambda: probe_te_obfuscation(
            scheme, host, port, base_ms, timeout),
        "h2cl": lambda: probe_h2cl(scheme, host, port, base_ms, timeout),
    }
    for name in wanted:
        fn = runners.get(name)
        if fn is None:
            continue
        try:
            r = await fn()
        except Exception as e:
            r = {"probe": name, "verdict": ERROR,
                 "detail": f"probe crashed: {e!r}", "evidence": "", "ms": 0}
        # desync evidence is timing-sensitive under load — the differential
        # is retested once unless it already confirmed, the way real smuggler
        # tools do. An in-sync target stays not_vulnerable on both attempts.
        if name == "te_cl_differential" and r.get("verdict") != VULN\
                and r.get("verdict") != ERROR:
            try:
                again = await fn()
                if again.get("verdict") == VULN:
                    r = {**again, "detail": again["detail"] +
                         " (confirmed on retest)"}
            except Exception:
                pass
        results.append(r)
        if on_result:
            try:
                res = on_result(r)
                if asyncio.iscoroutine(res):
                    await res
            except Exception:
                pass
        await asyncio.sleep(0.2)
    return results


def worst_verdict(results: list[dict]) -> str:
    """Overall verdict for CI gates."""
    order = {ERROR: 0, SAFE: 1, SUSPECT: 2, VULN: 3}
    worst = SAFE
    for r in results:
        if r.get("probe") == "baseline":
            continue
        if order.get(r["verdict"], 0) > order[worst]:
            worst = r["verdict"]
    return worst


async def quick_httpx_probe(url: str) -> dict:
    """Plain httpx reachability check (friendly error for the UI)."""
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            r = await c.get(url)
            return {"status": r.status_code, "error": ""}
    except Exception as e:
        return {"status": 0, "error": str(e)[:200]}
