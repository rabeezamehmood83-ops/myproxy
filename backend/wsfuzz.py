"""
WebSocket message fuzzing — Burp's WS Repeater exists, WS *fuzzing* doesn't.

WebSockets carry the traffic everyone forgets to test: chat, trading, live
notifications. This module connects DIRECTLY to a ws:// or wss:// endpoint,
sends a list of candidate messages (deep-link template support: {p} is the
placeholder), and classifies every reply:

  ECHO      — the payload came back verbatim (stored-XSS-over-WS indicator)
  ERROR     — the server replied with an error frame mentioning our input
  CLOSED    — the server closed the connection on this input (crash / filter)
  TIMEOUT   — no reply within the wait window (silent acceptance?)
  REPLY     — anything else

Runs through the same engine mitmproxy uses for WS framing (wsproto), so no
new dependency. Point it only at endpoints you are authorised to test.
"""
import asyncio
import ssl
import time
from urllib.parse import urlsplit

from wsproto import ConnectionType, WSConnection
from wsproto.connection import ConnectionState
from wsproto.events import (BytesMessage, CloseConnection, Ping, Pong,
                            Request, TextMessage)

MARK = "{p}"


def classify(payload: str, reply: str | None, outcome: str) -> str:
    """Pure helper — bucket one interaction (testable, no network)."""
    if outcome == "closed":
        return "CLOSED"
    if outcome == "timeout" or reply is None:
        return "TIMEOUT"
    if payload and payload in reply:
        return "ECHO"
    low = reply.lower()
    if any(w in low for w in ("error", "invalid", "exception", "unexpected")):
        return "ERROR"
    return "REPLY"


def _split_url(url: str) -> tuple[str, int, bool, str]:
    u = urlsplit(url if "://" in url else "ws://" + url)
    host = u.hostname or "127.0.0.1"
    port = u.port or (443 if u.scheme == "wss" else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    return host, port, u.scheme == "wss", path


async def _ws_conversation(url: str, messages: list[str], wait: float,
                           on_result=None, cancel: asyncio.Event | None = None,
                           timeout: float = 20.0) -> list:
    """One socket: upgrade, send every message, record every reply."""
    host, port, is_tls, path = _split_url(url)
    results: list = []

    class _Talker:
        def __init__(self):
            self.conn = WSConnection(ConnectionType.CLIENT)
            self.reader = self.writer = None
            self.incoming: list[str] = []
            self.closed = False

        def emit(self, event):
            """wsproto's send() returns the wire bytes — flush them."""
            try:
                data = self.conn.send(event)
            except Exception:
                return
            if data and self.writer:
                self.writer.write(data)

        async def pump(self, chunk: bytes = b""):
            # wsproto 1.x: receive_data() queues events; drain them via
            # the events() generator.
            if chunk:
                try:
                    self.conn.receive_data(chunk)
                except Exception:
                    self.closed = True
                    return
            try:
                for ev in self.conn.events():
                    if isinstance(ev, (TextMessage, BytesMessage)):
                        txt = ev.data if isinstance(ev.data, str) else\
                            ev.data.decode("utf-8", "replace")
                        self.incoming.append(txt[:4000])
                    elif isinstance(ev, Ping):
                        self.emit(Pong())
                    elif isinstance(ev, CloseConnection):
                        self.closed = True
                        self.emit(ev.response())
            except Exception:
                self.closed = True
            if self.conn.state == ConnectionState.CLOSED:
                self.closed = True

    talker = _Talker()
    ssl_ctx = None
    if is_tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
    try:
        talker.reader, talker.writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx), timeout=timeout)
        hdrs = [("User-Agent", "myproxy-wsfuzz")]
        talker.emit(Request(host=f"{host}:{port}", target=path,
                            extra_headers=hdrs))

        async def reader_task():
            try:
                while not talker.closed:
                    chunk = await talker.reader.read(65536)
                    if not chunk:
                        talker.closed = True
                        break
                    await talker.pump(chunk)
            except Exception:
                talker.closed = True

        rt = asyncio.create_task(reader_task())
        # wait until the upgrade completes (state OPEN) or the socket dies
        t0 = time.monotonic()
        while talker.conn.state != ConnectionState.OPEN and\
                not talker.closed and time.monotonic() - t0 < 5.0:
            await asyncio.sleep(0.02)
        if talker.conn.state != ConnectionState.OPEN:
            results.append({"sent": "(handshake)", "reply": None,
                            "bucket": "CLOSED",
                            "note": f"handshake ended in {talker.conn.state}"})
            rt.cancel()
            return results

        for m in messages:
            if cancel is not None and cancel.is_set():
                break
            if talker.closed:
                results.append({"sent": m[:400], "reply": None,
                                "bucket": "CLOSED", "note": "socket closed"})
                if on_result:
                    on_result(results[-1])
                continue
            talker.incoming.clear()
            if talker.emit(TextMessage(m)) is None and talker.closed:
                results.append({"sent": m[:400], "reply": None,
                                "bucket": "CLOSED", "note": "send failed"})
                if on_result:
                    on_result(results[-1])
                continue
            t0 = time.monotonic()
            while not talker.incoming and not talker.closed and\
                    time.monotonic() - t0 < wait:
                await asyncio.sleep(0.03)
            if talker.incoming:
                reply = "\n---\n".join(talker.incoming)
                bucket = classify(m, reply, "reply")
            elif talker.closed:
                reply, bucket = None, "CLOSED"
            else:
                reply, bucket = None, "TIMEOUT"
            results.append({"sent": m[:400], "reply": (reply or "")[:2000],
                            "bucket": bucket})
            if on_result:
                try:
                    on_result(results[-1])
                except Exception:
                    pass
        try:
            talker.emit(CloseConnection(code=1000))
        except Exception:
            pass
        rt.cancel()
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
        results.append({"sent": "(handshake)", "reply": str(e)[:300],
                        "bucket": "ERROR"})
    return results


def default_payloads(n: int = 12) -> list[str]:
    """A starter set — safe markers first, then structural probes."""
    return [
        "hello", "<script>alert(1)</script>", "\"><svg onload=alert(1)>",
        "{}", "{\"type\":\"admin\"}", "[object Object]",
        "' OR '1'='1", "../../../etc/passwd", "{{7*7}}", "${7*7}",
        "A" * 8000, "\x00\x01\x02", "\n\n", "%s%s%s%n",
    ][:max(1, min(n, 40))]


async def run_fuzz(url: str, payloads: list[str] | None = None,
                   wait: float = 1.0, per_socket: int = 20,
                   on_result=None, cancel: asyncio.Event | None = None,
                   template: str = MARK) -> dict:
    """Fuzz a WS endpoint. Payloads go through `template` ({p} placeholder).

    Large lists are chunked into `per_socket` messages per connection so a
    server that kills the socket on one bad frame only loses that chunk.
    """
    pls = [p.strip("\n") for p in (payloads or default_payloads()) if p]
    if not pls:
        return {"error": "no payloads", "rows": [], "summary": {}}
    rendered = [template.replace(MARK, p) for p in pls]
    rows: list = []
    t0 = time.monotonic()
    for i in range(0, len(rendered), per_socket):
        if cancel is not None and cancel.is_set():
            break
        chunk = rendered[i:i + per_socket]
        rows += await _ws_conversation(url, chunk, wait, on_result, cancel)
    buckets: dict[str, int] = {}
    for r in rows:
        buckets[r["bucket"]] = buckets.get(r["bucket"], 0) + 1
    verdict = ("interesting" if buckets.get("ECHO") or buckets.get("CLOSED")
               else "no obvious issue")
    return {"url": url, "rows": rows, "summary": {
        "sent": sum(buckets.values()), "buckets": buckets,
        "verdict": verdict, "seconds": round(time.monotonic() - t0, 1)}}
