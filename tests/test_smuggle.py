"""
Smuggling probe suite — logic tests + live verification against the
deliberately vulnerable labs in examples/smuggle_lab.py and against a
plain, correctly-framed http.server (must NOT flag).
"""
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backend import smuggle

run = asyncio.run


# ------------------------------------------------------------- pure logic
def test_parse_target():
    assert smuggle.parse_target("http://a.b:8080/x") == ("http", "a.b", 8080)
    assert smuggle.parse_target("https://a.b") == ("https", "a.b", 443)
    assert smuggle.parse_target("a.b:9000") == ("http", "a.b", 9000)
    assert smuggle.parse_target("localhost") == ("http", "localhost", 80)


def test_worst_verdict_ordering():
    mk = lambda p, v: {"probe": p, "verdict": v, "detail": "", "evidence": "", "ms": 0}
    assert smuggle.worst_verdict([mk("a", smuggle.SAFE)]) == smuggle.SAFE
    assert smuggle.worst_verdict([mk("a", smuggle.SAFE),
                                  mk("b", smuggle.SUSPECT)]) == smuggle.SUSPECT
    assert smuggle.worst_verdict([mk("a", smuggle.ERROR),
                                  mk("b", smuggle.VULN)]) == smuggle.VULN
    # baseline never counts
    assert smuggle.worst_verdict([mk("baseline", smuggle.VULN),
                                  mk("x", smuggle.SAFE)]) == smuggle.SAFE


# --------------------------------------- coalesced pipelined replies (flaky test)
# Field flake: the TE.CL differential test failed in the full suite on slower
# machines and passed alone. Root cause: the lab relays the smuggled reply
# right behind response#1, and BOTH can land in one TCP read — the probe's
# reader merged them, response#2 became the follow-up's 200, and the verdict
# flipped to SAFE. _read_response now consumes exactly ONE framed response
# and hands the tail back via `leftover`.

class _FakeReader:
    """Deterministic stand-in: hands out queued chunks one read() at a time."""
    def __init__(self, *chunks):
        self._chunks = list(chunks)

    async def read(self, n):
        return self._chunks.pop(0) if self._chunks else b""


def test_read_response_consumes_exactly_one_coalesced_response():
    payload2 = b"lab 404: /myproxy-smuggle-deadbeef"
    resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    resp2 = (b"HTTP/1.1 404 Not Found\r\nContent-Length: "
             + str(len(payload2)).encode() + b"\r\n\r\n" + payload2)
    reader = _FakeReader(resp1 + resp2)          # both replies in ONE read
    pipe = bytearray()
    raw1, _ = asyncio.run(smuggle._read_response(reader, 2.0, leftover=pipe))
    assert raw1.endswith("hello"), raw1
    assert "myproxy-smuggle" not in raw1, "response#2 leaked into response#1"
    assert bytes(pipe).startswith(b"HTTP/1.1 404")
    # the next read on the same connection gets the SECOND response intact
    raw2, _ = asyncio.run(smuggle._read_response(reader, 2.0,
                                                 want_headers_only=True,
                                                 leftover=pipe))
    assert "/myproxy-smuggle-deadbeef" in raw2, raw2
    assert not pipe                              # nothing left dangling


def test_chunked_end_is_exact_even_when_data_hides_a_terminator():
    # a 4-byte chunk whose DATA is "0\r\n\r\n" must not end the body early —
    # the terminator is found by parsing size lines, not byte patterns
    body = b"\x04\r\n0\r\n\r\n\r\n0\r\n\r\n"
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    reader = _FakeReader(head + body)
    pipe = bytearray()
    raw, _ = asyncio.run(smuggle._read_response(reader, 2.0, leftover=pipe))
    assert raw.count("0\r\n\r\n") == 2, raw      # whole body consumed
    assert not pipe


# ------------------------------------------------------------- live labs
def _start_lab(kind, port):
    import sys, pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "examples"))
    from smuggle_lab import Lab
    lab = Lab(kind, "cl" if kind == "CL.TE" else "te")

    async def boot():
        await lab._start_backend()
        return await asyncio.start_server(lab._front_conn, "127.0.0.1", port)

    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    fut = asyncio.run_coroutine_threadsafe(boot(), loop)
    server = fut.result(timeout=5)
    return lab, loop, server


def _stop_lab(loop, server):
    server.close()

    async def _x():
        pass
    asyncio.run_coroutine_threadsafe(_x(), loop).result(timeout=2)
    loop.call_soon_threadsafe(loop.stop)


def test_cl_te_lab_is_caught_by_timing_probe():
    lab, loop, server = _start_lab("CL.TE", 5066)
    try:
        results = run(smuggle.run_smuggle(
            "http://127.0.0.1:5066", probes=["cl_te_timing"], timeout=4.0))
        by = {r["probe"]: r for r in results}
        assert by["baseline"]["verdict"] == smuggle.SAFE
        assert by["cl_te_timing"]["verdict"] == smuggle.VULN, by["cl_te_timing"]
        assert "waiting" in by["cl_te_timing"]["detail"] or\
               "delayed" in by["cl_te_timing"]["detail"]
        assert by["cl_te_timing"]["evidence"].startswith("POST")
    finally:
        _stop_lab(loop, server)


def test_te_cl_lab_is_caught_by_differential_and_backend_log():
    lab, loop, server = _start_lab("TE.CL", 5067)
    try:
        results = run(smuggle.run_smuggle(
            "http://127.0.0.1:5067", probes=["te_cl_differential"], timeout=4.0))
        by = {r["probe"]: r for r in results}
        assert by["te_cl_differential"]["verdict"] == smuggle.VULN,\
            by["te_cl_differential"]
        # the physical proof: the backend saw the smuggled path
        smuggled = [p for _, p in lab.back_log if "myproxy-smuggle" in p]
        assert smuggled, f"backend never saw the smuggled request: {lab.back_log}"
        assert smuggled[0] in by["te_cl_differential"]["evidence"]
    finally:
        _stop_lab(loop, server)


def test_obfuscation_probe_fires_on_cl_te_lab():
    lab, loop, server = _start_lab("CL.TE", 5068)
    try:
        results = run(smuggle.run_smuggle(
            "http://127.0.0.1:5068", probes=["te_obfuscation"], timeout=4.0))
        by = {r["probe"]: r for r in results}
        assert by["te_obfuscation"]["verdict"] == smuggle.VULN,\
            by["te_obfuscation"]
    finally:
        _stop_lab(loop, server)


# ------------------------------------------------- correctly-framed server
class _Plain(BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"plain ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(n)
        b = b"plain post ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def test_plain_server_is_not_flagged():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Plain)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        results = run(smuggle.run_smuggle(
            f"http://127.0.0.1:{port}", timeout=3.0))
        by = {r["probe"]: r for r in results}
        assert by["baseline"]["verdict"] == smuggle.SAFE
        # a single-hop correctly-framed server answers everything promptly
        assert by["cl_te_timing"]["verdict"] == smuggle.SAFE,\
            by["cl_te_timing"]
        assert by["te_obfuscation"]["verdict"] == smuggle.SAFE,\
            by["te_obfuscation"]
        # differential may not report a smuggled 404
        assert by["te_cl_differential"]["verdict"] != smuggle.VULN,\
            by["te_cl_differential"]
    finally:
        srv.shutdown()


def test_baseline_failure_is_reported():
    results = run(smuggle.run_smuggle("http://127.0.0.1:59999", timeout=1.0))
    assert results[0]["probe"] == "baseline"
    assert results[0]["verdict"] == smuggle.ERROR
