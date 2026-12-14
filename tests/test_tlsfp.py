"""
JA4 fingerprinting — spec behaviour on synthetic hellos, integration with
mitmproxy's real ClientHello parser, and the curl_cffi impersonation path.
"""
import asyncio
import hashlib
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backend import tlsfp


class FakeHello:
    """Duck-typed stand-in for mitmproxy tls.ClientHello."""

    def __init__(self, ciphers, exts, alpn=(), sni="example.com"):
        self.cipher_suites = ciphers
        self.extensions = exts          # [(type, raw_body_bytes)]
        self.alpn_protocols = list(alpn)
        self.sni = sni


def _u16s(*vals) -> bytes:
    return b"".join(struct.pack(">H", v) for v in vals)


def _lenpref(*vals) -> bytes:
    body = _u16s(*vals)
    return struct.pack(">H", len(body)) + body


def _vers(*vals) -> bytes:
    """supported_versions body: <u8 len><u16 versions> (RFC 8446 4.2.1).
    : these tests used to encode it with a u16 length — the same wire
    mistake the parser made, so both were wrong together and agreed."""
    body = _u16s(*vals)
    return struct.pack(">B", len(body)) + body


BASE_CIPHERS = [0x1301, 0x1302, 0xC02B, 0xC02F]
BASE_EXTS = [
    (0x000D, _lenpref(0x0403, 0x0804, 0x0401)),          # signature_algorithms
    (0x000A, _lenpref(0x1301, 0xC02B)),                   # supported_groups
    (0x002B, _vers(0x0304, 0x0303)),                      # supported_versions
]


def test_basic_shape_and_determinism():
    ch = FakeHello(BASE_CIPHERS, BASE_EXTS, alpn=[b"h2", b"http/1.1"])
    fp1 = tlsfp.ja4_of_client_hello(ch)
    fp2 = tlsfp.ja4_of_client_hello(ch)
    assert fp1 == fp2
    # t + 13 + d + 04 ciphers + 03 extensions + h2
    assert fp1.startswith("t13d0403h2_"), fp1
    a, b, c = fp1.split("_")
    assert len(b) == 12 and len(c) == 12
    int(b, 16), int(c, 16)                      # hex hashes


def test_sni_flag_and_grease_removal():
    ch = FakeHello(BASE_CIPHERS, BASE_EXTS, alpn=[b"h2"])
    d = tlsfp.ja4_of_client_hello(ch)
    i = tlsfp.ja4_of_client_hello(
        FakeHello(BASE_CIPHERS, BASE_EXTS, alpn=[b"h2"], sni=None))
    assert d[3] == "d" and i[3] == "i"
    # same everything else → identical hashes, different sni flag only
    assert d[5:] == i[5:] and d[:3] == i[:3]

    grease = 0x0A0A
    ch2 = FakeHello(BASE_CIPHERS + [grease],
                    BASE_EXTS + [(grease, b"\x00\x00")], alpn=[b"h2"])
    assert tlsfp.ja4_of_client_hello(ch2) == d, "GREASE must not change JA4"


def test_cipher_and_extension_hashes_track_content():
    ch = FakeHello(BASE_CIPHERS, BASE_EXTS, alpn=[b"h2"])
    ch2 = FakeHello(BASE_CIPHERS[:2], BASE_EXTS, alpn=[b"h2"])
    f1, f2 = tlsfp.ja4_of_client_hello(ch), tlsfp.ja4_of_client_hello(ch2)
    assert f1.split("_")[1] != f2.split("_")[1], "cipher list → b hash"
    assert f1.split("_")[2] == f2.split("_")[2], "ext list unchanged → c hash"

    ch3 = FakeHello(BASE_CIPHERS, BASE_EXTS + [(0x0017, b"\x00\x00")],
                    alpn=[b"h2"])
    f3 = tlsfp.ja4_of_client_hello(ch3)
    assert f3.split("_")[2] != f1.split("_")[2], "new extension → c hash"
    assert f3[6:8] == "04", "extension count must tick 03→04"


def test_alpn_mapping_and_absence():
    assert tlsfp.alpn_char([b"h2", b"http/1.1"]) == "h2"
    assert tlsfp.alpn_char([b"http/1.1"]) == "h1"
    assert tlsfp.alpn_char([]) == "00"
    ch = FakeHello(BASE_CIPHERS, BASE_EXTS)          # no ALPN at all
    assert tlsfp.ja4_of_client_hello(ch)[8:10] == "00"


def test_version_from_supported_versions():
    ch13 = FakeHello(BASE_CIPHERS, BASE_EXTS)        # 0x0304 present
    assert tlsfp.tls_version_char(ch13) == "13"
    ch12 = FakeHello(BASE_CIPHERS, [
        (0x000D, BASE_EXTS[0][1]),
        (0x000A, BASE_EXTS[1][1]),
        (0x002B, _vers(0x0303)),
    ])
    assert tlsfp.tls_version_char(ch12) == "12"
    chnone = FakeHello(BASE_CIPHERS, [BASE_EXTS[0], BASE_EXTS[1]])
    assert tlsfp.tls_version_char(chnone) == "12"    # sane fallback


def test_explain_breaks_it_down():
    ch = FakeHello(BASE_CIPHERS, BASE_EXTS, alpn=[b"h2"])
    fp = tlsfp.ja4_of_client_hello(ch)
    d = tlsfp.explain(fp)
    assert d["tls"] == "TLS 1.3" and d["alpn"] == "HTTP/2"
    assert d["ciphers"] == 4 and d["extensions"] == 3
    assert d["sni"] == "SNI (domain)"


# ------------------------- mitmproxy parser integration --------------------
def _raw_client_hello() -> bytes:
    """Build a real ClientHello byte stream (handshake header included)."""
    ciphers = _lenpref(0x1301, 0x1302, 0xC02B, 0xC02F)
    exts = b""
    exts += struct.pack(">HH", 0x0000, 0)            # SNI placeholder replaced below
    sni_host = b"target.example"
    sni_body = (struct.pack(">BH", 0, len(sni_host)) + sni_host)
    sni_list = struct.pack(">H", len(sni_body)) + sni_body
    exts = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    exts += struct.pack(">HH", 0x000D, len(_lenpref(0x0403, 0x0804, 0x0401))) + _lenpref(0x0403, 0x0804, 0x0401)
    exts += struct.pack(">HH", 0x000A, len(_lenpref(0x1301, 0xC02B))) + _lenpref(0x1301, 0xC02B)
    exts += struct.pack(">HH", 0x002B, len(_vers(0x0304, 0x0303))) + _vers(0x0304, 0x0303)
    alpn_entries = (struct.pack(">B", 2) + b"h2" + struct.pack(">B", 8)
                    + b"http/1.1")
    alpn_list = struct.pack(">H", len(alpn_entries)) + alpn_entries
    exts += struct.pack(">HH", 0x0010, len(alpn_list)) + alpn_list
    body = (struct.pack(">H", 0x0303) + b"\x11" * 32 + b"\x00"
            + ciphers + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    return b"\x01" + struct.pack(">I", len(body))[1:] + body


def test_mitmproxy_client_hello_integration():
    from mitmproxy.tls import ClientHello
    # mitmproxy feeds the handshake message WITHOUT the 4-byte header
    # (see mitmproxy/proxy/layers/tls.py: ClientHello(client_hello[4:]))
    ch = ClientHello(_raw_client_hello()[4:])
    assert ch.sni == "target.example"
    assert ch.alpn_protocols == [b"h2", b"http/1.1"]
    fp = tlsfp.ja4_of_client_hello(ch)
    # 4 ciphers; 5 extensions — JA4 counts SNI and ALPN (it only leaves
    # them out of the hash)
    assert fp.startswith("t13d0405h2_"), fp
    # matches the same fingerprint computed from the fields directly
    fake = FakeHello([0x1301, 0x1302, 0xC02B, 0xC02F],
                     [(0x0000, b""),
                      (0x000D, _lenpref(0x0403, 0x0804, 0x0401)),
                      (0x000A, _lenpref(0x1301, 0xC02B)),
                      (0x002B, _vers(0x0304, 0x0303)),
                      (0x0010, b"")],
                     alpn=[b"h2", b"http/1.1"], sni="target.example")
    assert fp == tlsfp.ja4_of_client_hello(fake)


# ------------------------- curl_cffi impersonation -------------------------
class _H(BaseHTTPRequestHandler):
    def do_GET(self):
        # echo the path so reflection probes have something to find
        b = f"impersonated ok {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def test_repeater_impersonated_send():
    from backend import repeater
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    raw = f"GET /x HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"
    try:
        res = asyncio.run(repeater.send(raw, "http", impersonate="chrome"))
        assert res["status"] == 200, res
        assert "impersonated ok" in res["response"]
        assert res.get("impersonated") == "chrome"
        # plain path still works
        res2 = asyncio.run(repeater.send(raw, "http"))
        assert res2["status"] == 200 and "impersonated" not in res2
    finally:
        srv.shutdown()


def test_scanner_impersonated_scan():
    from backend import active
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    raw = f"GET /?q=zzprobe HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"
    try:
        findings = asyncio.run(active.run_scan(
            raw, "http", probes=["xss", "reflect"], delay=0.0,
            impersonate="chrome"))
        # the reflect probe must still fire — impersonation changes the TLS
        # stack, not the probe logic
        assert any(f["probe"] == "reflect" for f in findings), findings
    finally:
        srv.shutdown()
