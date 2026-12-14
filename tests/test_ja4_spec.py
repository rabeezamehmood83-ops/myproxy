"""JA4 must match the FoxIO specification byte for byte.

Reference: the Chrome ClientHello from the FoxIO JA4 README —
    t13d1516h2_8daaf6152771_e5627efa2ab1
Field finding 2026-11-18: myproxy produced t12d1515h2_acb858a92679_… for the
same browser (wire-order hashes, ',' instead of '_', SNI/ALPN left out of the
count, supported_versions parsed with a 2-byte length → TLS 1.3 read as 1.2).
"""
import random
import struct

from backend import tlsfp


class Hello:
    def __init__(self, ciphers, exts, alpn, sni="example.com"):
        self.cipher_suites, self.extensions = ciphers, exts
        self.alpn_protocols, self.sni = alpn, sni


def _u16list(*v):          # <u16 len><u16...>   (signature_algorithms etc.)
    body = b"".join(struct.pack(">H", x) for x in v)
    return struct.pack(">H", len(body)) + body


def _versions(*v):         # <u8 len><u16...>    (supported_versions, RFC 8446)
    body = b"".join(struct.pack(">H", x) for x in v)
    return struct.pack(">B", len(body)) + body


CHROME_CIPHERS = [0x1A1A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C,
                  0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D,
                  0x002F, 0x0035]
SIG = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)


def _chrome_exts():
    return [(0x0000, b""), (0x0017, b""), (0xFF01, b"\x00"), (0x000A, b""),
            (0x000B, b""), (0x0023, b""), (0x0010, b""), (0x0005, b""),
            (0x000D, _u16list(*SIG)), (0x0012, b""), (0x0033, b""),
            (0x002D, b""), (0x002B, _versions(0x7A7A, 0x0304, 0x0303)),
            (0x001B, b""), (0x4469, b""), (0x0015, b"")]


REFERENCE = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_reference_chrome_fingerprint():
    exts = [(0x2A2A, b"")] + _chrome_exts() + [(0x3A3A, b"\x00")]
    ch = Hello(CHROME_CIPHERS, exts, [b"h2", b"http/1.1"])
    assert tlsfp.ja4_of_client_hello(ch) == REFERENCE


def test_extension_order_does_not_matter():
    # Chrome randomises extension order per connection; JA4 is order-free
    rng = random.Random(7)
    for _ in range(20):
        exts = _chrome_exts()
        rng.shuffle(exts)
        ciphers = CHROME_CIPHERS[:]
        rng.shuffle(ciphers)
        assert tlsfp.ja4_of_client_hello(
            Hello(ciphers, exts, [b"h2", b"http/1.1"])) == REFERENCE


def test_supported_versions_u8_length():
    ch = Hello([0x1301], [(0x002B, _versions(0x0304, 0x0303))], [])
    assert tlsfp.tls_version_char(ch) == "13"
    ch12 = Hello([0xC02F], [(0x002B, _versions(0x0303))], [])
    assert tlsfp.tls_version_char(ch12) == "12"


def test_alpn_uses_first_value_as_sent():
    assert tlsfp.alpn_char([b"http/1.1", b"h2"]) == "h1"
    assert tlsfp.alpn_char([b"h2", b"http/1.1"]) == "h2"
    assert tlsfp.alpn_char([b"h3"]) == "h3"
    assert tlsfp.alpn_char([]) == "00"


def test_no_signature_algorithms_no_underscore():
    import hashlib
    ch = Hello([0x1301], [(0x000A, b""), (0x0017, b"")], [])
    c = tlsfp.ja4_of_client_hello(ch).split("_")[2]
    assert c == hashlib.sha256(b"000a,0017").hexdigest()[:12]


def test_empty_lists_are_zero_hashes():
    ch = Hello([], [], [], sni=None)
    assert tlsfp.ja4_of_client_hello(ch) == "t12i000000_000000000000_000000000000"


def test_real_python_client_hello_is_tls13():
    import ssl
    from mitmproxy.proxy.layers.tls import parse_client_hello
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx.wrap_bio(i, o, server_hostname="example.com")
    try:
        s.do_handshake()
    except ssl.SSLWantReadError:
        pass
    fp = tlsfp.ja4_of_client_hello(parse_client_hello(o.read()))
    assert fp.startswith("t13d"), fp
