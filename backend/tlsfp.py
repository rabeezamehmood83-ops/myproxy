"""
JA4 TLS client fingerprinting (FoxIO's JA4 spec) — who is on the other end?

JA4 fingerprints the TLS ClientHello: protocol+version+SNI+counts+ALPN, a
SHA-256 of the cipher list and a SHA-256 of the extension list + signature
algorithms. Browsers, curl, Python, Burp and every pentest tool have a
distinct, stable JA4 — so myproxy stamps every captured flow with the JA4 of
the CLIENT that made it:

  * recognise what is talking to the target (browser? scanner? script?)
  * spot tools impersonating a browser at the HTTP layer but not at TLS
  * pair with Repeater/Scanner impersonation (curl_cffi) to LOOK like the
    browser you claim to be

Implemented from the FoxIO JA4 specification:
  a = t + <tls 13|12|11|10> + <d|i> + <cc> + <ec> + <alpn>
      tls   = highest supported_versions entry (GREASE ignored), else the
              legacy client_version
      cc/ec = cipher/extension counts, GREASE removed, capped at "99";
              the extension count INCLUDES SNI and ALPN
      alpn  = first + last character of the FIRST ALPN value as sent
              ("h2"→"h2", "http/1.1"→"h1"); none → "00"
  b = sha256(",".join(SORTED ciphers %04x, GREASE removed))[:12]
  c = sha256(",".join(SORTED extensions %04x, GREASE/SNI/ALPN removed)
             + "_" + ",".join(signature_algorithms %04x, ORIGINAL order))[:12]
      (no "_" part when there are no signature algorithms)
  empty list → "000000000000"
  result = f"{a}_{b}_{c}"   e.g. t13d1516h2_8daaf6152771_e5627efa2ab1
  (that reference Chrome hello is a regression test: tests/test_ja4_spec.py)

 field correct (2026-11-18): the previous version hashed ciphers and
extensions in wire order, joined signature algorithms with "," instead of
"_", left SNI/ALPN out of the extension count, picked the alphabetically
first ALPN, and parsed supported_versions with a 2-byte length (it is a
1-byte length on the wire) — so every TLS 1.3 browser read as "t12" and no
fingerprint matched published JA4 values.

No eval, no external dependencies — hashlib + struct only.
"""
import hashlib
import struct

# GREASE values (RFC 8701) — 0x?a?a pattern with the ? nibbles equal
_GREASE = {0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
           0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA}

_EXT_SNI = 0x0000
_EXT_ALPN = 0x0010
_EXT_SUPPORTED_VERSIONS = 0x002B
_EXT_SIGNATURE_ALGORITHMS = 0x000D

_ALPN_ABBR = {"http/1.1": "h1", "http/2": "h2", "h2": "h2", "h3": "h3",
              "doq": "do", "spdy/3.1": "s1"}


def _is_grease(v: int) -> bool:
    return v in _GREASE


def _u16_list(raw: bytes) -> list[int]:
    """Parse a TLS extension body of '<u16 len><u16 entries...>'."""
    if not raw or len(raw) < 2:
        return []
    n = struct.unpack(">H", raw[:2])[0]
    out = []
    for i in range(2, min(2 + n, len(raw) - 1), 2):
        out.append(struct.unpack(">H", raw[i:i + 2])[0])
    return out


def _versions(raw: bytes) -> list[int]:
    """ClientHello supported_versions body: <u8 len><u16 versions...>
    (RFC 8446 4.2.1 — ProtocolVersion versions<2..254>)."""
    if not raw:
        return []
    n = raw[0]
    body = raw[1:1 + n]
    return [struct.unpack(">H", body[i:i + 2])[0]
            for i in range(0, len(body) - 1, 2)]


def tls_version_char(cipher_hello) -> str:
    """'13' / '12' / '11' / '10' from supported_versions (highest wins),
    falling back to the legacy client_version field, else TLS 1.2."""
    best = None
    for etype, body in getattr(cipher_hello, "extensions", []) or []:
        if etype == _EXT_SUPPORTED_VERSIONS:
            for v in _versions(body):
                if _is_grease(v):
                    continue
                if v in (0x0304, 0x0303, 0x0302, 0x0301, 0x0300):
                    if best is None or v > best:
                        best = v
    if best is not None:
        return {0x0304: "13", 0x0303: "12", 0x0302: "11",
                0x0301: "10", 0x0300: "10"}[best]
    legacy = getattr(cipher_hello, "client_version", None)
    if legacy is not None:
        major, minor = (legacy >> 8) & 0xFF, legacy & 0xFF
        if major == 3:
            return {4: "13", 3: "12", 2: "11", 1: "10", 0: "10"}.get(minor, "12")
    return "12"


def alpn_char(alpn_protocols) -> str:
    """First and last character of the FIRST ALPN value as sent; '00' when
    absent. Non-alphanumeric edge bytes → first/last hex digit of the value."""
    vals = [p for p in (alpn_protocols or []) if p]
    if not vals:
        return "00"
    first = vals[0]
    if isinstance(first, str):
        first = first.encode("latin-1")
    lo, hi = first[:1], first[-1:]
    if lo.isalnum() and hi.isalnum() and lo.isascii() and hi.isascii():
        return (lo + hi).decode().lower()
    h = first.hex()
    return h[0] + h[-1]


def _h12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text\
        else "000000000000"


def ja4_of_client_hello(ch) -> str:
    """JA4 string from a mitmproxy tls.ClientHello (duck-typed: needs
    cipher_suites, extensions, alpn_protocols, sni)."""
    ciphers = [c for c in (ch.cipher_suites or []) if not _is_grease(c)]
    all_exts = [t for t, _ in (ch.extensions or []) if not _is_grease(t)]
    hashed_exts = sorted(t for t in all_exts if t not in (_EXT_SNI, _EXT_ALPN))
    sig_algs = []
    for t, body in (ch.extensions or []):
        if t == _EXT_SIGNATURE_ALGORITHMS:
            sig_algs = [s for s in _u16_list(body) if not _is_grease(s)]
            break

    ver = tls_version_char(ch)
    sni = "d" if (getattr(ch, "sni", None) or "").strip() else "i"
    alpn = alpn_char(getattr(ch, "alpn_protocols", []) or [])
    a = (f"t{ver}{sni}{min(len(ciphers), 99):02d}"
         f"{min(len(all_exts), 99):02d}{alpn}")

    b = _h12(",".join(f"{c:04x}" for c in sorted(ciphers)))

    c_src = ",".join(f"{t:04x}" for t in hashed_exts)
    if sig_algs:
        c_src += "_" + ",".join(f"{x:04x}" for x in sig_algs)
    c = _h12(c_src)
    return f"{a}_{b}_{c}"


def explain(ja4: str) -> dict:
    """Human-readable breakdown of a JA4 string for the UI."""
    try:
        proto, rest = ja4[0], ja4[1:]
        ver = rest[:2]
        sni = rest[2]
        cc = int(rest[3:5])
        ec = int(rest[5:7])
        alpn = rest[7:9]
        return {"protocol": {"t": "TCP/TLS", "q": "QUIC"}.get(proto, proto),
                "tls": {"13": "TLS 1.3", "12": "TLS 1.2", "11": "TLS 1.1",
                        "10": "TLS 1.0"}.get(ver, ver),
                "sni": {"d": "SNI (domain)", "i": "no SNI (IP)"}.get(sni, sni),
                "ciphers": cc, "extensions": ec,
                "alpn": {"h2": "HTTP/2", "h1": "HTTP/1.1", "h3": "HTTP/3",
                         "00": "none"}.get(alpn, alpn)}
    except (ValueError, IndexError):
        return {}
