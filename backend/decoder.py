"""
Decoder — pure text transforms the UI can chain (e.g. URL-decode then Base64).

Each operation is a pure function, so they are trivial to unit-test and to
apply in sequence. Everything is wrapped so a bad input shows an error instead
of crashing the request.
"""
import base64
import binascii
import calendar
import codecs
import gzip
import hashlib
import html
import json
import time
import urllib.parse

OPS = {
    "url_encode":  lambda s: urllib.parse.quote(s, safe=""),
    "url_decode":  urllib.parse.unquote,
    "b64_encode":  lambda s: base64.b64encode(s.encode()).decode(),
    # Pad to a multiple of 4 so sloppy input still decodes.
    "b64_decode":  lambda s: base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace"),
    "b64url_encode": lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
    "b64url_decode": lambda s: base64.urlsafe_b64decode(
        s + "=" * (-len(s) % 4)).decode("utf-8", "replace"),
    "hex_encode":  lambda s: s.encode().hex(),
    "hex_decode":  lambda s: binascii.unhexlify(s).decode("utf-8", "replace"),
    "bin_encode":  lambda s: " ".join(format(b, "08b") for b in s.encode()),
    "bin_decode":  lambda s: "".join(
        chr(int(b, 2)) for b in s.split()).encode("latin-1").decode("utf-8", "replace"),
    "html_encode": html.escape,
    "html_decode": html.unescape,
    "rot13":       lambda s: codecs.encode(s, "rot_13"),
    "gzip_decode": lambda s: gzip.decompress(
        base64.b64decode(s + "=" * (-len(s) % 4))).decode("utf-8", "replace"),
    "md5":         lambda s: hashlib.md5(s.encode()).hexdigest(),
    "sha1":        lambda s: hashlib.sha1(s.encode()).hexdigest(),
    "sha256":      lambda s: hashlib.sha256(s.encode()).hexdigest(),
    "sha512":      lambda s: hashlib.sha512(s.encode()).hexdigest(),
    "jwt_decode":  lambda s: _jwt_decode(s),
    "unix_to_utc": lambda s: time.strftime(
        "%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(float(str(s).strip())))),
    # UTC means UTC: parse with calendar.timegm, NOT local mktime — local
    # time made "1970-01-01 00:00:00" read as -18000 on a UTC+5 machine.
    "utc_to_unix": lambda s: str(calendar.timegm(
        time.strptime(str(s).strip(), "%Y-%m-%d %H:%M:%S"))),
}


def _b64url(part: str) -> str:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "replace")


def _jwt_decode(token: str) -> str:
    """Split a JWT on '.', Base64URL-decode header and payload, pretty-print."""
    bits = token.strip().split(".")
    if len(bits) < 2:
        raise ValueError("not a JWT (expected header.payload.signature)")
    header = json.loads(_b64url(bits[0]))
    payload = json.loads(_b64url(bits[1]))
    return json.dumps({"header": header, "payload": payload}, indent=2)


def run(chain: list, text: str) -> str:
    """Apply each operation in `chain` left-to-right."""
    for op in chain:
        fn = OPS.get(op)
        if fn is None:
            return f"Unknown operation: {op}"
        try:
            text = fn(text)
        except Exception as e:  # friendly error, never crash
            return f"[{op} failed: {e}]"
    return text


def smart_decode(text: str) -> list:
    """Try each reversible decoder and return the ones that give readable text."""
    out = []
    for name in ("url_decode", "b64_decode", "b64url_decode", "hex_decode",
                 "bin_decode", "html_decode", "rot13", "jwt_decode"):
        try:
            result = OPS[name](text)
        except Exception:
            continue
        printable = sum(c.isprintable() or c in "\n\t" for c in result)
        if result and result != text and printable / max(len(result), 1) > 0.9:
            out.append({"op": name, "result": result})
    return out
