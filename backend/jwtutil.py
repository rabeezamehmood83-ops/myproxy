"""
JWT toolkit — decode, verify (HS256), re-sign and tamper ("alg: none").

Pure stdlib. This is the kind of thing Burp only gets via the JWT4B extension;
here it is first-class, with the attack primitives testers actually need.
"""
import base64
import hashlib
import hmac
import json


class JWTError(ValueError):
    pass


def _b64url_decode(part: str) -> bytes:
    if not part:
        return b""
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def split(token: str) -> dict:
    """Split a JWT into header / payload / signature parts (no verification)."""
    token = token.strip()
    bits = token.split(".")
    if len(bits) != 3:
        raise JWTError("not a JWT (expected header.payload.signature)")
    try:
        header = json.loads(_b64url_decode(bits[0]) or b"{}")
        payload = json.loads(_b64url_decode(bits[1]) or b"{}")
    except json.JSONDecodeError as e:
        raise JWTError(f"malformed JSON segment: {e}") from e
    return {
        "header": header, "payload": payload,
        "signature": _b64url_decode(bits[2]),
        "signed_part": f"{bits[0]}.{bits[1]}",
        "parts": bits,
    }


def decode(token: str) -> dict:
    """Decode + annotate: exp/iat in human time, expired flag, signature hex."""
    import time
    info = split(token)
    info["signature_hex"] = info.pop("signature").hex()
    info.pop("parts", None)
    now = int(time.time())
    for claim in ("exp", "iat", "nbf"):
        v = info["payload"].get(claim)
        if isinstance(v, (int, float)):
            info["payload"][f"{claim}_human"] = time.strftime(
                "%Y-%m-%d %H:%M:%S UTC", time.gmtime(v))
    info["expired"] = isinstance(info["payload"].get("exp"), (int, float))\
        and info["payload"]["exp"] < now
    info["alg"] = info["header"].get("alg", "?")
    return info


def verify_hs256(token: str, secret: str) -> bool:
    """Check an HS256 signature with the given secret."""
    info = split(token)
    if info["header"].get("alg") != "HS256":
        return False
    expected = hmac.new(secret.encode(), info["signed_part"].encode(),
                        hashlib.sha256).digest()
    return hmac.compare_digest(expected, info["signature"])


def resign_hs256(token: str, secret: str,
                 new_header: dict | None = None,
                 new_payload: dict | None = None) -> str:
    """Re-sign a token (optionally with edited header/payload) as HS256."""
    info = split(token)
    header = new_header if new_header is not None else info["header"]
    header = dict(header)
    header["alg"] = "HS256"
    payload = new_payload if new_payload is not None else info["payload"]
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


def alg_none(token: str, new_payload: dict | None = None) -> str:
    """Produce an `alg: none` token — classic JWT attack, empty signature."""
    info = split(token)
    header = {"alg": "none", "typ": "JWT"}
    if "kid" in info["header"]:
        header["kid"] = info["header"]["kid"]
    payload = new_payload if new_payload is not None else info["payload"]
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    return f"{h}.{p}."
