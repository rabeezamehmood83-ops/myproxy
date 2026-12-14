"""Sealed traffic store —  (red-team order item G: "加密 vault").

The threat: project.db leaves the machine (cloud-synced folder, stolen
laptop, an evidence zip someone uploads).  proved the EVIDENCE
chain is tamper-evident and anchored; but the raw traffic — request and
response bodies, session cookies in headers — sat as PLAINTEXT SQLite
rows. The vault stores digests only, grants encrypt their session blobs,
yet the traffic store itself was the one unsealed surface.

The seal:
  * AES-256-GCM, key in `.traffickey` (mode 0600) next to the DB — same
    trust model as .vaultkey: the DB ALONE (a backup, a copy, a sync
    artifact) is inert; on the operator's own machine traffic reads and
    searches work exactly as before.
  * Writes: the four sensitive history columns + ws payloads are sealed
    before INSERT (prefix `enc1:t:` text / `enc1:b:` bytes).
  * Reads: TRANSPARENT — the connection row factory decrypts any value
    carrying the prefix, so every existing reader (console, exporter,
    scanner, grants harvest, docket samples) keeps working unchanged.
  * Reads without the key: a visible sentinel, never a crash, never a
    silent lie.
  * The FTS index is contentless (it stores tokens, not text) and is fed
    credential-REDACTED input: searching still finds markers and page
    content, but passwords, session cookies and authorization headers
    never become index tokens.

An old database (plaintext rows) stays fully readable: anything without
the prefix passes through untouched — migration is write-time, never a
destructive rewrite.
"""
import base64
import hashlib
import hmac as _hmac
import os
import re
import secrets
import sqlite3

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _HAVE_AESGCM = True
except Exception:                                    # pragma: no cover
    AESGCM = None
    _HAVE_AESGCM = False

T_KEY = "t"                                        # sealed TEXT marker
B_KEY = "b"                                        # sealed BYTES marker
_PREFIX = "enc1:"
SENTINEL_T = "[sealed — traffic key unavailable]"
SENTINEL_B = SENTINEL_T.encode("utf-8", "replace")

_KEY: bytes | None = None
_KEY_MISSING = False


def key_path() -> str:
    from . import db
    return os.path.join(os.path.dirname(os.path.abspath(db.DB_PATH)),
                        ".traffickey")


def load_key() -> bytes | None:
    """Load (or create) the traffic-sealing key. Returns None only when
    the key exists on disk but cannot be read — decrypt must then fail
    visibly instead of minting a NEW key that would orphan old rows."""
    global _KEY, _KEY_MISSING
    if _KEY is not None:
        return _KEY
    p = key_path()
    if os.path.exists(p):
        try:
            raw = open(p, "rb").read()
            # stored as raw 32 bytes, or hex — accept both
            key = raw if len(raw) == 32 else bytes.fromhex(raw.decode())[:32]
            if len(key) == 32:
                _KEY = key
                _KEY_MISSING = False
                return _KEY
        except Exception:
            pass
        _KEY_MISSING = True
        return None
    if not _HAVE_AESGCM:
        _KEY_MISSING = True
        return None
    key = secrets.token_bytes(32)
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        os.chmod(p, 0o600)
    except OSError:
        _KEY_MISSING = True
        return None
    _KEY = key
    _KEY_MISSING = False
    return _KEY


def reset_key_cache():
    """Tests swap databases — drop the cached key."""
    global _KEY, _KEY_MISSING
    _KEY = None
    _KEY_MISSING = False


def enabled() -> bool:
    return _KEY is not None


def _keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Fallback when `cryptography` is absent: the same XOR+HMAC scheme the
    grant secrets already use (grants._keystream) — weaker than GCM but
    keeps the seal functional on dependency-starved installs."""
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = _hmac.new(key, nonce + counter.to_bytes(4, "big"),
                          hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    ks = bytes(out[:len(data)])
    ct = bytes(a ^ b for a, b in zip(data, ks))
    mac = _hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return ct + mac


def seal(value) -> str | bytes:
    """Seal one value. Returns the prefixed blob (str). Non-sensitive
    shapes pass through unchanged (defensive: callers may pass None)."""
    if value is None:
        return value
    key = load_key()
    if key is None:
        return value                     # sealing unavailable: store as-is
    nonce = secrets.token_bytes(12)
    if isinstance(value, bytes):
        pt = value
        marker = B_KEY
    else:
        pt = str(value).encode("utf-8")
        marker = T_KEY
    if _HAVE_AESGCM:
        ct = AESGCM(key).encrypt(nonce, pt, None)
    else:
        ct = _keystream_xor(key, nonce, pt)
    return _PREFIX + marker + ":" + base64.b64encode(nonce + ct).decode()


def unseal(value):
    """Decrypt one stored value. Plaintext (unprefixed) passes through.
    A sealed value without the key becomes the visible sentinel."""
    if not isinstance(value, (str, bytes)) or value is None:
        return value
    if isinstance(value, bytes):
        if not value.startswith(_PREFIX.encode()):
            return value
        v = value.decode("utf-8", "replace")
    else:
        if not value.startswith(_PREFIX):
            return value
        v = value
    try:
        marker, _, payload = v[len(_PREFIX):].partition(":")
        raw = base64.b64decode(payload, validate=True)
    except Exception:
        return SENTINEL_T
    key = load_key()
    if key is None:
        return SENTINEL_B if marker == B_KEY else SENTINEL_T
    nonce, ct = raw[:12], raw[12:]
    try:
        if _HAVE_AESGCM:
            pt = AESGCM(key).decrypt(nonce, ct, None)
        else:
            pt = _keystream_xor(key, nonce, ct[:-16])
            want = _hmac.new(key, nonce + ct[:-16],
                             hashlib.sha256).digest()[:16]
            if not _hmac.compare_digest(want, ct[-16:]):
                raise ValueError("MAC mismatch")
    except Exception:
        return SENTINEL_B if marker == B_KEY else SENTINEL_T
    return pt if marker == B_KEY else pt.decode("utf-8", "replace")


# ------------------------------------------------------------- row factory
class PlainRow:
    """Drop-in sqlite3.Row replacement: identical access contract, with
    sealed values decrypted on the way out."""
    __slots__ = ("_cols", "_vals", "_map")

    def __init__(self, cols, vals):
        self._cols = tuple(cols)
        self._vals = tuple(vals)
        self._map = dict(zip(self._cols, self._vals))

    def keys(self):
        return self._cols

    def __len__(self):
        return len(self._vals)

    def __iter__(self):
        return iter(self._vals)

    def __contains__(self, key):
        return key in self._map

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._vals[key]
        return self._map[key]

    def get(self, key, default=None):
        return self._map.get(key, default)


def row_factory(cursor, row):
    cols = [d[0] for d in cursor.description or []]
    return PlainRow(cols, [unseal(v) for v in row])


# ------------------------------------------------------- FTS redaction
_HDR_SECRET = re.compile(
    r"(?im)^((?:cookie|authorization|proxy-authorization|x-api-key|"
    r"x-auth-token|x-csrf-token|x-session|set-cookie)\s*:).*$")
_JSON_SECRET = re.compile(
    r"(?i)(\"(?:password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|"
    r"secret|api[_-]?key|apikey|session(?:_id)?)\"\s*:\s*\")(?:[^\"\\]|\\.)*(\")")
_QUERY_SECRET = re.compile(
    r"(?i)((?:password|passwd|pwd|token|access[_-]?token|secret|api[_-]?key|"
    r"apikey|session(?:_id)?|sig|signature)=)([^&\s\"']*)")


def redact_url_for_index(url: str) -> str:
    """URLs enter the index with ALL query VALUES redacted (keys stay
    searchable): a URL query is the classic secret-bearing slot, and the
    index tokens are enumerable from the raw file. Body text keeps the
    narrower redact_for_index() rules — body values stay searchable."""
    if not url or "?" not in url:
        return url
    head, _, qs = url.partition("?")
    out = []
    for part in qs.split("&"):
        k, _, v = part.partition("=")
        out.append(k + ("=[redacted]" if (v or "=" in part) else ""))
    return head + "?" + "&".join(out)


def redact_for_index(text: str) -> str:
    """Strip credential VALUES before text enters the FTS index. The index
    is contentless (no retrievable text) but its TOKENS are enumerable from
    the raw file — so the values themselves must never reach it."""
    if not text:
        return text
    out = _HDR_SECRET.sub(r"\1 [redacted]", text)
    out = _JSON_SECRET.sub(r"\1[redacted]\2", out)
    out = _QUERY_SECRET.sub(r"\1[redacted]", out)
    return out
