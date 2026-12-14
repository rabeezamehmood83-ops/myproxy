"""
Evidence Vault — the append-only, tamper-evident memory of what was
PROVEN true about the targets you test.

This is the implementation of the verification doctrine:

  * Every finding, confirmation, verification and grant decision lands here
    as a RECORD: {seq, ts, type, payload, prev_hash, hash, sig}.
  * hash  = SHA-256 over the canonical record + the previous record's hash
    → the chain makes silent edits impossible (any rewrite breaks every
    hash after it).
  * sig   = an Ed25519 signature over the hash, made with a key that never
    leaves this machine → a third party holding only the PUBLIC key can
    verify the whole chain offline. Trust nothing, recompute everything.
  * Records are never updated or deleted (the table is append-only; the
    explicit wipe lives behind a separate endpoint for tests only).

Key management (honest threat model):
  * The signing key is written to `<db dir>/.vaultkey` with mode 0600 —
    deliberately NOT inside project.db, so the database alone is not enough
    to forge history.
  * The UI shows the public-key fingerprint (sha256, first 16 hex). Pin it
    somewhere external (a signed note, a repo commit) and the exported
    evidence bundles can be verified by anyone, forever, without myproxy.
  * If `cryptography` is missing we degrade to an HMAC-SHA256 chain key —
    still tamper-evident, just not third-party verifiable (recorded as
    key_type "hmac" in the vault info).
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from . import db

RECORD_TYPES = (
    "genesis",            # vault created
    "finding",            # a finding entered the docket
    "finding_state",      # docket state transition (confirmed/exported/...)
    "verification",       # replay verdict: pass/fail against a recording
    "grant_created",      # session grant issued
    "grant_use",          # agent firewall decision (allow/deny + reason)
    "grant_revoked",
    "grant_fuse_tripped",  #  correct: was recorded pre-v7 but NOT whitelisted
                           # — the record() call raised inside a swallow-all
                           # handler, so byte-fuse trips never hit the ledger
    "insecure_upstream",  # D1 correct (2026-11-19): same bug class as
                          # grant_fuse_tripped — core.py records the TLS trust
                          # downgrade for "allow insecure upstream" hosts, but
                          # the type was not whitelisted, so record() raised
                          # ValueError inside a swallow-all handler and the
                          # ledger showed nothing. Turning off upstream cert
                          # verification was an invisible firewall decision.
    "alt_svc_stripped",   # alt-svc/alt-used removed from a
                          # proxied response — the perimeter cannot honor
                          # h3, so the advertisement was a bypass hint
    "mission_created",
    "mission_tool",       # tool coverage inside a mission
    "mission_closed",
    "interaction",        # digest of a captured interaction
    "interaction_anchor",  #  H2: Merkle root of an interaction window
    #  TELOS era
    "contract_created",   # a signed TELOS intent contract was issued
    "contract_revoked",   # a contract's authority was withdrawn
    "contract_tamper",    # a contract row no longer verifies (fail-closed)
    "intent_declared",    # an agent declared per-request intent (MPX-Intent)
    "firewall_hit",       # the instruction firewall saw an injection shape
    "harm_fuse_tripped",  # harm metering withheld a response (budget blown)
    "continuity_checkpoint",  # cosigned (head, root) continuity marker
    #  agent era
    "agent_action",       # F1: MCP/tool-call firewall decision (allow/deny/
                          # monitor_deny) — the signed agent action receipt
    "mcp_manifest_updated",  # F1: capability manifest issued/changed
    "stream_hit",         # F3+F4: injection/secret shape found IN a stream
    "stream_blocked",     # F4: enforce mode mangled a stream mid-flight
    "harm_accrual",       # F9: throttled per-grant harm accrual datapoint
    "history_pruned",     # F10: retention deleted old history rows
    "quic_posture",       # F12: alt-svc posture recorded at boot
)


# ----------------------------------------------------------------- keys
def _key_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(db.DB_PATH)),
                        ".vaultkey")


def _load_or_create_key() -> dict:
    """Load the signing key, creating one on first use.

    Returns {"key_type": "ed25519"|"hmac", "priv": <obj|bytes>,
             "pub_hex": ..., "pub_fp": <sha256[:16]>}.
    """
    path = _key_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if data.get("key_type") == "ed25519":
                priv = _ed_priv(data["priv_b64"])
                if priv is not None:
                    return {"key_type": "ed25519", "priv": priv,
                            "pub_hex": data["pub_hex"],
                            "pub_fp": data["pub_fp"]}
            elif data.get("key_type") == "hmac" and data.get("key_b64"):
                raw = base64.b64decode(data["key_b64"])
                return _hmac_key_from(raw)
    except (OSError, ValueError, KeyError, TypeError):
        pass                                     # fall through: recreate
    # create fresh — prefer Ed25519 (third-party verifiable)
    try:
        priv = _ed_generate()
        pub_hex = _ed_pub_hex(priv)
        blob = {"key_type": "ed25519",
                "priv_b64": _ed_priv_b64(priv),
                "pub_hex": pub_hex,
                "pub_fp": hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16],
                "created": time.time()}
        _write_key(path, blob)
        return {"key_type": "ed25519", "priv": priv, "pub_hex": pub_hex,
                "pub_fp": blob["pub_fp"]}
    except Exception:
        raw = secrets.token_bytes(32)
        info = _hmac_key_from(raw)
        _write_key(path, {"key_type": "hmac",
                          "key_b64": base64.b64encode(raw).decode(),
                          "pub_fp": info["pub_fp"], "created": time.time()})
        return info


def _write_key(path: str, blob: dict):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(blob, f)
    try:                                     # chmod in case the file existed
        os.chmod(path, 0o600)
    except OSError:
        pass


def _hmac_key_from(raw: bytes) -> dict:
    return {"key_type": "hmac", "priv": raw, "pub_hex": "",
            "pub_fp": hashlib.sha256(raw).hexdigest()[:16]}


# --- Ed25519 via cryptography, imported lazily and wrapped so a missing or
# --- broken install degrades cleanly instead of killing the proxy.
def _ed_generate():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    return Ed25519PrivateKey.generate()


def _ed_priv(b64: str):
    from cryptography.hazmat.primitives.serialization import (
        load_der_private_key)
    try:
        return load_der_private_key(base64.b64decode(b64), password=None)
    except Exception:
        return None


def _ed_priv_b64(priv) -> str:
    from cryptography.hazmat.primitives.serialization import (
        Encoding, NoEncryption, PrivateFormat)
    der = priv.private_bytes(Encoding.DER, PrivateFormat.PKCS8,
                             NoEncryption())
    return base64.b64encode(der).decode()


def _ed_pub_hex(priv) -> str:
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat)
    pub = priv.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw)
    return pub.hex()


def _ed_sign(priv, data: bytes) -> str:
    return base64.b64encode(priv.sign(data)).decode()


def sign_blob(data: bytes) -> str:
    """Ed25519 signature over arbitrary bytes, made with the vault key.

    the exported bundle's `chain_head` sat
    in the SAME attacker-editable JSON as the records it anchors — 
    deleted tail records AND rewrote the head, and the shipped verifier
    called the forgery intact (live, A1). The exporter now signs the head;
    verify.py refuses a bundle whose head signature does not check."""
    return _ed_sign(key_info()["priv"], data)


def _ed_verify(pub_hex: str, data: bytes, sig_b64: str) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(base64.b64decode(sig_b64), data)
        return True
    except Exception:
        return False


_KEY: dict | None = None


def key_info() -> dict:
    global _KEY
    if _KEY is None:
        _KEY = _load_or_create_key()
    return _KEY


def reset_key_cache():
    """Tests swap databases — drop the cached key so a fresh one is loaded."""
    global _KEY
    _KEY = None


# ----------------------------------------------------------------- chain
def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _norm_payload(obj) -> dict:
    """Normalise a payload through canonical JSON. NaN/Infinity tokens are
    folded to nullPython's json accepts them, but
    they produce INVALID JSON in exported evidence — strict parsers (jq, JS)
    reject the whole file and third-party verification fails on a technicality."""
    return json.loads(_canon(obj), parse_constant=lambda s: None)


def _last() -> dict | None:
    row = db.connect().execute(
        "SELECT seq, hash FROM vault ORDER BY seq DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def record(rec_type: str, payload: dict) -> dict:
    """Append one signed record. Never raises for storage problems? No —
    evidence is the product: a failure here must be loud (raises)."""
    if rec_type not in RECORD_TYPES:
        raise ValueError(f"unknown record type: {rec_type!r}")
    info = key_info()
    # seq read happens INSIDE the lock — the old code read the last
    # record before acquiring it, so two concurrent writers could mint the
    # same seq and fork the chain (audit found it theoretical on our single
    # loop, but the lock is free and the class is real).
    with db._LOCK:
        prev = _last()
        seq = (prev["seq"] + 1) if prev else 1
        prev_hash = prev["hash"] if prev else "GENESIS"
        ts = time.time()
        payload = _norm_payload(payload)         # canonical + NaN-safe
        core = {"seq": seq, "ts": ts, "type": rec_type, "payload": payload,
                "prev_hash": prev_hash}
        h = hashlib.sha256(_canon(core).encode()).hexdigest()
        if info["key_type"] == "ed25519":
            sig = _ed_sign(info["priv"], h.encode())
        else:
            sig = hmac.new(info["priv"], h.encode(), hashlib.sha256).hexdigest()
        d = db.connect()
        d.execute("INSERT INTO vault (ts, type, payload, prev_hash, hash, sig) "
                  "VALUES (?,?,?,?,?,?)",
                  (ts, rec_type, _canon(payload), prev_hash, h, sig))
        d.commit()
    return {"seq": seq, "ts": ts, "type": rec_type, "payload": payload,
            "prev_hash": prev_hash, "hash": h, "sig": sig}


def ensure_genesis():
    if _last() is None:
        record("genesis", {"created": time.time(),
                           "key_fp": key_info()["pub_fp"],
                           "key_type": key_info()["key_type"],
                           "engine": "myproxy"})


def verify_chain(rows: list | None = None, pub_hex: str | None = None) -> dict:
    """Recompute the whole chain and every signature.

    `rows` lets the OFFLINE verifier check an exported excerpt with the same
    code path (no database needed). Returns {ok, records, broken_at, reason}.
    """
    if rows is None:
        rows = [dict(r) for r in db.connect().execute(
            "SELECT seq, ts, type, payload, prev_hash, hash, sig "
            "FROM vault ORDER BY seq")]
    info = key_info()
    pub = pub_hex or (info["pub_hex"] if info["key_type"] == "ed25519" else "")
    prev_hash, broken = "GENESIS", None
    for r in rows:
        raw_payload = r["payload"]
        payload = raw_payload if isinstance(raw_payload, dict)\
            else json.loads(raw_payload)
        core = {"seq": r["seq"], "ts": r["ts"], "type": r["type"],
                "payload": payload, "prev_hash": r["prev_hash"]}
        h = hashlib.sha256(_canon(core).encode()).hexdigest()
        if r["prev_hash"] != prev_hash:
            broken = r["seq"]
            break
        if h != r["hash"]:
            broken = r["seq"]
            break
        if pub:
            if not _ed_verify(pub, h.encode(), r["sig"]):
                broken = r["seq"]
                break
        elif info["key_type"] == "hmac":
            want = hmac.new(info["priv"], h.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, r["sig"] or ""):
                broken = r["seq"]
                break
        prev_hash = r["hash"]
    return {"ok": broken is None, "records": len(rows),
            "broken_at": broken,
            "key_type": info["key_type"], "pub_fp": info["pub_fp"]}


def summary() -> dict:
    d = db.connect()
    with db._LOCK:
        n = d.execute("SELECT COUNT(*) FROM vault").fetchone()[0]
        by_type = {r["type"]: r["n"] for r in d.execute(
            "SELECT type, COUNT(*) AS n FROM vault GROUP BY type")}
        last = d.execute(
            "SELECT seq, ts, hash FROM vault ORDER BY seq DESC LIMIT 1"
        ).fetchone()
    info = key_info()
    out = {"records": n, "by_type": by_type,
           "last_seq": last["seq"] if last else 0,
           "last_hash": (last["hash"][:16] + "…") if last else "",
           "key_type": info["key_type"], "pub_fp": info["pub_fp"],
           "intact": verify_chain()["ok"]}
    # interaction completeness counters ride the summary
    try:
        from . import ledger
        out["ledger"] = ledger.stats()
    except Exception:
        pass
    return out


def head() -> dict:
    """the chain's TAIL ANCHOR.

    A hash chain detects EDITS at the broken record — but deleting the last
    N records leaves a chain that still verifies from genesis (:
    43-of-87 records verified ok=True; the newest verdicts vanished
    silently). The only cure is an anchor OUTSIDE the attacked copy: pin
    this (seq, hash) somewhere the attacker cannot reach — the exported
    bundle embeds it, the console shows it for pinning, and offline
    verifiers compare the presented chain's last hash against it."""
    d = db.connect()
    with db._LOCK:
        last = d.execute(
            "SELECT seq, hash FROM vault ORDER BY seq DESC LIMIT 1").fetchone()
    info = key_info()
    return {"last_seq": last["seq"] if last else 0,
            "last_hash": last["hash"] if last else "",
            "pub_fp": info["pub_fp"], "key_type": info["key_type"]}


def records(limit: int = 200, since: int = 0, rec_type: str = "") -> list:
    limit = max(1, min(int(limit), 1000))
    q = "SELECT seq, ts, type, payload, prev_hash, hash FROM vault WHERE seq > ?"
    args: list = [max(0, int(since))]
    if rec_type:
        q += " AND type = ?"
        args.append(rec_type)
    q += " ORDER BY seq DESC LIMIT ?"
    args.append(limit)
    rows = db.connect().execute(q, args).fetchall()
    out = []
    for r in rows:
        try:
            payload = json.loads(r["payload"])
        except (ValueError, TypeError):
            payload = {"raw": r["payload"]}
        out.append({"seq": r["seq"], "ts": r["ts"], "type": r["type"],
                    "payload": payload, "hash": r["hash"][:16] + "…"})
    return out


def export_excerpt(since: int = 0) -> dict:
    """Everything a third party needs to verify offline: the records (full
    hashes + signatures, no truncation) and the public key. Payloads ship
    as PARSED objects — hash verification re-canonicalises them, and a
    string vs dict mismatch would break every hash downstream."""
    rows = []
    for r in db.connect().execute(
            "SELECT seq, ts, type, payload, prev_hash, hash, sig FROM vault "
            "WHERE seq > ? ORDER BY seq", (max(0, int(since)),)):
        try:
            payload = json.loads(r["payload"])
        except (ValueError, TypeError):
            payload = {"raw": r["payload"]}
        rows.append({"seq": r["seq"], "ts": r["ts"], "type": r["type"],
                     "payload": payload, "prev_hash": r["prev_hash"],
                     "hash": r["hash"], "sig": r["sig"]})
    info = key_info()
    return {"format": "myproxy-evidence-1", "exported": time.time(),
            "public_key": info["pub_hex"], "key_type": info["key_type"],
            "pub_fp": info["pub_fp"], "records": rows}


def interaction_digest(history_row) -> dict:
    """The verifiable interaction record: a canonical digest of one captured
    request/response pair — what happened on the wire, hashed forever."""
    body = history_row["resp_body"] or b""
    if isinstance(body, str):
        body = body.encode("utf-8", "replace")
    req = history_row["req_headers"] or ""
    return {
        "history_id": history_row["id"],
        "method": history_row["method"],
        "host": history_row["host"],
        "path": (history_row["path"] or "")[:300],
        "status": history_row["status"],
        "req_sha": hashlib.sha256(
            (req if isinstance(req, str) else str(req)).encode()
        ).hexdigest()[:32],
        "resp_sha": hashlib.sha256(body).hexdigest()[:32],
        "length": history_row["length"],
        "ts": history_row["ts"],
    }
