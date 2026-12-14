"""Interaction completeness ledger —  (order item F: the notebook).

The Evidence Era records a signed interaction for every FINDING. But the
mission — myproxy as software's notebook — says every interaction is worth
remembering, and  taught the sharp version of the lesson: evidence
you cannot prove COMPLETE can be silently shortened.

The ledger:
  * every captured flow is hashed AT CAPTURE TIME (one cheap INSERT, no
    signing on the hot path): sha256 over a canonical summary that binds
    method, scheme, host, port, path, status, timestamp AND the sha256 of
    both bodies — so a digest identifies an interaction completely.
  * every 64 interactions, a Merkle root over the window is signed into
    the Evidence Vault (an `interaction_anchor` record — Ed25519, chained
    like every other record). Export flushes the pending tail first, so
    every export speaks for the traffic that existed when it was made.
  * the exported bundle ships the anchor records (already inside the
    chain) plus the per-window digests; the verifier recomputes each root
    and REFUSES on any mismatch — deleting traffic rows from a copy is
    now detectable, the  tail-truncation lesson applied to the
    traffic store itself.

Deleting rows from `interactions` breaks the anchored windows; deleting
ANCHORS breaks the vault chain itself. There is no path that shrinks the
past silently.
"""
import hashlib
import json
import time

ANCHOR_EVERY = 64

# window cache is derived from the DB on demand — no in-memory state to
# corrupt, and tests can swap databases freely.


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def interaction_hash(*, ts: float, method: str, scheme: str, host: str,
                     port: int, path: str, status: int,
                     req_body: bytes = b"", resp_body: bytes = b"",
                     kind: str = "http", ref_id: int | None = None) -> str:
    """The stable digest of one interaction. Bodies enter only as their
    sha256 — the ledger stores no content, ever."""
    summary = {
        "kind": kind,
        "ts": round(float(ts), 3),
        "method": (method or "").upper(),
        "scheme": (scheme or "").lower(),
        "host": (host or "").lower(),
        "port": int(port or 0),
        "path": path or "/",
        "status": int(status or 0),
        "req_sha": hashlib.sha256(req_body or b"").hexdigest(),
        "resp_sha": hashlib.sha256(resp_body or b"").hexdigest(),
    }
    return hashlib.sha256(_canon(summary).encode()).hexdigest()


def record_interaction(cur, h: str, ts: float, kind: str, ref_id: int):
    """Insert one digest (cursor + values supplied by the save path, so it
    rides the SAME transaction/lock as the traffic write). Fires a signed
    window anchor every ANCHOR_EVERY interactions."""
    cur.execute(
        "INSERT INTO interactions (ts, kind, ref_id, hash) VALUES (?,?,?,?)",
        (ts, kind, ref_id, h))
    seq = cur.lastrowid
    if seq and seq % ANCHOR_EVERY == 0:
        anchor_window(cur, seq - ANCHOR_EVERY + 1, seq)


def _rows(cur, first: int, last: int) -> list[str]:
    rows = cur.execute(
        "SELECT hash FROM interactions WHERE seq BETWEEN ? AND ? "
        "ORDER BY seq", (first, last)).fetchall()
    return [r["hash"] if isinstance(r, dict) else r[0] for r in rows]


def merkle_root(hashes: list[str]) -> str:
    """Standard binary Merkle tree (duplicate the lone node on odd levels).
    Empty window → sha256 of the empty string."""
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    level = [bytes.fromhex(h) if len(h) == 64 else h.encode() for h in hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0].hex()


def anchor_window(cur, first: int, last: int):
    """Sign one window's Merkle root into the vault."""
    from . import vault
    hashes = _rows(cur, first, last)
    if not hashes:
        return None
    root = merkle_root(hashes)
    return vault.record("interaction_anchor", {
        "algorithm": "sha256-merkle",
        "first_seq": int(first), "last_seq": int(last),
        "count": len(hashes), "root": root})


def last_anchored_seq(cur) -> int:
    """The newest last_seq among anchor records in the vault (0 if none)."""
    rows = cur.execute(
        "SELECT payload FROM vault WHERE type='interaction_anchor' "
        "ORDER BY seq DESC LIMIT 1").fetchone()
    if not rows:
        return 0
    p = rows["payload"] if isinstance(rows, dict) else rows[0]
    try:
        return int(json.loads(p).get("last_seq", 0))
    except Exception:
        return 0


def flush() -> dict | None:
    """Anchor any pending tail (called before exports). Idempotent."""
    from . import db
    d = db.connect()
    with db._LOCK:
        done = last_anchored_seq(d)
        total = d.execute("SELECT COUNT(*), COALESCE(MAX(seq),0) FROM "
                          "interactions").fetchone()
        n, maxseq = (total[0], total[1]) if isinstance(total, dict) else total
        if maxseq <= done:
            return None
        return anchor_window(d, done + 1, maxseq)


def stats() -> dict:
    """Vault-adjacent counters for the console and the summary endpoint."""
    from . import db
    d = db.connect()
    with db._LOCK:
        total = d.execute("SELECT COUNT(*), COALESCE(MAX(seq),0) FROM "
                          "interactions").fetchone()
        n, maxseq = (total[0], total[1]) if isinstance(total, dict) else total
        done = last_anchored_seq(d)
        last_root = ""
        if done:
            r = d.execute(
                "SELECT payload FROM vault WHERE type='interaction_anchor' "
                "ORDER BY seq DESC LIMIT 1").fetchone()
            p = r["payload"] if isinstance(r, dict) else r[0]
            try:
                last_root = json.loads(p).get("root", "")
            except Exception:
                last_root = ""
    return {"interactions": n, "interactions_anchored": done,
            "interactions_pending": max(0, (maxseq or 0) - done),
            "last_interaction_root": last_root[:16] + ("…" if last_root else "")}


def anchors() -> list[dict]:
    """The signed anchor records, verbatim from the vault."""
    from . import db, vault
    d = db.connect()
    rows = d.execute(
        "SELECT seq, ts, payload, prev_hash, hash, sig FROM vault "
        "WHERE type='interaction_anchor' ORDER BY seq").fetchall()
    out = []
    for r in rows:
        if isinstance(r, dict):
            rec = dict(r)
        else:
            rec = dict(zip(("seq", "ts", "payload", "prev_hash", "hash",
                            "sig"), r))
        try:
            rec["payload"] = json.loads(rec["payload"])
        except Exception:
            pass
        out.append(rec)
    return out


def digests(limit: int = 100000) -> list[dict]:
    """The full digest list for exported bundles (no content — just
    seq + hash). Capped defensively; a longer session ships the newest
    windows and the cap is printed in the manifest."""
    from . import db
    d = db.connect()
    rows = d.execute(
        "SELECT seq, hash FROM interactions ORDER BY seq DESC LIMIT ?",
        (max(1, int(limit)),)).fetchall()
    out = [{"seq": (r["seq"] if isinstance(r, dict) else r[0]),
            "hash": (r["hash"] if isinstance(r, dict) else r[1])}
           for r in rows]
    out.reverse()
    return out


# =====================================================================
#  — continuity checkpoint cosigning.
#
# The vault chain is signed by ONE key (.vaultkey). The honest threat
# model admits the case where that key and the DB travel together (a
# stolen laptop, a compromised operator account): the thief can rewrite
# history AND re-sign it. The interaction ledger's Merkle anchors help,
# but they are signed by the same key.
#
# A continuity checkpoint is a (vault_head, interaction_root) marker
# signed by the vault key AND COSIGNED by a SECOND key that lives in its
# own file (.checkpointkey, 0600) — deliberately not the DB and not the
# vault key file. A thief holding only the DB + vault key can rewrite
# the chain but cannot forge the cosignature; deleting checkpoints is
# detectable the same way any truncation is (the verifier compares the
# checkpoint chain against the record count the bundle's head anchors).
#
# Honest residual (docs/ROADMAP next-candidates): the cosignature only
# protects checkpoints the verifier can SEE; a thief can strip them.
# The checkpoint record payload binds prev_checkpoint_hash, so a stripped
# chain breaks the LATEST checkpoint's prev-pointer when the next
# checkpoint still exists. Full third-party cosigning stays on the
# roadmap ("Third-party cosigner option").
class CheckpointError(ValueError):
    """Checkpoint creation failure (HTTP 400)."""


_CK_KEY: dict | None = None


def _ck_key_info() -> dict:
    """Load-or-create the SEPARATE checkpoint key (same shape as the vault
    key: Ed25519 preferred, HMAC fallback recorded honestly)."""
    global _CK_KEY
    if _CK_KEY is not None:
        return _CK_KEY
    import base64 as _b64
    import os as _os
    import secrets as _secrets
    from . import db as _dbmod
    path = _os.path.join(_os.path.dirname(_os.path.abspath(_dbmod.DB_PATH)),
                         ".checkpointkey")
    try:
        if _os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if data.get("key_type") == "ed25519":
                from . import vault as _vault
                priv = _vault._ed_priv(data["priv_b64"])
                if priv is not None:
                    _CK_KEY = {"key_type": "ed25519", "priv": priv,
                               "pub_hex": data["pub_hex"],
                               "pub_fp": data["pub_fp"]}
                    return _CK_KEY
    except (OSError, ValueError, KeyError):
        pass
    # create fresh
    from . import vault as _vault
    priv = _vault._ed_generate()
    pub_hex = _vault._ed_pub_hex(priv)
    blob = {"key_type": "ed25519", "priv_b64": _vault._ed_priv_b64(priv),
            "pub_hex": pub_hex,
            "pub_fp": hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16],
            "created": time.time()}
    fd = _os.open(path, _os.O_WRONLY | _os.O_CREAT | _os.O_TRUNC, 0o600)
    with _os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(blob, f)
    _CK_KEY = {"key_type": "ed25519", "priv": priv, "pub_hex": pub_hex,
               "pub_fp": blob["pub_fp"]}
    return _CK_KEY


def reset_checkpoint_key_cache():
    global _CK_KEY
    _CK_KEY = None


def create_checkpoint() -> dict:
    """Sign a continuity checkpoint NOW: flush the pending interaction
    window, then record (vault head, interaction root, prev checkpoint)
    and cosign the record hash with the checkpoint key."""
    from . import db
    from . import vault as _vault
    flush()
    head = _vault.head()
    anchored = last_anchored_seq(db.connect())
    prev = latest_checkpoint()
    core = {"vault_head_seq": head["last_seq"],
            "vault_head_hash": head["last_hash"],
            "interaction_root_seq": anchored,
            "prev_checkpoint_hash": (prev or {}).get("rec_hash", ""),
            "created": time.time()}
    rec = _vault.record("continuity_checkpoint", core)
    ck = _ck_key_info()
    cosig = _b64encode(ck["priv"].sign(rec["hash"].encode()))
    d = db.connect()
    with db._LOCK:
        d.execute(
            "INSERT OR REPLACE INTO checkpoints "
            "(vault_seq, rec_hash, cosig, ck_pub_fp, ts) VALUES (?,?,?,?,?)",
            (rec["seq"], rec["hash"], cosig, ck["pub_fp"], rec["ts"]))
        d.commit()
    return {"vault_seq": rec["seq"], "rec_hash": rec["hash"],
            "cosig": cosig, "ck_pub_fp": ck["pub_fp"],
            "core": core, "verified": verify_checkpoint(rec["hash"])}


def _b64encode(sig: bytes) -> str:
    import base64 as _b64
    return _b64.b64encode(sig).decode()


def latest_checkpoint() -> dict | None:
    from . import db
    row = db.connect().execute(
        "SELECT vault_seq, rec_hash, cosig, ck_pub_fp, ts FROM checkpoints "
        "ORDER BY vault_seq DESC LIMIT 1").fetchone()
    if not row:
        return None
    return dict(row)


def checkpoints() -> list[dict]:
    """All checkpoints, with verification verdicts — for console + bundle."""
    from . import db
    rows = [dict(r) for r in db.connect().execute(
        "SELECT vault_seq, rec_hash, cosig, ck_pub_fp, ts FROM checkpoints "
        "ORDER BY vault_seq").fetchall()]
    for r in rows:
        r["verified"] = verify_checkpoint(r["rec_hash"])
    return rows


def verify_checkpoint(rec_hash: str) -> bool:
    """Recompute the cosignature against the checkpoint key's public half.
    A tampered rec_hash or a forged cosig fails here."""
    from . import db
    row = db.connect().execute(
        "SELECT cosig, ck_pub_fp FROM checkpoints WHERE rec_hash = ?",
        (rec_hash,)).fetchone()
    if not row:
        return False
    from . import vault as _vault
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        ck = _ck_key_info()
        pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(ck["pub_hex"]))
        pub.verify(_b64decode(row["cosig"]), rec_hash.encode())
        return True
    except Exception:
        return False


def _b64decode(s: str) -> bytes:
    import base64 as _b64
    return _b64.b64decode(s)


def export_checkpoints() -> list[dict]:
    """For the bundle: checkpoint rows + the checkpoint PUBLIC key, so a
    third party can verify cosignatures offline (the private half never
    ships, and it is not the vault key — one compromise is not two)."""
    ck = _ck_key_info()
    return {"checkpoints": checkpoints(), "ck_pub_hex": ck["pub_hex"],
            "ck_pub_fp": ck["pub_fp"], "key_type": ck["key_type"]}
