"""Sealed traffic store and interaction completeness ledger, each pinned by lock tests.

  H1  SEALED TRAFFIC STORE (order item G: the encrypted vault at rest).
      The raw wire — request/response bodies, session cookies — sat as
      plaintext SQLite rows. Now AES-256-GCM sealed at write time, key in
      `.traffickey` (0600) next to the DB; reads unseal transparently via
      the row factory; the DB file ALONE (a backup, a cloud-synced copy)
      contains no credentials and no raw bodies.
  H2  INTERACTION COMPLETENESS LEDGER (order item F: the notebook).
      Every captured interaction is hashed at capture time; every 64th
      interaction's Merkle root is Ed25519-signed into the Evidence
      Vault; the exported bundle ships the digests and the verifier
      recomputes each root — deleting traffic rows from a copy is now
      DETECTABLE, the  tail-truncation lesson applied to the
      traffic store itself.
"""
import base64
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile

import pytest

from backend import db as dbmod
from backend import ledger, seal, vault
from backend.export_ci import build_bundle


@pytest.fixture()
def fresh_db(tmp_path):
    dbmod.reopen(str(tmp_path / "test.db"))
    dbmod.init()
    seal.reset_key_cache()
    vault.reset_key_cache()
    yield tmp_path


def _flow(**over):
    args = dict(ts=time.time(), method="GET", scheme="http",
                host="lab.local", port=80, path="/search",
                url="http://lab.local/search?q=1", status=200,
                mime="text/html",
                req_headers="GET /search HTTP/1.1\nCookie: sess=TOPSECRET99\n",
                req_body=b"q=1",
                resp_headers="HTTP/1.1 200 OK\nSet-Cookie: sess=SECRETJAR\n",
                resp_body=b"<html>password=Hunter2secret and "
                          b"UNIQUEMARKER42</html>")
    args.update(over)
    return args


# ================================================================ H1
def test_traffic_sealed_at_rest_and_reads_unseal(fresh_db):
    hid = dbmod.save_raw_flow(**_flow())
    raw = open(dbmod.DB_PATH, "rb").read()
    for marker in (b"TOPSECRET99", b"SECRETJAR", b"Hunter2secret",
                   b"UNIQUEMARKER42"):
        assert marker not in raw, f"plaintext {marker} leaked to disk"
    row = dbmod.connect().execute(
        "SELECT req_headers, req_body, resp_headers, resp_body "
        "FROM history WHERE id=?", (hid,)).fetchone()
    assert "sess=TOPSECRET99" in row["req_headers"]
    assert b"UNIQUEMARKER42" in row["resp_body"]
    assert "sess=SECRETJAR" in row["resp_headers"]


def test_db_copy_without_key_reads_as_sentinel(fresh_db):
    """The value of the seal: a copy of the DB WITHOUT the key file is
    inert — reads show the sentinel, never the secrets."""
    dbmod.save_raw_flow(**_flow())
    src = dbmod.DB_PATH
    other = tempfile.mkdtemp(prefix="mpx-nokey-")
    copy = os.path.join(other, "copy.db")
    s = sqlite3.connect(src)
    d = sqlite3.connect(copy)
    s.backup(d)
    d.close()
    s.close()
    dbmod.reopen(copy)                     # fresh dir: a NEW key is minted
    seal.reset_key_cache()
    row = dbmod.connect().execute(
        "SELECT resp_body, req_headers FROM history").fetchone()
    assert seal.SENTINEL_B == row["resp_body"]
    assert seal.SENTINEL_T == row["req_headers"]


def test_fts_still_finds_body_marker(fresh_db):
    dbmod.save_raw_flow(**_flow())
    rows = dbmod.connect().execute(
        "SELECT rowid FROM fts WHERE fts MATCH 'UNIQUEMARKER42'").fetchall()
    assert rows, "body full-text search must survive the seal"


def test_fts_index_never_holds_credential_values(fresh_db):
    """The index is contentless (no retrievable text) but its TOKENS are
    enumerable from the raw file — redaction must keep credential VALUES
    out of it entirely."""
    dbmod.save_raw_flow(**_flow())
    raw = open(dbmod.DB_PATH, "rb").read()
    for token in (b"TOPSECRET99", b"SECRETJAR", b"Hunter2secret"):
        assert token not in raw,\
            f"credential {token} became an index token"


def test_legacy_plaintext_rows_still_readable(fresh_db):
    """A pre-v6.5 database (plaintext rows) migrates by write-time only:
    old rows read exactly as before."""
    d = dbmod.connect()
    with dbmod._LOCK:
        cur = d.execute(
            "INSERT INTO history (ts, method, scheme, host, port, path, "
            "url, status, mime, req_headers, req_body, resp_headers, "
            "resp_body, length) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), "GET", "http", "old.local", 80, "/", 
             "http://old.local/", 200, "text/html",
             "Cookie: sess=PLAINOLD", b"legacy", "HTTP/1.1 200 OK",
             b"old body", 8))
        d.commit()
        hid = cur.lastrowid
    row = d.execute("SELECT req_headers, resp_body FROM history "
                    "WHERE id=?", (hid,)).fetchone()
    assert "sess=PLAINOLD" in row["req_headers"]
    assert row["resp_body"] == b"old body"


def test_ws_payload_sealed(fresh_db):
    dbmod.save_ws_message("f1", "ws.local", "/socket", "c2s", True,
                          "SECRET-WS-CONVERSATION")
    raw = open(dbmod.DB_PATH, "rb").read()
    assert b"SECRET-WS-CONVERSATION" not in raw
    row = dbmod.connect().execute(
        "SELECT payload FROM ws_messages").fetchone()
    assert "SECRET-WS-CONVERSATION" in row["payload"]


def test_redaction_leaves_noncredentials_searchable(fresh_db):
    """The redaction is narrow: ordinary page content and ordinary
    parameters must survive into the index untouched."""
    t = seal.redact_for_index('search results for q=cors and note="hello"')
    assert "cors" in t and "hello" in t
    assert "Hunter2" not in seal.redact_for_index('password=Hunter2secret')
    assert "TOPSECRET99" not in seal.redact_for_index(
        "Cookie: sess=TOPSECRET99")


# ================================================================ H2
def test_interaction_digest_recorded(fresh_db):
    f = _flow()
    hid = dbmod.save_raw_flow(**f)
    want = ledger.interaction_hash(ts=f["ts"], method="GET", scheme="http",
                                   host="lab.local", port=80,
                                   path="/search", status=200,
                                   req_body=f["req_body"],
                                   resp_body=f["resp_body"])
    row = dbmod.connect().execute(
        "SELECT hash, kind, ref_id FROM interactions").fetchone()
    assert row["hash"] == want
    assert row["kind"] == "http" and row["ref_id"] == hid


def test_anchor_at_64_is_signed_and_verifies(fresh_db):
    for i in range(64):
        dbmod.save_raw_flow(**_flow(path=f"/p{i}", url=f"http://lab.local/p{i}"))
    recs = [r for r in vault.records(limit=1000)
            if r["type"] == "interaction_anchor"]
    assert recs, "64 interactions must mint a signed anchor"
    p = recs[0]["payload"]
    assert p["count"] == 64 and p["first_seq"] == 1 and p["last_seq"] == 64
    hashes = [r["hash"] for r in dbmod.connect().execute(
        "SELECT hash FROM interactions WHERE seq BETWEEN 1 AND 64 "
        "ORDER BY seq").fetchall()]
    assert ledger.merkle_root(hashes) == p["root"]


def test_export_flushes_pending_tail(fresh_db):
    dbmod.save_raw_flow(**_flow())
    dbmod.save_raw_flow(**_flow(path="/p2", url="http://lab.local/p2"))
    blob, manifest = build_bundle(specs=[])
    ev = json.loads(zipfile.ZipFile(io.BytesIO(blob)).read("evidence.json"))
    anchors = [r for r in ev["records"]
               if r.get("type") == "interaction_anchor"]
    assert anchors, "export must flush the pending interaction window"
    assert len(ev["interactions"]["digests"]) == 2


def test_bundle_detects_traffic_deletion(fresh_db):
    """The  lesson applied to traffic: delete interaction rows from
    the ledger, export, and the shipped verifier must REFUSE."""
    for i in range(64):
        dbmod.save_raw_flow(**_flow(path=f"/p{i}",
                                    url=f"http://lab.local/p{i}"))
    blob, _ = build_bundle(specs=[])          # export BEFORE tampering
    d = dbmod.connect()
    with dbmod._LOCK:
        d.execute("DELETE FROM interactions WHERE seq IN (10, 11, 12)")
        d.commit()
    blob2, _ = build_bundle(specs=[])         # re-export AFTER tampering
    files = {}
    for name in ("evidence.json", "verify.py"):
        files[name] = zipfile.ZipFile(io.BytesIO(blob2)).read(name)
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "mpx-r5ledger")
    os.makedirs(tmp, exist_ok=True)
    for name, data in files.items():
        open(os.path.join(tmp, name), "wb").write(data)
    p = subprocess.run([sys.executable, "verify.py", "--dry-run"], cwd=tmp,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode != 0, "traffic deletion must be detected"
    assert "TRAFFIC LEDGER MISMATCH" in p.stdout


def test_untampered_bundle_traffic_ledger_verifies(fresh_db):
    for i in range(64):
        dbmod.save_raw_flow(**_flow(path=f"/p{i}",
                                    url=f"http://lab.local/p{i}"))
    blob, _ = build_bundle(specs=[])
    files = {n: zipfile.ZipFile(io.BytesIO(blob)).read(n)
             for n in ("evidence.json", "verify.py")}
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "mpx-okledger")
    os.makedirs(tmp, exist_ok=True)
    for name, data in files.items():
        open(os.path.join(tmp, name), "wb").write(data)
    p = subprocess.run([sys.executable, "verify.py", "--dry-run"], cwd=tmp,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout[-300:]
    assert "TRAFFIC LEDGER" not in p.stdout


def test_summary_exposes_ledger(fresh_db):
    dbmod.save_raw_flow(**_flow())
    s = vault.summary()
    assert s["ledger"]["interactions"] == 1
    assert s["ledger"]["interactions_pending"] == 1


def test_merkle_odd_window_and_empty(fresh_db):
    assert ledger.merkle_root([]) == ledger.merkle_root([])  # stable empty
    h1 = ledger.interaction_hash(ts=1.0, method="GET", scheme="http",
                                 host="a", port=80, path="/", status=200)
    h2 = ledger.interaction_hash(ts=2.0, method="GET", scheme="http",
                                 host="b", port=80, path="/", status=200)
    assert ledger.merkle_root([h1]) == ledger.merkle_root([h1])
    assert ledger.merkle_root([h1, h2]) != ledger.merkle_root([h2, h1])


def test_clear_traffic_keeps_ledger(fresh_db):
    """The notebook doctrine: traffic is disposable, the ledger is not."""
    dbmod.save_raw_flow(**_flow())
    dbmod.clear()
    row = dbmod.connect().execute("SELECT COUNT(*) FROM interactions")\
        .fetchone()
    assert row[0] == 1, "clearing traffic must not shrink the ledger"
