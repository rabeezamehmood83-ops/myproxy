"""Red-team regression tests, each pinned by a lock test.

Every correction below is pinned so it can never silently regress.

    the exported bundle's chain_head sat UNSIGNED in the same
        attacker-editable JSON as the records:  deleted tail
        records AND rewrote the head — the shipped verifier called the
        forgery intact (A1, live exit=0)
                                        → head_sig (Ed25519 over the head),
                                          missing signature = refusal (no
                                          legacy downgrade), --expect-head
                                          pin for third parties
   a ledger truncated BEFORE export re-exports self-consistent (A2,
        live): the exporter signs whatever the DB shows
                                        → monotonic export watermark
                                          (.headseq): a ledger that shrank
                                          since the last export is refused
                                          (409); an explicit wipe resets it
    the CRLF session gate ran at CREATION only: a legacy/tampered
        cookie_enc row re-decrypted at proxy time with NO re-validation
        and the firewall served it (B1, live 200)
                                        → the same printable-ASCII gate
                                          re-runs inside evaluate(), the
                                          decision point
    the single-response overshoot was unbounded: one ALLOWED request
        delivered the FULL 150 KB through a 2 KB budget (C1, live) — the
        fuse counted bytes but nobody measured what the AGENT received
                                        → spend() returns the post-settle
                                          state; core.response REPLACES an
                                          over-budget response with a 403
                                          fuse body before the client gets it
    budget_kb=NaN (raw JSON literal — Python's json parser accepts it)
        died as an unhandled ValueError → 500 (D1, live; fail-closed but
        blind)
                                        → every numeric grant field coerces
                                          defensively → GrantError → 400
"""
import base64
import io
import json
import os
import subprocess
import sys
import time
import zipfile

import pytest

from backend import db as dbmod
from backend import grants, vault
from backend.export_ci import build_bundle


def _fresh_vault():
    dbmod.clear_evidence()
    vault.reset_key_cache()
    vault.ensure_genesis()
    for i in range(4):
        vault.record("finding", {"fp": f"r5fix{i}", "n": i})


def _bundle_dir(tag):
    """Export a bundle and unpack it; returns (dir, evidence_dict). The
    tests exercise the REAL shipped verify.py — the template code is the
    artifact third parties run, so that is what must be pinned."""
    blob, _ = build_bundle(specs=[])
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "mpx-" + tag)
    os.makedirs(tmp, exist_ok=True)
    z = zipfile.ZipFile(io.BytesIO(blob))
    for name in ("evidence.json", "verify.py"):
        open(os.path.join(tmp, name), "wb").write(z.read(name))
    ev = json.loads(z.read("evidence.json"))
    return tmp, ev


def _run_verify(tmp, extra=None):
    cmd = [sys.executable, "verify.py", "--dry-run"] + list(extra or [])
    return subprocess.run(cmd, cwd=tmp, capture_output=True, text=True,
                          timeout=60)


# ================================================================ 
def test_bundle_carries_valid_head_sig():
    _fresh_vault()
    blob, _ = build_bundle(specs=[])
    ev = json.loads(zipfile.ZipFile(io.BytesIO(blob)).read("evidence.json"))
    assert ev.get("head_sig"), "exporter must sign the chain head"
    msg = ("myproxy-head-v1:%s:%s:%s:%s" % (
        ev["chain_head"]["last_seq"], ev["chain_head"]["last_hash"],
        ev["pub_fp"], len(ev["records"]))).encode()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ev["public_key"]))
    pub.verify(base64.b64decode(ev["head_sig"]), msg)     # must not raise


def test_forged_head_refused():
    _fresh_vault()
    tmp, ev = _bundle_dir("r5forge")
    # the  A1 forgery: delete tail records AND rewrite the head
    ev["records"] = ev["records"][:-2]
    last = ev["records"][-1]
    ev["chain_head"] = {"last_seq": last["seq"], "last_hash": last["hash"]}
    json.dump(ev, open(os.path.join(tmp, "evidence.json"), "w"),
              ensure_ascii=False)
    p = _run_verify(tmp)
    assert p.returncode != 0, "rewritten-head forgery must be refused"
    assert "CHAIN HEAD SIGNATURE INVALID" in p.stdout


def test_stripped_head_sig_refused():
    _fresh_vault()
    tmp, ev = _bundle_dir("r5strip")
    ev["records"] = ev["records"][:-1]
    last = ev["records"][-1]
    ev["chain_head"] = {"last_seq": last["seq"], "last_hash": last["hash"]}
    ev.pop("head_sig", None)                      # the downgrade path
    json.dump(ev, open(os.path.join(tmp, "evidence.json"), "w"),
              ensure_ascii=False)
    p = _run_verify(tmp)
    assert p.returncode != 0, "signature-stripped bundle must not verify"
    assert "CHAIN HEAD UNANCHORED" in p.stdout


def test_corrupt_evidence_refused_cleanly():
    _fresh_vault()
    tmp, _ev = _bundle_dir("r5corrupt")
    open(os.path.join(tmp, "evidence.json"), "w").write("{corrupt,,")
    p = _run_verify(tmp)
    assert p.returncode != 0
    assert "Traceback" not in p.stderr, "refusal must be clean, not a crash"
    assert "REFUSING" in p.stdout


def test_expect_head_pin_catches_reexport():
    _fresh_vault()
    tmp, ev = _bundle_dir("r5pin")
    # a THIRD PARTY pins a head at export time; the ledger is truncated and
    # re-exported (the moved-DB residual) — the pin must catch the mismatch
    p = subprocess.run(
        [sys.executable, "verify.py", "--dry-run",
         "--expect-head=99999:deadbeef" + "0" * 56],
        cwd=tmp, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0
    assert "CHAIN HEAD PIN MISMATCH" in p.stdout
    # the honest pin (the bundle's own head) still verifies
    pin = "%s:%s" % (ev["chain_head"]["last_seq"],
                     ev["chain_head"]["last_hash"])
    p0 = _run_verify(tmp, ["--expect-head=" + pin])
    assert p0.returncode == 0, p0.stdout[-400:]


# ================================================================ 
def test_shrunken_ledger_export_refused():
    _fresh_vault()
    build_bundle(specs=[])                        # writes the watermark
    head_before = vault.head()["last_seq"]
    d = dbmod.connect()
    with dbmod._LOCK:
        d.execute("DELETE FROM vault WHERE seq > ?", (head_before - 2,))
        d.commit()
    with pytest.raises(Exception) as ei:
        build_bundle(specs=[])
    assert "shrank" in str(ei.value)


def test_clear_evidence_resets_watermark():
    _fresh_vault()
    build_bundle(specs=[])
    dbmod.clear_evidence()                        # EXPLICIT operator wipe
    vault.reset_key_cache()
    vault.ensure_genesis()
    vault.record("finding", {"fp": "postwipe", "n": 0})
    blob, _ = build_bundle(specs=[])              # must NOT refuse
    ev = json.loads(zipfile.ZipFile(io.BytesIO(blob)).read("evidence.json"))
    assert ev["chain_head"]["last_seq"] >= 1


def test_covert_truncation_is_refused():
    """An attacker who deletes vault rows via SQL only (DB-only threat
    model) cannot reset the watermark file."""
    _fresh_vault()
    build_bundle(specs=[])
    head_before = vault.head()["last_seq"]
    d = dbmod.connect()
    with dbmod._LOCK:
        d.execute("DELETE FROM vault WHERE seq > ?", (head_before - 2,))
        d.commit()
    assert vault.head()["last_seq"] < head_before
    with pytest.raises(Exception):
        build_bundle(specs=[])                    # the covert path is closed


def test_flush_cannot_rescue_truncation():
    """ (R5 RE-attack, A2): build_bundle() flushed pending interactions
    BEFORE checking the watermark. The flush APPENDS anchor records, so a
    truncated ledger was propped back above the watermark by the very
    export it fed (live: head 52, watermark 55, flush -> 56, guard saw
    growth, SIGNED the truncated ledger). The guard now runs pre-flush:
    with pending interactions in the window, the second export must still
    refuse."""
    _fresh_vault()
    build_bundle(specs=[])                        # export #1: watermark set
    # pending interactions exist at the moment of export #2 (the live
    # pre-correction condition): seed the window directly.
    d = dbmod.connect()
    with dbmod._LOCK:
        d.execute("INSERT INTO interactions (ts, kind, ref_id, hash) "
                  "VALUES (?,?,?,?)",
                  (time.time(), "flow", 424242, "aa" * 32))
        d.commit()
    head_before = vault.head()["last_seq"]
    with dbmod._LOCK:
        d.execute("DELETE FROM vault WHERE seq > ?", (head_before - 2,))
        d.commit()
    assert vault.head()["last_seq"] < head_before
    with pytest.raises(Exception) as ei:
        build_bundle(specs=[])                    # must refuse PRE-flush
    assert "shrank" in str(ei.value)
    # and the flush must not have run: the truncated head is unchanged
    assert vault.head()["last_seq"] < head_before


# ================================================================ 
@pytest.fixture()
def session_row():
    """One captured interaction with a session cookie."""
    now = time.time()
    return dbmod.save_raw_flow(
        ts=now, method="GET", scheme="http", host="lab.local", port=80,
        path="/search", url="http://lab.local/search?q=zxq9q9zk",
        status=200, mime="text/html",
        req_headers="GET /search HTTP/1.1\nHost: lab.local\n",
        req_body=b"",
        resp_headers="HTTP/1.1 200 OK\nSet-Cookie: sess=S3CRET; HttpOnly\n",
        resp_body=b"<html>zxq9q9zk results</html>")


def test_proxytime_cookie_gate_denies_tampered_row(session_row):
    """The  gate ran at creation only. A legacy/tampered row (old
    build, or a DB-only attacker editing cookie_enc) must be refused at
    PROXY time — evaluate() is the decision point."""
    g = grants.create_grant("r5gate", "lab.local", "/", methods=["GET"],
                            session="sess=S3CRET")
    enc = grants.encrypt_secret("sess=EVIL\r\nX-MyProxy-Pwn: smuggle")
    d = dbmod.connect()
    with dbmod._LOCK:
        d.execute("UPDATE grants SET cookie_enc=? WHERE id=?", (enc, g["id"]))
        d.commit()
    decision = grants.evaluate(g["token"], "GET",
                               "http://lab.local/search?q=1")
    assert not decision["allowed"], "tampered row must be denied at proxy time"
    assert "control characters" in decision["reason"]


def test_proxytime_gate_passes_clean_session(session_row):
    g = grants.create_grant("r5clean", "lab.local", "/", methods=["GET"],
                            session="sess=S3CRET")
    decision = grants.evaluate(g["token"], "GET",
                               "http://lab.local/search?q=1")
    assert decision["allowed"]


def test_proxytime_gate_tolerates_tabs(session_row):
    """Tab is legal inside a cookie value; the  creation gate allows it
    and the proxy-time gate must too."""
    g = grants.create_grant("r5tab", "lab.local", "/", methods=["GET"],
                            session="sess=S3CRET; theme=dark\tmode=on")
    decision = grants.evaluate(g["token"], "GET",
                               "http://lab.local/search?q=1")
    assert decision["allowed"]


# ================================================================ 
def test_fuse_kill_state(session_row):
    """spend() must report the post-settle budget state so the proxy can
    withhold an overshooting body (the response hook runs BEFORE the
    client receives it)."""
    g = grants.create_grant("r5fuse", "lab.local", "/", methods=["GET"],
                            session="sess=S3CRET", budget_kb=2)
    st = grants.spend(g["token"], 1000)
    assert st["over"] is False and st["bytes_out"] == 1000
    st2 = grants.spend(g["token"], 60000)          # 61 KB through 2 KB
    assert st2["over"] is True, "overshoot must be reported"
    assert st2["bytes_out"] >= 61000
    # the fuse ALSO denies the next request
    decision = grants.evaluate(g["token"], "GET", "http://lab.local/search")
    assert not decision["allowed"]
    assert "byte budget" in decision["reason"]


def test_fuse_kill_state_unknown_token():
    assert grants.spend("mpxg_nonexistent", 500) is None


# ================================================================ 
def test_nan_budget_is_grant_error(session_row):
    with pytest.raises(grants.GrantError):
        grants.create_grant("r5nan", "lab.local", "/", methods=["GET"],
                            session="sess=S3CRET", budget_kb=float("nan"))


def test_inf_and_nonnumeric_fields_are_grant_error(session_row):
    for kwargs in ({"ttl_min": float("inf")}, {"rate_min": float("nan")},
                   {"max_uses": "abc"}, {"budget_kb": float("inf")}):
        with pytest.raises(grants.GrantError):
            grants.create_grant("r5bad", "lab.local", "/", methods=["GET"],
                                session="sess=S3CRET", **kwargs)


def test_nan_via_raw_json_is_400_not_500():
    """End-to-end: the raw JSON literal NaN (Python's json parser accepts
    it) must answer a clean 422 whose BODY is strict JSON — never a 500
    (the pre-correction crash was FastAPI's own error handler dying on the NaN
    it was embedding)."""
    os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")
    from fastapi.testclient import TestClient
    from backend import api as apimod
    client = TestClient(apimod.app)
    r = client.post(
        "/api/grants",
        content=b'{"name":"r5nan2","host":"lab.local","path_prefix":"/",'
                b'"methods":["GET"],"budget_kb":NaN,"max_uses":5}',
        headers={"Content-Type": "application/json"})
    assert r.status_code in (400, 422),\
        "got %s: %s" % (r.status_code, r.text[:120])
    json.loads(r.text)          # the refusal body itself must be strict JSON
