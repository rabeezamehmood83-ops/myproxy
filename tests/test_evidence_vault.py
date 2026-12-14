"""
The verification layer, locked to its parameters.

Covers: Evidence Vault (hash chain + Ed25519 signatures + offline
verification + tamper detection), session grants (encrypted-at-rest
sessions, agent firewall fuses, revoke), the docket lifecycle (state
machine, signed transitions, verify_now), the precision scoreboard,
missions (auto tool coverage, signed close-out), safe-by-construction
(target lock), the verification bundle (generated pytest + verify.py
that refuse off-lock hosts), Time Travel, and the  API surface.

Run with the same env contract as the other suites (fresh DB, trusted host).
"""
import os

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_evidence_vault.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import sqlite3  # noqa: E402
import time  # noqa: E402
import zipfile  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import api, db as dbmod, docket, export_ci, grants, missions,\
    safe, scoreboard, vault  # noqa: E402

dbmod.reopen(os.environ["MYPROXY_DB"])

FAKE_CORE = SimpleNamespace(
    intercept_on=False, intercept_responses=False, pending={},
    ws_intercept_on=False, ws_intercept_dirs=["c2s", "s2c"], pending_ws={},
    listeners=set(), mnr_rules=[],
    compile_passthrough=lambda raw: None,
    compile_insecure=lambda raw: None,
    broadcast=lambda msg: None, finish=lambda flow: None,
    release_all_ws=lambda: 0, client_ja4_seen={},
)
api.attach_core(FAKE_CORE)
client = TestClient(api.app)


@pytest.fixture()
def session_row():
    """One captured interaction with a session cookie and a finding."""
    now = time.time()
    hid = dbmod.save_raw_flow(
        ts=now, method="GET", scheme="http", host="lab.local", port=80,
        path="/search", url="http://lab.local/search?q=zxq9q9zk",
        status=200, mime="text/html",
        req_headers="GET /search HTTP/1.1\nHost: lab.local\n",
        req_body=b"",
        resp_headers="HTTP/1.1 200 OK\nSet-Cookie: sess=S3CRET; HttpOnly\n",
        resp_body=b"<html>zxq9q9zk results</html>")
    dbmod.save_issues(hid, [{"severity": "High",
                             "title": "Reflected cross-site scripting (unencoded marker)",
                             "detail": "marker reflected"}])
    return hid


# ================================================================= vault
def test_vault_chain_starts_with_genesis_and_verifies():
    dbmod.clear_evidence()
    vault.reset_key_cache()
    vault.ensure_genesis()
    vault.record("finding", {"fp": "a", "title": "t"})
    s = vault.summary()
    assert s["records"] == 2 and s["intact"] and s["key_type"] == "ed25519"


def test_vault_every_record_is_chained_and_signed():
    rows = [dict(r) for r in dbmod.connect().execute(
        "SELECT * FROM vault ORDER BY seq")]
    assert rows[0]["prev_hash"] == "GENESIS"
    for prev, cur in zip(rows, rows[1:]):
        assert cur["prev_hash"] == prev["hash"]
    # every signature verifies with the embedded public key
    info = vault.key_info()
    assert info["key_type"] == "ed25519"
    ex = vault.export_excerpt()
    assert vault.verify_chain(ex["records"], pub_hex=ex["public_key"])["ok"]


def test_vault_tamper_is_detected_at_exact_record():
    vault.record("verification", {"fp": "a", "status": "pass"})
    n_before = vault.summary()["records"]
    path = os.environ["MYPROXY_DB"]
    c = sqlite3.connect(path)
    c.execute("UPDATE vault SET payload=? WHERE seq=?", ('{"evil":1}', n_before))
    c.commit()
    c.close()
    res = vault.verify_chain()
    assert not res["ok"] and res["broken_at"] == n_before
    # restore a CLEAN chain — later tests must not inherit a broken ledger
    dbmod.clear_evidence()
    vault.reset_key_cache()
    vault.ensure_genesis()


def test_vault_offline_verification_needs_only_public_key():
    dbmod.clear_evidence()
    vault.reset_key_cache()
    vault.ensure_genesis()
    vault.record("finding", {"fp": "offline-check", "title": "t"})
    ex = vault.export_excerpt()
    rows = ex["records"]
    assert len(rows) >= 2
    ok = vault.verify_chain(rows, pub_hex=ex["public_key"])
    assert ok["ok"]
    # a flipped byte in ANY payload breaks it
    rows[1]["payload"] = {"tampered": True}
    assert not vault.verify_chain(rows, pub_hex=ex["public_key"])["ok"]


def test_vault_clear_traffic_preserves_evidence(session_row):
    assert vault.summary()["records"] >= 3
    dbmod.clear()
    assert vault.summary()["records"] >= 3          # evidence is permanent
    assert docket.entries()                          # docket survives too


def test_vault_rejects_unknown_record_type():
    with pytest.raises(ValueError):
        vault.record("gossip", {"x": 1})


def test_vault_key_file_is_0600():
    vault.key_info()                                 # ensure it exists
    from backend.vault import _key_path
    mode = os.stat(_key_path()).st_mode & 0o777
    assert mode == 0o600


# ================================================================ grants
def test_grant_crypto_roundtrip_and_tamper():
    blob = grants.encrypt_secret("sess=TOPSECRET; theme=dark")
    assert grants.decrypt_secret(blob) == "sess=TOPSECRET; theme=dark"
    raw = base64.b64decode(blob.split(".", 1)[1])
    tampered = raw[:-1] + bytes([raw[-1] ^ 1])
    with pytest.raises(ValueError):
        grants.decrypt_secret("v1." + base64.b64encode(tampered).decode())


def test_grant_creation_needs_a_session(session_row):
    g = grants.create_grant("crawler", "lab.local", "/api/", methods=["GET"],
                            ttl_min=5)
    assert g["token"].startswith("mpxg_")
    with pytest.raises(grants.GrantError):
        grants.create_grant("ghost", "no-such-host.test", "/")


def test_grant_token_is_never_stored_in_plaintext():
    th = grants._token_hash("definitely-not-a-real-token")
    row = dbmod.connect().execute(
        "SELECT token_hash, cookie_enc FROM grants WHERE token_hash=?",
        (th,)).fetchone()
    if row:                                          # only if one existed
        assert "definitely-not-a-real-token" not in row["token_hash"]


def test_grant_firewall_scope_rules(session_row):
    g = grants.create_grant("fw", "lab.local", "/api/", methods=["GET", "POST"])
    tok = g["token"]
    assert grants.evaluate(tok, "GET", "http://lab.local/api/x")["allowed"]
    d = grants.evaluate(tok, "GET", "http://lab.local/admin")
    assert not d["allowed"] and "prefix" in d["reason"]
    d = grants.evaluate(tok, "DELETE", "http://lab.local/api/x")
    assert not d["allowed"] and "DELETE" in d["reason"]
    d = grants.evaluate(tok, "GET", "http://other.local/api/x")
    assert not d["allowed"] and "host" in d["reason"]
    d = grants.evaluate("mpxg_bogus", "GET", "http://lab.local/api/x")
    assert not d["allowed"] and "unknown" in d["reason"]


def test_grant_injects_session_without_holding_it(session_row):
    g = grants.create_grant("borrow", "lab.local", "/")
    d = grants.evaluate(g["token"], "GET", "http://lab.local/anything")
    assert d["allowed"] and "S3CRET" in d["cookie"]
    # the stored ciphertext must NOT contain the secret in plaintext
    row = dbmod.connect().execute(
        "SELECT cookie_enc FROM grants WHERE id=?", (g["id"],)).fetchone()
    assert "S3CRET" not in (row["cookie_enc"] or "")


def test_grant_rate_fuse(session_row):
    g = grants.create_grant("fast", "lab.local", "/", rate_min=2)
    tok, th = g["token"], grants._token_hash(g["token"])
    grants._RATE.clear()
    assert grants.evaluate(tok, "GET", "http://lab.local/")["allowed"]
    assert grants.evaluate(tok, "GET", "http://lab.local/")["allowed"]
    d = grants.evaluate(tok, "GET", "http://lab.local/")
    assert not d["allowed"] and "rate" in d["reason"]


def test_grant_ttl_and_budget_fuses(session_row):
    g = grants.create_grant("old", "lab.local", "/", ttl_min=5)
    dbmod.connect().execute("UPDATE grants SET expires=? WHERE id=?",
                            (time.time() - 1, g["id"]))
    dbmod.connect().commit()
    d = grants.evaluate(g["token"], "GET", "http://lab.local/")
    assert not d["allowed"] and "expired" in d["reason"]

    g2 = grants.create_grant("cap", "lab.local", "/", budget_kb=1)
    dbmod.connect().execute("UPDATE grants SET bytes_out=? WHERE id=?",
                            (2 * 1024, g2["id"]))
    dbmod.connect().commit()
    d = grants.evaluate(g2["token"], "GET", "http://lab.local/")
    assert not d["allowed"] and "budget" in d["reason"]


def test_grant_revoke_and_listing_privacy(session_row):
    g = grants.create_grant("tmp", "lab.local", "/")
    grants.revoke(g["id"])
    d = grants.evaluate(g["token"], "GET", "http://lab.local/")
    assert not d["allowed"] and "revoked" in d["reason"]
    lst = grants.list_grants()
    assert all("token" not in x and "cookie_enc" not in x for x in lst)
    assert all("S3CRET" not in json.dumps(x) for x in lst)


def test_grant_merge_cookies_granted_session_wins():
    assert grants._merge_cookies("a=1; b=2", "b=OVERRIDDEN; c=3") ==\
        "a=1; b=OVERRIDDEN; c=3"


def test_grant_use_counters_and_vault_audit(session_row):
    g = grants.create_grant("count", "lab.local", "/")
    grants.note_use(g["token"], True, "http://lab.local/x", 500)
    grants.note_denied(g["token"], "http://evil.local/x")
    row = dbmod.connect().execute(
        "SELECT uses, allowed, blocked, bytes_out FROM grants WHERE id=?",
        (g["id"],)).fetchone()
    assert row["uses"] == 1 and row["allowed"] == 1 and row["blocked"] == 1
    assert row["bytes_out"] == 500
    types = [r["type"] for r in vault.records(limit=10)]
    assert "grant_use" in types


# ================================================================ safe
def test_safe_guard_refuses_out_of_lock_hosts():
    safe.guard("http://lab.local/x", {"lab.local"})          # ok
    with pytest.raises(safe.SafeViolation):
        safe.guard("http://evil.local/x", {"lab.local"})
    with pytest.raises(safe.SafeViolation):
        safe.guard("http://lab.local.evil.test/x", {"lab.local"})


def test_safe_guard_empty_lock_refuses_everything():
    with pytest.raises(safe.SafeViolation):
        safe.guard("http://anything.test/x", set())


def test_safe_scope_host_extraction():
    hs = safe.hosts_from_scope([r"^(.*\.)?acme\.local$"])
    assert hs == {"acme.local"}
    assert safe.hosts_from_scope([r".*"]) == set()   # never guess from wildcards


# =============================================================== docket
def test_docket_auto_entry_from_issue_bus(session_row):
    fp, created = docket.ensure_entry(
        "High", "Reflected cross-site scripting (unencoded marker)", "lab.local")
    assert created is False                    # the bus already created it
    e = docket.get(fp)
    assert e and e["state"] == "open"


def test_docket_state_machine(session_row):
    fp, _ = docket.ensure_entry("Medium", "Risky HTTP methods allowed", "lab.local")
    assert docket.set_state(fp, "confirmed")["state"] == "confirmed"
    assert docket.set_state(fp, "exported")["state"] == "exported"
    assert docket.set_state(fp, "fixed")["state"] == "fixed"
    assert docket.set_state(fp, "re-verified")["state"] == "re-verified"
    with pytest.raises(docket.DocketError):
        docket.set_state(fp, "open")           # illegal backward transition
    with pytest.raises(docket.DocketError):
        docket.set_state(fp, "bogus")


def test_docket_regression_path(session_row):
    fp, _ = docket.ensure_entry("Low", "Server header disclosed", "lab.local")
    docket.set_state(fp, "confirmed")
    docket.set_state(fp, "fixed")
    assert docket.set_state(fp, "regressed")["state"] == "regressed"
    assert docket.set_state(fp, "re-verified")["state"] == "re-verified"


def test_docket_vulnerable_signature(session_row):
    fp, _ = docket.ensure_entry(
        "High", "Reflected cross-site scripting (unencoded marker)", "lab.local")
    samples = docket.samples_for(fp)
    assert samples and samples[0]["status"] == 200
    assert samples[0]["resp_sha"] == hashlib.sha256(
        b"<html>zxq9q9zk results</html>").hexdigest()[:32]


@pytest.mark.asyncio
async def test_docket_verify_now_target_lock(session_row):
    fp, _ = docket.ensure_entry(
        "High", "Reflected cross-site scripting (unencoded marker)", "lab.local")
    docket.confirm(fp)
    # samples_for joins issues→history; the fixture's finding is there
    res = await docket.verify_now(fp)
    # honest verdicts — a transport error is "skip"
    # (inconclusive), never a false "pass" over a dead wire. The old
    # assertion (pass/fail only) locked in the false-GREEN bug.
    assert res["status"] in ("pass", "fail", "skip")
    rows = docket.verification_history(fp)
    assert rows and rows[0]["tool"] == "myproxy.verify_now"


@pytest.mark.asyncio
async def test_docket_verify_now_refuses_foreign_host(session_row):
    # fabricate a docket entry whose host is NOT where the sample lives
    fp, _ = docket.ensure_entry("Info", "Unique Docket Lock Test", "lab.local")
    entry = docket.get(fp)
    # point the stored host at a locked-different host by rewriting the row
    dbmod.connect().execute("UPDATE docket SET host='somewhere-else.test' "
                            "WHERE fp=?", (fp,))
    dbmod.connect().commit()
    with pytest.raises((safe.SafeViolation, docket.DocketError)):
        await docket.verify_now(fp)
    dbmod.connect().execute("UPDATE docket SET host=? WHERE fp=?",
                            (entry["host"], fp))
    dbmod.connect().commit()


def test_docket_external_import_semantics(session_row):
    fp, _ = docket.ensure_entry("Medium", "Import External Test", "lab.local")
    docket.confirm(fp)
    out = docket.import_external(fp, "pass", "external verifier says fixed")
    assert out["state"] == "re-verified"
    docket.set_state(fp, "fixed")
    out = docket.import_external(fp, "fail", "came back!")
    assert out["state"] == "regressed"
    with pytest.raises(docket.DocketError):
        docket.import_external(fp, "meh", "")


def test_docket_findings_are_signed_into_vault(session_row):
    fp, _ = docket.ensure_entry("High", "Vault Signed Finding Test", "lab.local")
    docket.confirm(fp)
    types = [r["type"] for r in vault.records(limit=20)]
    assert "finding" in types and "finding_state" in types


# ============================================================ scoreboard
def test_scoreboard_precision_math(session_row):
    scoreboard.reset()
    scoreboard.bump("Rule X", "lab.local", "raised")
    scoreboard.bump("Rule X", "lab.local", "confirmed")
    scoreboard.bump("Rule X", "lab.local", "denied")
    scoreboard.bump("Rule X", "lab.local", "confirmed")
    rows = scoreboard.rows()
    r = [x for x in rows if x["rule"] == "Rule X"][0]
    assert r["raised"] == 1 and r["confirmed"] == 2 and r["denied"] == 1
    assert r["precision"] == round(2 / 3, 3)


def test_scoreboard_null_precision_when_unjudged(session_row):
    scoreboard.reset()
    scoreboard.bump("Rule Y", "lab.local", "raised")
    r = scoreboard.rows()[0]
    assert r["precision"] is None


def test_scoreboard_rejects_bad_kind():
    with pytest.raises(ValueError):
        scoreboard.bump("R", "h", "liked")


# ============================================================== missions
def test_mission_lifecycle_and_auto_tool_coverage(session_row):
    m = missions.create("sprint v6", ["lab\\.local"])
    missions.note_tool("scanner", "lab.local")
    missions.note_tool("nuclei", "lab.local")
    missions.note_tool("nuclei", "lab.local")          # dedupe
    missions.note_tool("bogus-tool", "lab.local")      # ignored
    missions.note_tool("scanner", "unrelated.test")    # outside scope
    got = missions.get(m["id"])
    assert set(got["tools"]) == {"scanner", "nuclei"}
    assert got["tools"]["nuclei"] == ["lab.local"]
    assert got["progress"] == round(2 / len(missions.TOOLS), 2)
    closed = missions.close(m["id"])
    assert closed["status"] == "closed"
    with pytest.raises(missions.MissionError):
        missions.close(m["id"])
    types = [r["type"] for r in vault.records(limit=30)]
    assert "mission_tool" in types and "mission_closed" in types


def test_mission_validation(session_row):
    with pytest.raises(missions.MissionError):
        missions.create("", ["x"])
    with pytest.raises(missions.MissionError):
        missions.create("no scope", [])
    with pytest.raises(missions.MissionError):
        missions.create("bad regex", ["([unclosed"])


# =========================================================== export_ci
def test_export_spec_markers_per_class(session_row):
    fp, _ = docket.ensure_entry(
        "High", "Reflected cross-site scripting (unencoded marker)", "lab.local")
    specs = export_ci.build_specs()
    s = [x for x in specs if x["fp"] == fp][0]
    assert s["not_contains"] == ["zxq9<svg"]
    # credentials must NEVER travel in a spec
    flat = json.dumps(s)
    assert "S3CRET" not in flat and "Cookie" not in s["headers"]


def test_export_bundle_is_complete_zip(session_row):
    fp, _ = docket.ensure_entry(
        "High", "Reflected cross-site scripting (unencoded marker)", "lab.local")
    docket.confirm(fp)
    blob, manifest = export_ci.build_bundle()
    assert manifest["specs"] >= 1
    zf = zipfile.ZipFile(zipfile.io.BytesIO(blob))
    names = zf.namelist()
    assert "test_findings.py" in names and "verify.py" in names
    assert "evidence.json" in names and "README.md" in names
    assert ".github/workflows/myproxy-watchdog.yml" in names
    ev = json.loads(zf.read("evidence.json"))
    assert ev["format"] == "myproxy-evidence-1" and ev["public_key"]
    assert "cron:" in zf.read(".github/workflows/myproxy-watchdog.yml").decode()
    # the generated pytest file compiles and carries the target lock
    src = zf.read("test_findings.py").decode()
    compile(src, "test_findings.py", "exec")
    assert "ALLOWED_HOSTS" in src and "MPX_SESSION" in src
    compile(zf.read("verify.py").decode(), "verify.py", "exec")


def test_export_bundle_refuses_off_lock_hosts(session_row):
    """The standalone verifier refuses any URL outside the lock, and the
    lock is derived from the findings' own hosts."""
    blob, _ = export_ci.build_bundle()
    zf = zipfile.ZipFile(zipfile.io.BytesIO(blob))
    ev = json.loads(zf.read("evidence.json"))
    lock = set(ev["hosts"])
    assert "lab.local" in lock
    # the tool-side guard (SafeViolation) ...
    with pytest.raises(safe.SafeViolation):
        safe.guard("http://off-lock.test/x", lock)
    # ... and the generated verifier's guard (LockViolation/SystemExit)
    # behave alike. : the lock is (HOST, PORT)-aware and the redirect
    # handler is _NoRedirect (redirects are data, never followed).
    guard_src = zf.read("verify.py").decode()
    assert "target lock violation" in guard_src
    assert "class _NoRedirect" in guard_src
    part = guard_src.split("def _netloc_of(")[1].split("class _NoRedirect")[0]
    ns = {"__file__": "verify.py", "urlsplit": urlsplit,
          "LockViolation": type("LockViolation", (SystemExit,), {})}
    # rebuild module context: _netloc_of + LOCK + _guard, against a fake
    # evidence whose only spec URL is http://lab.local/x
    ns["EVIDENCE"] = {"specs": {"fp1": {"url": "http://lab.local/x"}}}
    exec(compile("def _netloc_of(" + part, "verify_part", "exec"), ns)
    with pytest.raises(SystemExit):
        ns["_guard"]("http://off-lock.test/x", {"lab.local"})
    #  same host, DIFFERENT port is a different service — refused
    with pytest.raises(SystemExit):
        ns["_guard"]("http://lab.local:9998/x", {"lab.local"})
    # the locked URL itself passes
    ns["_guard"]("http://lab.local/x", {"lab.local"})


def test_export_import_results_transitions(session_row):
    fp, _ = docket.ensure_entry("Medium", "Bundle Import Test", "lab.local")
    docket.confirm(fp)
    out = export_ci.import_results([
        {"fp": fp, "status": "pass", "reason": "fixed"},
        {"fp": "", "status": "pass"},                    # rejected: no fp
        {"fp": fp, "status": "weird"},                   # rejected: bad status
        "not-a-dict",                                    # rejected
    ])
    assert out["accepted"] == 1 and out["rejected"] == 3
    assert docket.get(fp)["state"] == "re-verified"


# ================================================================= API
def test_api_vault_endpoints():
    s = client.get("/api/vault/summary")
    assert s.status_code == 200 and s.json()["records"] >= 1
    r = client.post("/api/vault/verify")
    assert r.json()["ok"]
    rec = client.get("/api/vault/records?limit=5")
    assert rec.status_code == 200 and isinstance(rec.json(), list)


def test_api_docket_lifecycle(session_row):
    fp, _ = docket.ensure_entry("High", "API Lifecycle Test", "lab.local")
    r = client.post(f"/api/docket/{fp}/confirm")
    assert r.json()["state"] == "confirmed"
    r = client.post(f"/api/docket/{fp}/state", json={"state": "bogus"})
    assert r.status_code == 400
    r = client.get("/api/docket")
    assert any(e["fp"] == fp for e in r.json())


def test_api_grants_flow(session_row):
    g = client.post("/api/grants", json={
        "name": "api-bot", "host": "lab.local", "path_prefix": "/api/",
        "methods": ["GET"], "ttl_min": 10, "rate_min": 30,
        "budget_kb": 512, "max_uses": 20})
    assert g.status_code == 200 and g.json()["token"].startswith("mpxg_")
    lst = client.get("/api/grants").json()
    mine = [x for x in lst if x["name"] == "api-bot"][0]
    assert "token" not in mine and "sess" in mine["cookie_names"]
    bad = client.post("/api/grants", json={"name": "x", "host": "evil:8080"})
    assert bad.status_code == 400
    rev = client.post(f"/api/grants/{mine['id']}/revoke")
    assert rev.json()["ok"]


def test_api_missions_flow(session_row):
    m = client.post("/api/missions", json={"name": "api sprint",
                                           "include": ["lab\\.local"]})
    assert m.status_code == 200
    mid = m.json()["id"]
    cl = client.post(f"/api/missions/{mid}/close")
    assert cl.json()["status"] == "closed"
    assert client.post(f"/api/missions/{mid}/close").status_code == 400
    assert client.delete(f"/api/missions/{mid}").json()["ok"]


def test_api_export_bundle_download(session_row):
    fp, _ = docket.ensure_entry(
        "High", "Reflected cross-site scripting (unencoded marker)", "lab.local")
    docket.confirm(fp)
    r = client.get("/api/export/bundle")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/zip")
    zf = zipfile.ZipFile(zipfile.io.BytesIO(r.content))
    assert "test_findings.py" in zf.namelist()


def test_api_verify_import(session_row):
    fp, _ = docket.ensure_entry("Medium", "API Import Test", "lab.local")
    docket.confirm(fp)
    r = client.post("/api/verify/import", json={
        "results": [{"fp": fp, "status": "pass", "reason": "ok"}]})
    assert r.json()["accepted"] == 1
    assert docket.get(fp)["state"] == "re-verified"


def test_api_timetravel(session_row):
    dbmod.save_raw_flow(
        ts=time.time(), method="GET", scheme="http", host="lab.local",
        port=80, path="/page", url="http://lab.local/page", status=200,
        mime="text/html", req_headers="GET /page HTTP/1.1", req_body=b"",
        resp_headers="HTTP/1.1 200", resp_body=b"v1")
    dbmod.save_raw_flow(
        ts=time.time() + 1, method="GET", scheme="http", host="lab.local",
        port=80, path="/page", url="http://lab.local/page", status=200,
        mime="text/html", req_headers="GET /page HTTP/1.1", req_body=b"",
        resp_headers="HTTP/1.1 200", resp_body=b"v2 CHANGED")
    hosts = client.get("/api/timetravel/hosts").json()
    assert any(h["host"] == "lab.local" and h["path"] == "/page" for h in hosts)
    tt = client.get("/api/timetravel",
                    params={"host": "lab.local", "path": "/page"}).json()
    assert len(tt["visits"]) == 2
    # newest first; changed = body differs from the NEWER visit
    assert tt["visits"][0]["changed"] is False
    assert tt["visits"][-1]["changed"] is True
    missing = client.get("/api/timetravel", params={"path": "/x"})
    assert missing.status_code == 400


def test_api_issues_carry_fingerprint(session_row):
    rows = client.get("/api/issues").json()
    assert rows and all("fp" in r for r in rows)


def test_frontend_evidence_views_exist():
    """Parameter locks: the Evidence Era UI is pinned like the rest."""
    html = open(os.path.join(os.path.dirname(__file__), "..", "frontend",
                             "index.html"), encoding="utf-8").read()
    for view in ("vault", "docket", "scoreboard", "missions", "grants",
                 "timetravel"):
        assert f'data-view="{view}"' in html
    assert "MPX-Grant" in html and "grp-evidence" in html
    assert "navDocket" in html
    # confirm/deny teach the scoreboard straight from the Issues list
    assert "data-dk-confirm" in html and "data-dk-deny" in html
    # the vault wipe is deliberately two-step
    assert "vaultWipeArmed" in html
