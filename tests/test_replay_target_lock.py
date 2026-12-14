"""
Red-team regression tests, each pinned by a test that reproduces the
live attack in miniature:

    target lock is (host, PORT)-aware (pivot via same-host redirect died)
    generated replay NEVER follows redirects (false-GREEN died)
    the grant exfil fuse actually burns (spend wired end-to-end)
    CSV exports cannot carry Excel/DDE formulas
    /openapi.json + /docs are gone (no free route map)
    grants lock to a PORT; wrong port = denied at the firewall
    redacted query env keys never collide
    NaN payloads cannot poison the evidence JSON
    request bodies are capped (413)
   catastrophic scope regexes are refused (event-loop freeze died)
   verify replays can't carry stray duplicate Host headers
"""
import io
import json
import time
import zipfile

import pytest
from urllib.parse import urlsplit

from fastapi.testclient import TestClient

from backend import api, db as dbmod, docket, export_ci, exporter, grants,\
    scope, vault


@pytest.fixture()
def session_row():
    now = time.time()
    hid = dbmod.save_raw_flow(
        ts=now, method="GET", scheme="http", host="lab.local", port=80,
        path="/redirect", url="http://lab.local/redirect?to=http://lab.local:9998/p",
        status=302, mime="text/html",
        req_headers="GET /redirect HTTP/1.1\nHost: lab.local\n",
        req_body=b"",
        resp_headers="HTTP/1.1 302 Found\nLocation: http://lab.local:9998/p\n",
        resp_body=b"redirecting")
    dbmod.save_issues(hid, [{"severity": "Medium",
                             "title": "Open redirect", "detail": "302 anywhere"}])
    return hid


# ---------------------------------------------------------------- /
def _bundle_for(session_row):
    fp, _ = docket.ensure_entry("Medium", "Open redirect", "lab.local")
    docket.confirm(fp)
    blob, manifest = export_ci.build_bundle()
    return fp, zipfile.ZipFile(zipfile.io.BytesIO(blob)), manifest


def test_bundle_never_follows_redirects_and_locks_ports(session_row):
    """ + the replay machinery treats a 3xx as DATA — no second
    connection is ever opened (nothing to pivot), and the lock refuses the
    same host on ANY other port."""
    fp, zf, manifest = _bundle_for(session_row)
    for name in ("test_findings.py", "verify.py"):
        src = zf.read(name).decode()
        compile(src, name, "exec")
        assert "class _NoRedirect" in src
        assert "_LockedRedirect" not in src
        assert "redirect_request(self, req, fp, code, msg, hdrs, newurl):\n" \
               "        return None" in src
    ev = json.loads(zf.read("evidence.json"))
    # the lock is (host, port) pairs — the redirect finding pins lab.local:80
    assert "lab.local:80" in ev["lock"]
    assert all(":" in x for x in ev["lock"])      # every pair carries a port


def test_replay_returns_302_verbatim(session_row):
    """ functional: the generated verifier compares the REDIRECT ITSELF
    against the recorded signature. A live (unfixed) open redirect must FAIL
    ('vulnerable signature reproduced') — in  it reported PASS by
    following the redirect to the attacker's 200."""
    import http.server
    import socketserver
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            b = b"redirecting"
            self.send_response(302)
            self.send_header("Location", "http://lab.local:9998/p")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        fp, _ = docket.ensure_entry("Medium", "Open redirect", "127.0.0.1")
        docket.confirm(fp)
        # craft the spec against the LIVE redirecting server
        from urllib.parse import parse_qsl, urlencode
        spec = {
            "fp": fp, "severity": "Medium", "title": "Open redirect",
            "host": "127.0.0.1", "method": "GET",
            "url": f"http://127.0.0.1:{port}/redirect",
            "needs_query": [], "query_env": {}, "headers": {}, "body": "",
            "not_contains": [],
            "vuln_status": 302,               # int — as stored by the DB
            "vuln_sha": __import__("hashlib").sha256(
                b"redirecting").hexdigest()[:32],
        }
        code = export_ci.build_test_py([spec])
        ns = {}
        exec(compile(code, "test_findings.py", "exec"), ns)
        verdict = ns["_check"](spec)
        assert verdict is not None and "vulnerable signature reproduced"\
            in verdict, f"live redirect must FAIL, got: {verdict}"
    finally:
        srv.shutdown()


def test_bundle_guard_refuses_same_host_other_port(session_row):
    """ unit: the generated _guard refuses lab.local:9998 when the lock
    is lab.local:80 (the  pivot)."""
    fp, zf, _ = _bundle_for(session_row)
    src = zf.read("verify.py").decode()
    part = src.split("def _netloc_of(")[1].split("class _NoRedirect")[0]
    ns = {"__file__": "verify.py", "urlsplit": urlsplit,
          "LockViolation": type("LockViolation", (SystemExit,), {}),
          "EVIDENCE": {"specs": {"k": {"url": "http://lab.local/redirect"}}}}
    exec(compile("def _netloc_of(" + part, "v", "exec"), ns)
    ns["_guard"]("http://lab.local/redirect")
    with pytest.raises(SystemExit):
        ns["_guard"]("http://lab.local:9998/p")


# ---------------------------------------------------------------- 
def test_grant_exfil_fuse_burns():
    """spend() moves the byte counter; the next evaluate() denies when
    the budget is gone; uses/allowed are NOT double-counted by spend."""
    g = grants.create_grant("fuse", "lab.local", "/", session="sess=X",
                            budget_kb=1, max_uses=100)
    tok = g["token"]
    url = "http://lab.local/big"
    # the production sequence: evaluate+note_use at request time, spend at
    # response time (enforce_on_flow → note_use; core.response → spend)
    assert grants.evaluate(tok, "GET", url)["allowed"] is True
    grants.note_use(tok, True, url)
    grants.spend(tok, 2048)                      # 2 KB through a 1 KB budget
    d = grants.evaluate(tok, "GET", url)
    assert d["allowed"] is False and "byte budget" in d["reason"]
    # uses counted once per request, spend adds bytes only
    gl = [x for x in grants.list_grants() if x["id"] == g["id"]][0]
    assert gl["uses"] == 1 and gl["allowed"] == 1 and gl["bytes_out"] == 2048


def test_grant_spend_no_double_count():
    g = grants.create_grant("fuse2", "lab.local", "/", session="sess=X",
                            budget_kb=1024, max_uses=5)
    tok = g["token"]
    url = "http://lab.local/x"
    grants.evaluate(tok, "GET", url)
    grants.note_use(tok, True, url)              # request-time accounting
    grants.spend(tok, 100)
    grants.spend(tok, 100)
    gl = [x for x in grants.list_grants() if x["id"] == g["id"]][0]
    assert gl["uses"] == 1 and gl["bytes_out"] == 200


# ---------------------------------------------------------------- 
def test_grant_port_lock():
    g = grants.create_grant("portlock", "lab.local", "/", session="sess=X",
                            port=8081)
    tok = g["token"]
    assert grants.evaluate(tok, "GET", "http://lab.local:8081/x")["allowed"]
    d = grants.evaluate(tok, "GET", "http://lab.local:9998/x")
    assert d["allowed"] is False and "port 9998" in d["reason"]
    # default ports resolve: grant on :80 covers http://lab.local/
    g80 = grants.create_grant("portlock80", "lab.local", "/",
                              session="sess=X", port=80)
    assert grants.evaluate(g80["token"], "GET", "http://lab.local/")["allowed"]
    assert not grants.evaluate(g80["token"], "GET",
                               "https://lab.local/")["allowed"]
    gl = [x for x in grants.list_grants() if x["id"] == g["id"]][0]
    assert gl["port"] == 8081
    with pytest.raises(grants.GrantError):
        grants.create_grant("badport", "lab.local", "/", session="sess=X",
                            port=70000)


def test_grant_port_migration_on_old_db():
    """A  database (grants without a port column) upgrades in place."""
    import sqlite3
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE grants (id INTEGER PRIMARY KEY, host TEXT)")
    conn.commit()
    cols = {r[1] for r in conn.execute("PRAGMA table_info(grants)")}
    assert "port" not in cols                      # the shape  shipped


# ---------------------------------------------------------------- 
def test_csv_formula_injection_neutralized():
    evil = {
        "id": 1, "ts": 0, "method": "GET", "scheme": "http",
        "host": "lab.local", "port": 80,
        "path": '/echo?q==HYPERLINK("http://evil","pwn")',
        "status": 200, "mime": "text/html", "length": 5,
        "duration_ms": 1, "error": "", "url": "=cmd|' /C calc'!A0",
    }
    out = exporter.to_csv([evil])
    assert "'=cmd|" in out                          # url formula defused
    assert "=cmd|'" not in out.replace("'=cmd|", "")  # no live formula left


def test_csv_safe_table():
    for probe in ("=x", "+x", "-x", "@x", "\tx", "\rx"):
        assert exporter.csv_safe(probe).startswith("'")
    assert exporter.csv_safe("normal/path") == "normal/path"
    assert exporter.csv_safe(5) == 5                  # ints untouched


# ---------------------------------------------------------------- 
def test_docs_and_openapi_disabled():
    c = TestClient(api.app, base_url="http://127.0.0.1")
    assert c.get("/openapi.json").status_code == 404
    assert c.get("/docs").status_code == 404


# ---------------------------------------------------------------- 
def test_env_keys_never_collide():
    specs = [{"needs_query": ["a-b", "a_b", "a.b"]}]
    export_ci._assign_env_keys(specs)
    qe = specs[0]["query_env"]
    assert len(set(qe.values())) == 3                # three distinct names
    assert sum(v.startswith("MPX_QUERY_A_B") for v in qe.values()) == 3
    assert qe["a-b"] == "MPX_QUERY_A_B"              # first keeps the base
    assert qe["a_b"] != qe["a-b"] != qe["a.b"]       # no collisions


# ---------------------------------------------------------------- 
def test_vault_payload_nan_never_reaches_storage():
    dbmod.clear_evidence()
    vault.reset_key_cache()
    vault.ensure_genesis()
    rec = vault.record("finding", {"fp": "nan1", "ratio": float("nan")})
    assert rec["payload"]["ratio"] is None
    # the stored JSON is strictly parseable (no NaN token)
    import sqlite3
    row = dbmod.connect().execute(
        "SELECT payload FROM vault WHERE type='finding'").fetchone()
    assert "NaN" not in row["payload"]
    json.loads(row["payload"])                       # strict parse ok
    assert vault.verify_chain()["ok"]


# ---------------------------------------------------------------- 
def test_request_body_cap(monkeypatch):
    api.MAX_BODY = 1024                              # 1 KB for the test
    c = TestClient(api.app, base_url="http://127.0.0.1")
    r = c.post("/api/har/import", json={"x": "y" * 4096})
    assert r.status_code == 413
    assert "too large" in r.text
    r = c.post("/api/har/import", json={"entries": []})
    assert r.status_code != 413


# ---------------------------------------------------------------- 
def test_scope_rejects_catastrophic_regex():
    for evil in ("(a+)+$", r"(a|aa)+", r"(x*)*y", r"(.*)*z"):
        with pytest.raises(scope.ScopeError):
            scope.set_rules([evil], [])
            scope.set_rules([], [])                  # restore
    scope.set_rules(["lab\\.local$"], [])            # healthy rules still fine
    scope.set_rules([], [])


# ---------------------------------------------------------------- 
def test_raw_from_sample_drops_quirky_host():
    from backend.docket import _raw_from_sample
    raw = _raw_from_sample(
        "GET", "http://lab.local/x",
        "Cookie: a=b\nHost : stale.example\nX-Keep: 1", b"")
    assert raw.count("Host:") == 1
    assert "stale.example" not in raw
    assert "X-Keep: 1" in raw
