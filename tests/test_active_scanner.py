"""
Feature tests — active scanner (pure parts), HAR/CSV export, sitemap,
cookies, decoder ops, intruder payload processing, repeater tabs, scope
quick-add, bulk delete, report.html, wordlists.

Runs after test_pure/test_api (pytest alphabetical order: test_active_scanner last),
so the shared test DB already has rows from earlier tests.
"""
import base64
import gzip
import json
import os

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_unit.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

from fastapi.testclient import TestClient  # noqa: E402

from backend import active, api, db as dbmod, decoder, exporter, intruder, scope  # noqa: E402

client = TestClient(api.app)

# Self-contained: attach the same full-shape fake core the other API test
# files use (test_api/test_field_report/test_websocket_cookiejar/test_checks_and_routes). This file used to pass
# test_intercept_drop_all ONLY because another file — imported earlier in a
# full-suite run — attached a core that persisted in the api module; run on
# its own, the endpoint 503'd. (Same class of bug as the flaky TE.CL test:
# hidden cross-file ordering dependencies.) Re-attaching is safe and
# idempotent — every file attaches an equivalent core, so import order no
# longer changes behaviour.
import types  # noqa: E402

api.attach_core(types.SimpleNamespace(
    intercept_on=False, intercept_responses=False, pending={},
    ws_intercept_on=False, ws_intercept_dirs=["c2s", "s2c"], pending_ws={},
    listeners=set(), mnr_rules=[],
    compile_passthrough=lambda raw: None,
    compile_insecure=lambda raw: None,
    broadcast=lambda msg: None, finish=lambda flow: None,
    release_all_ws=lambda: 0,
))


# ------------------------------------------------------------ active scanner (pure)
def test_injection_points_query_and_body():
    pts = active.injection_points("GET", "/search?q=a&page=2", "")
    assert ("query", "q") in pts and ("query", "page") in pts
    pts = active.injection_points(
        "POST", "/login", "user=admin&pass=secret&csrf=tok")
    assert ("body", "user") in pts
    # anti-tamper params (csrf & friends) are never mutated
    assert all(n != "csrf" for _, n in pts)
    # D2 correct (2026-11-19): credential params ARE collected now — the boolean
    # auth-bypass probe needs them (the AltoroMutual uid/pw case) — and
    # run_scan restricts them to the sqli probes via _AUTH_PARAM.
    assert ("body", "pass") in pts


def test_injection_points_cap():
    qs = "&".join(f"p{i}=x" for i in range(30))
    pts = active.injection_points("GET", f"/x?{qs}", "")
    assert len(pts) <= active.MAX_POINTS


def test_set_param_query_and_body():
    raw = "GET /a?q=old&x=1 HTTP/1.1\nHost: h\n\n"
    out = active._set_param(raw, "query", "q", "NEW")
    assert "q=NEW" in out and "x=1" in out
    out = active._set_param("POST /a HTTP/1.1\nHost: h\n\nu=old&k=1",
                            "body", "u", "NEW")
    assert "u=NEW" in out and "k=1" in out


def test_check_probes_hit_and_miss():
    # XSS reflected unencoded → High
    f = active._check("xss", "q", f"echo {active.XSS_MARK} end", 200, {})
    assert f and f["severity"] == "High"
    # nothing reflected → None
    assert active._check("xss", "q", "nothing here", 200, {}) is None
    # SSTI evaluated
    f = active._check("ssti", "t", "zq949zk9", 200, {})
    assert f and f["severity"] == "High"
    # traversal marker
    f = active._check("traversal", "f", "root:x:0:0:root:/root:/bin/bash", 200, {})
    assert f and f["severity"] == "High"
    # SQL error
    f = active._check("sqli", "q", "SQLite3::query(): unterminated quoted string", 500, {})
    assert f and f["severity"] == "High"
    # open redirect needs the param name in REDIR_PARAMS + 3xx location
    f = active._check("openredir", "next", "", 302,
                      {"location": "https://myproxy-openredir.example/zq9"})
    assert f and f["severity"] == "Medium"


def test_active_run_scan_against_local_server():
    """Full active scan against a live local echo target."""
    import asyncio
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Echo(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            # real apps URL-decode before reflecting — mimic that
            from urllib.parse import unquote
            body = f"echo:{unquote(self.path)}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    raw = (f"GET /search?q=hello HTTP/1.1\n"
           f"Host: 127.0.0.1:{port}\n"
           f"User-Agent: test\n\n")

    async def run():
        return await active.run_scan(raw, "http", probes=["xss", "reflect"],
                                     concurrency=4, delay=0.01)

    try:
        findings = asyncio.run(run())
    finally:
        srv.shutdown()
    # our local echo target reflects q unencoded → xss High + reflect Info
    assert any(f["probe"] == "xss" and f["severity"] == "High" for f in findings)
    assert any(f["probe"] == "reflect" for f in findings)


# ------------------------------------------------------------ export
def test_har_export_shape():
    r = client.get("/api/history.har")
    assert r.status_code == 200
    log = r.json()["log"]
    assert log["creator"]["name"] == "myproxy"
    for e in log["entries"]:
        assert {"startedDateTime", "request", "response", "timings"} <= set(e)
        assert e["request"]["method"]
        assert "url" in e["request"]


def test_csv_export():
    r = client.get("/api/history.csv")
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    head = r.text.splitlines()[0]
    assert head.startswith("id,time,method")


def test_response_body_download():
    r = client.get("/api/history/1/response_body")
    assert r.status_code in (200, 404)   # depends on row 1 existing


def test_history_sort_params():
    r = client.get("/api/history?sort=status&direction=asc")
    assert r.status_code == 200
    rows = r.json()["rows"]
    statuses = [x["status"] for x in rows]
    assert statuses == sorted(statuses)


def test_bulk_delete():
    # insert two sacrificial rows
    d = dbmod.connect()
    ids = []
    for tag in ("bulk1", "bulk2"):
        cur = d.execute(
            "INSERT INTO history (ts, method, scheme, host, port, path, url, status, mime,"
            "req_headers, req_body, resp_headers, resp_body, length, duration_ms)"
            " VALUES (0,'GET','http','bulk.local',80,'/x','http://bulk.local/x',200,'',"
            "'','','','',0,0)")
        ids.append(cur.lastrowid)
    d.commit()
    r = client.post("/api/history/delete", json={"ids": ids})
    assert r.json()["deleted"] == 2
    left = d.execute("SELECT COUNT(*) FROM history WHERE host='bulk.local'").fetchone()[0]
    assert left == 0


# ------------------------------------------------------------ sitemap & cookies
def test_sitemap_shape():
    d = dbmod.connect()
    d.execute(
        "INSERT INTO history (ts, method, scheme, host, port, path, url, status, mime,"
        "req_headers, req_body, resp_headers, resp_body, length, duration_ms)"
        " VALUES (0,'GET','http','sm.local',80,'/a/b','http://sm.local/a/b',200,'',"
        "'','','','',0,0)")
    d.commit()
    rows = client.get("/api/sitemap").json()
    row = next((x for x in rows if x["host"] == "sm.local"), None)
    assert row and row["path"] == "/a/b" and row["hits"] >= 1


def test_cookies_aggregation():
    d = dbmod.connect()
    d.execute(
        "INSERT INTO history (ts, method, scheme, host, port, path, url, status, mime,"
        "req_headers, req_body, resp_headers, resp_body, length, duration_ms)"
        " VALUES (0,'GET','https','ck.local',443,'/','https://ck.local/',200,'',"
        "'','','Set-Cookie: sid=abc123; Secure; HttpOnly; SameSite=Lax\r\n"
        "Set-Cookie: track=1','',0,0)")
    d.commit()
    rows = client.get("/api/cookies").json()
    sid = next((c for c in rows if c["host"] == "ck.local" and c["name"] == "sid"), None)
    assert sid and sid["value"] == "abc123"
    assert sid["secure"] and sid["httponly"] and sid["samesite"] == "Lax"


# ------------------------------------------------------------ decoder ops
def test_decoder_new_ops():
    assert decoder.run(["b64url_encode"], "a+b/c?=") == "YStiL2M_PQ"
    assert decoder.run(["b64url_decode"], "YStiL2M_PQ") == "a+b/c?="
    assert decoder.run(["rot13"], "hello") == "uryyb"
    assert decoder.run(["bin_encode"], "A") == "01000001"
    assert decoder.run(["bin_decode"], "01000001") == "A"
    assert decoder.run(["sha512"], "a") == decoder.OPS["sha512"]("a")
    # gzip round trip
    gz = base64.b64encode(gzip.compress(b"payload-data")).decode()
    assert decoder.run(["gzip_decode"], gz) == "payload-data"
    # timestamps
    assert "1970" in decoder.run(["unix_to_utc"], "0")
    # utc_to_unix must parse the input AS UTC (calendar.timegm, not local
    # mktime — local time read "1970-01-01 00:00:00" as -18000 on a UTC+5
    # machine, failing this test only outside the author's timezone)
    assert decoder.run(["utc_to_unix"], "1970-01-01 00:00:00") == "0"
    assert decoder.run(["utc_to_unix"], "2000-01-01 00:00:00") == "946684800"
    # bad input stays friendly
    assert "failed" in decoder.run(["gzip_decode"], "!!!not-gzip!!!")


# ------------------------------------------------------------ intruder processing
def test_process_payload_variants():
    assert intruder.process_payload("ab", "uppercase") == "AB"
    assert intruder.process_payload("AB", "lowercase") == "ab"
    import hashlib
    assert intruder.process_payload("x", "md5") == hashlib.md5(b"x").hexdigest()
    assert intruder.process_payload("x", "b64") == "eA=="
    assert intruder.process_payload("x", "url_encode") == "x"
    assert intruder.process_payload(" ", "url_encode") == "%20"
    assert intruder.process_payload("x", "none", prefix="p_", suffix="_s") == "p_x_s"


def test_prepare_jobs_applies_processing():
    jobs = intruder.prepare_jobs("GET /?q=§v§ HTTP/1.1\nHost: h\n\n",
                                 "sniper", [["admin"]], processor="uppercase")
    assert "ADMIN" in jobs[0][2]


def test_wordlists_endpoints():
    r = client.get("/api/wordlists")
    assert r.status_code == 200
    names = [w["name"] for w in r.json()]
    assert "common" in names
    r = client.get("/api/wordlists/common?limit=5")
    d = r.json()
    assert r.status_code == 200 and len(d["lines"]) <= 5
    assert client.get("/api/wordlists/..%2f..%2fetc").status_code in (400, 404)
    assert client.get("/api/wordlists/nope").status_code == 404


# ------------------------------------------------------------ repeater tabs
def test_repeater_tabs_roundtrip():
    tabs = [{"name": "login test", "raw": "GET / HTTP/1.1\nHost: x\n\n",
             "scheme": "http", "follow_redirects": True, "through_proxy": False}]
    r = client.post("/api/repeater/tabs", json={"tabs": tabs})
    assert r.json()["count"] == 1
    assert client.get("/api/repeater/tabs").json()[0]["name"] == "login test"


# ------------------------------------------------------------ scope quick add
def test_scope_add_host():
    rules = scope.add_host("Target.Example.Com")   # normalised + escaped
    assert r"^(.*\.)?target\.example\.com$" in rules["include"]
    # host matching now works
    assert scope.in_scope("https://target.example.com/x")
    assert not scope.in_scope("https://eviltarget.example.com.evil.io/x")
    import pytest as _p
    with _p.raises(scope.ScopeError):
        scope.add_host("bad host/path")
    # restore
    scope.set_rules([], [])


# ------------------------------------------------------------ report html + issues filter
def test_report_html_served_with_sandbox():
    r = client.get("/api/report.html")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "sandbox" in r.headers.get("content-security-policy", "")


def test_issues_severity_filter():
    assert client.get("/api/issues?severity=High").status_code == 200
    assert client.get("/api/issues?severity=Bogus").status_code == 200  # ignored


def test_intercept_drop_all():
    r = client.post("/api/intercept/drop-all", json={})
    assert r.json()["ok"] is True


def test_scan_start_unknown_history():
    r = client.post("/api/scan/start", json={"history_id": 999999})
    assert r.status_code == 404
