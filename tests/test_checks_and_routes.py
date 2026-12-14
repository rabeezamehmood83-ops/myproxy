"""
Tests: drop-in checks loader, race planner/summariser, WS-fuzz classifier,
SARIF builder, CLI builder, and every new API route (OOB, Authz Matrix,
Retest, GraphQL, AI config, QR, Race, WSFuzz, SARIF, checks).

Run with the same env contract as test_api.py (fresh DB, trusted host).
"""
import os

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_checks_and_routes.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

import asyncio  # noqa: E402
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import api, checks, db as dbmod, oob, race, sarif, wsfuzz, cli  # noqa: E402

dbmod.reopen(os.environ["MYPROXY_DB"])

FAKE_CORE = SimpleNamespace(
    intercept_on=False, intercept_responses=False, pending={},
    ws_intercept_on=False, ws_intercept_dirs=["c2s", "s2c"], pending_ws={},
    listeners=set(), mnr_rules=[],
    compile_passthrough=lambda raw: None,
    compile_insecure=lambda raw: None,
    broadcast=lambda msg: None, finish=lambda flow: None,
    release_all_ws=lambda: 0,
)
api.attach_core(FAKE_CORE)
client = TestClient(api.app)


# --------------------------------------------------------- drop-in checks
def test_checks_loader_discovers_examples(tmp_path):
    s = checks.load()            # the real checks/ folder ships examples
    names = {c["name"] for c in s["checks"]}
    assert "reflected_url" in names and "sensitive_files" in names
    assert s["passive"] >= 1 and s["active"] >= 1


def test_checks_loader_contains_broken_file(tmp_path):
    d = tmp_path / "checks"
    d.mkdir()
    (d / "good.py").write_text(
        "def check(url):\n"
        "    return {'severity':'low','title':'t','detail':'d'}\n")
    (d / "bad.py").write_text("raise RuntimeError('boom')\n")
    (d / "empty.py").write_text("X = 1\n")
    s = checks.load(str(d))
    by = {c["name"]: c for c in s["checks"]}
    assert by["good"]["has_check"] and not by["good"]["error"]
    assert by["bad"]["error"] and "bad" in s["errors"]
    assert by["empty"]["error"]            # no check()/probe()
    # passive run gets the finding, survives the broken file
    out = checks.run_passive("http://t/", 200, "", "",
                             {}, "hello")
    assert out and out[0]["title"] == "t"


def test_checks_passive_signature_tolerance():
    out = checks.run_passive("http://t/", 200, "", "", {},
                             "body", )
    assert isinstance(out, list)


def test_checks_active_probe_async():
    checks.load()                      # example active probe
    sent = []

    async def send(m, u, h, b):
        sent.append(u)
        return SimpleNamespace(status_code=404, text="nope", content=b"")

    out = asyncio.run(checks.run_active_probes(
        "GET / HTTP/1.1\nHost: demo.local\n\n", "http", send))
    assert sent and all(u.startswith("http://demo.local") for u in sent)
    assert out == []                    # 404s produce nothing


# ------------------------------------------------------------------ race
def test_race_plan_shape():
    p = race.plan("GET /", 3, 2)
    assert len(p) == 6 and p[0] == {"group": 1, "slot": 1}
    assert p[3]["group"] == 2


def test_race_summarise_flags_suspicion():
    rows = [{"status": 200, "length": 10}, {"status": 200, "length": 10},
            {"status": 401, "length": 5}]
    s = race.summarise(rows)
    assert s["succeeded"] == 2 and s["rejected"] == 1
    assert s["race_suspected"] is True
    s2 = race.summarise([{"status": 200, "length": 10}])
    assert s2["race_suspected"] is False


def test_race_attack_runs_against_local_server(tmp_path):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    hits = {"n": 0}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits["n"] += 1
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        raw = f"GET /race HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"
        out = asyncio.run(race.run_attack(raw, "http", count=6, groups=1,
                                          timeout=5))
        assert not out.get("error")
        assert len(out["rows"]) == 6
        assert all(r.get("status") == 200 for r in out["rows"])
        assert hits["n"] == 6
        assert out["summary"]["sent"] == 6
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ wsfuzz
def test_wsfuzz_classify_buckets():
    p = "<script>alert(1)</script>"
    assert wsfuzz.classify(p, f"echo {p}", "reply") == "ECHO"
    assert wsfuzz.classify(p, "Error: invalid input", "reply") == "ERROR"
    assert wsfuzz.classify(p, None, "closed") == "CLOSED"
    assert wsfuzz.classify(p, None, "timeout") == "TIMEOUT"
    assert wsfuzz.classify(p, "some other reply", "reply") == "REPLY"


def test_wsfuzz_default_payloads_count():
    dps = wsfuzz.default_payloads()
    assert 5 <= len(dps) <= 40 and all(isinstance(x, str) for x in dps)


def test_wsfuzz_against_real_ws_server():
    """End-to-end: a tiny wsproto server, one socket, echo + close frames."""
    import socket as _s
    import threading
    from wsproto import ConnectionType, WSConnection
    from wsproto.events import (AcceptConnection, CloseConnection, Request,
                                TextMessage)

    srv = _s.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def run_server():
        c, _ = srv.accept()
        conn = WSConnection(ConnectionType.SERVER)
        with c:
            while True:
                try:
                    data = c.recv(65536)
                except OSError:
                    break
                if not data:
                    break
                try:
                    conn.receive_data(data)
                except Exception:
                    break
                done = False
                for ev in conn.events():
                    if isinstance(ev, Request):
                        c.sendall(conn.send(AcceptConnection()))
                    elif isinstance(ev, TextMessage):
                        c.sendall(conn.send(TextMessage(f"reply:{ev.data}")))
                    elif isinstance(ev, CloseConnection):
                        try:
                            c.sendall(conn.send(ev.response()))
                        except OSError:
                            pass
                        done = True
                if done or conn.state.name == "CLOSED":
                    break

    threading.Thread(target=run_server, daemon=True).start()
    out = asyncio.run(wsfuzz.run_fuzz(
        f"ws://127.0.0.1:{port}/ws", ["ping{p}".replace("{p}", "X"),
                                      "hello"], wait=1.5))
    assert "error" not in out or not out["error"]
    buckets = out["summary"]["buckets"]
    assert buckets.get("REPLY", 0) + buckets.get("ECHO", 0) >= 1
    srv.close()


# ------------------------------------------------------------------ sarif
def test_sarif_build_shape_and_levels():
    doc = sarif.build_sarif([
        {"severity": "High", "title": "T1", "detail": "d1",
         "url": "http://a/x", "host": "a"},
        {"severity": "Info", "title": "T2", "detail": "d2",
         "url": "http://b/y", "host": "b"},
        {"severity": "High", "title": "T1", "detail": "d3",
         "url": "http://c/z", "host": "c"},     # same rule as T1
    ])
    assert doc["version"] == "2.1.0"
    driver = doc["runs"][0]["tool"]["driver"]
    assert len(driver["rules"]) == 2            # deduped by (sev,title)
    results = doc["runs"][0]["results"]
    assert len(results) == 3
    assert results[0]["level"] == "error"
    assert all(r["ruleId"] in {x["id"] for x in driver["rules"]}
               for r in results)


def test_sarif_from_db_reads_issues():
    import time as _t
    hid = dbmod.save_flow(SimpleNamespace(
        id="f1", request=SimpleNamespace(
            pretty_url="http://t.test/a", method="GET", host="t.test",
            path="/a", headers={}, content=b"", scheme="http", query="",
            url="http://t.test/a", port=80, timestamp_start=_t.time(),
            http_version="HTTP/1.1"),
        response=SimpleNamespace(
            status_code=200, headers={}, content=b"x",
            get_text=lambda strict=True: "x", timestamp_end=_t.time()),
        error=None))
    dbmod.save_issues(hid, [{"severity": "Medium", "title": "sarif probe",
                             "detail": "x"}])
    findings = sarif.issues_from_db()
    assert any(f["title"] == "sarif probe" for f in findings)
    doc = json.loads(sarif.sarif_from_db())
    assert doc["runs"][0]["results"]


# -------------------------------------------------------------------- CLI
def test_cli_build_raw():
    raw = cli.build_raw("https://h.example/p?q=1", ["X-A: 1"], "sid=2")
    assert raw.startswith("GET /p?q=1 HTTP/1.1")
    assert "Host: h.example" in raw and "Cookie: sid=2" in raw
    assert "X-A: 1" in raw


def test_cli_scope_guard_blocks_public_host(monkeypatch):
    cli.ALLOWED = set()
    cli.ALLOW_ALL = False
    assert cli.scope_allows("http://127.0.0.1:9000/") is True
    assert cli.scope_allows("https://example.com/") is False
    cli.ALLOWED = {"example.com"}
    assert cli.scope_allows("https://example.com/") is True


def test_cli_scan_markdown_renderer():
    md = cli.to_markdown("http://t/", [
        {"severity": "High", "title": "A|B", "detail": "x"}], 1.2)
    assert "A\\|B" in md and "myproxy scan report" in md


# -------------------------------------------------------------------- API
def test_api_retest_flow():
    assert client.post("/api/retest/mark").json()["issues"] >= 0
    d = client.get("/api/retest/diff").json()
    assert {"baseline_issues", "current_issues", "new", "fixed"} <= set(d)
    assert client.post("/api/retest/clear").json()["ok"]


def test_api_oob_token_and_hits():
    st = client.post("/api/oob/token").json()
    assert st["token"].startswith("mpx")
    assert st["url"].startswith("http://")
    assert st["header_url"] == st["token"] + ".oob"   # bare Host-header domain
    hits = client.get("/api/oob/hits").json()
    assert isinstance(hits, list)
    # stop must not error even if running
    assert "running" in client.post("/api/oob/stop").json()


def test_oob_listener_matches_top_level_token(tmp_path):
    """Regression: the request line 'GET /mpxXXXX HTTP/1.1' was parsed
    with partition(' '), gluing ' HTTP/1.1' onto the path — a top-level
    payload never matched its token ('unknown token/path') and the OOB tab
    could not correlate the hit. Drives the real listener over raw sockets."""
    import asyncio as _asyncio

    async def scenario():
        oob._state["server"] = None                # fresh listener
        await oob.start("127.0.0.1", 0)            # port 0 → ephemeral
        port = oob._state["server"].sockets[0].getsockname()[1]
        try:
            tok = oob.new_token()["token"]

            async def raw(req: str) -> str:
                r, w = await _asyncio.open_connection("127.0.0.1", port)
                w.write(req.encode())
                await w.drain()
                resp = (await r.read(256)).decode("latin-1", "replace")
                w.close()
                return resp

            for req in (f"GET /{tok} HTTP/1.1\r\nHost: t\r\n\r\n",
                        f"GET /{tok}/admin/health HTTP/1.1\r\nHost: t\r\n\r\n",
                        f"POST /{tok} HTTP/1.0\r\n\r\n",
                        f"GET / HTTP/1.1\r\nHost: {tok}.oob\r\n\r\n"):
                assert (await raw(req)).startswith("HTTP/1.1 200")
            await _asyncio.sleep(0.2)
            hits = [h for h in dbmod.oob_hits(limit=10) if tok in json.dumps(h)]
            top = next(h for h in hits if h["path"] == f"/{tok}"
                       and h["method"] == "GET")
            assert top["token"] == tok and top["note"] == "known token"  # ← correct
            sub = next(h for h in hits if h["path"] == f"/{tok}/admin/health")
            assert sub["token"] == tok and sub["note"] == "known token"
            post = next(h for h in hits if h["path"] == f"/{tok}"
                        and h["method"] == "POST")
            assert post["token"] == tok                       # HTTP/1.0 line too
            hdr_only = next(h for h in dbmod.oob_hits(limit=10)
                            if (h["hosthdr"] or "").endswith(tok + ".oob"))
            assert hdr_only["token"] in ("", None)  # recorded, uncorrelated
        finally:
            await oob.stop()

    asyncio.run(scenario())


def test_api_authz_validation():
    r = client.post("/api/authz/run", json={"raw": "GET / HTTP/1.1\nHost: t\n",
                                            "identities": []})
    assert r.status_code == 400
    r = client.post("/api/authz/run", json={
        "raw": "GARBAGE", "identities": [{"name": "u", "cookie": "a=b"}]})
    assert r.status_code == 400


def test_api_graphql_validation():
    r = client.post("/api/graphql/run", json={"raw": "", "url": ""})
    assert r.status_code == 400


def test_api_ai_config_roundtrip():
    r = client.post("/api/ai/config", json={
        "base_url": "http://127.0.0.1:11434/v1", "api_key": "sk-x",
        "model": "llama3"})
    assert r.json()["configured"] is True
    got = client.get("/api/ai/config").json()
    assert got["api_key"] == "***" and got["model"] == "llama3"
    # *** keeps stored key
    r2 = client.post("/api/ai/config", json={
        "base_url": "http://127.0.0.1:11434/v1", "api_key": "***",
        "model": "qwen"})
    assert r2.json()["model"] == "qwen"


def test_api_qr_onboard_png_and_cert_404():
    r = client.get("/api/qr/onboard.png")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert r.content[:8] == b"\x89PNG\r\n\x1a\n"
    page = client.get("/onboard")
    assert page.status_code == 200 and "Connect this phone" in page.text


def test_api_race_lifecycle():
    # starlette >=0.50: without a `with` portal, EVERY request gets a fresh
    # event loop and the runner task created by /api/race/start dies with it
    # (status never reaches done=True). A persistent portal is the documented
    # way to exercise endpoints that spawn background asyncio tasks.
    with TestClient(api.app) as c:
        r = c.post("/api/race/start", json={
            "raw": "GET / HTTP/1.1\nHost: 127.0.0.1:9000\n\n",
            "count": 4, "groups": 1})
        j = r.json()
        assert "race" in j or r.status_code == 200
        if "race" in j:
            import time as _t
            rid = j["race"]
            for _ in range(50):
                st = c.get(f"/api/race/{rid}").json()
                if st["done"]:
                    break
                _t.sleep(0.1)
            assert st["done"] and st["summary"]["sent"] == 4
            assert c.post(f"/api/race/{rid}/stop").json()["ok"]


def test_api_wsfuzz_validation():
    r = client.post("/api/wsfuzz/start", json={"url": "http://nope"})
    assert r.status_code == 400


def test_api_sarif_endpoint():
    r = client.get("/api/report.sarif")
    assert r.status_code == 200
    doc = r.json()
    assert doc["version"] == "2.1.0"


def test_api_checks_list_and_reload():
    s = client.get("/api/checks").json()
    assert "checks" in s and s["passive"] >= 1
    r = client.post("/api/checks/reload").json()
    assert r["passive"] >= 1
