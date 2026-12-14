"""
Regression tests for the field-report issues C1-C6:

  C1  SQLi regex missed Python/uvicorn-style errors (sqlite3.OperationalError).
  C2  Open-redirect param list was too narrow — 'to'/'u'/'out'/'link' missed.
  C3  Traversal probe only sent the plain ../ chain; the ....// single-strip
      bypass form (filter strips one round of ../ → ....// becomes ../) was
      never tried.
  C4  /api/issues re-fired the same passive finding per response (55 issues /
      40 Info on the field drive) — now deduped by (title, host, digit-
      normalised path) by default; dedupe=0 shows the raw list.
  C5  Job-start endpoints answered four different id keys (scan/race/attack/
      job) — all now also return a unified `id` via _job_ack.
  C6  The console hardcoded 127.0.0.1:8080 in five places — it now reads
      /api/proxyaddr (MYPROXY_PROXY_PORT) and rewrites every copy spot.
"""
import asyncio
import inspect
import os
from types import SimpleNamespace

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_creaks.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

from fastapi.testclient import TestClient  # noqa: E402
from httpx import MockTransport, Response  # noqa: E402

from backend import active, api, db as dbmod  # noqa: E402

dbmod.reopen(os.environ["MYPROXY_DB"])

core = SimpleNamespace(
    intercept_on=False, intercept_responses=False, pending={},
    ws_intercept_on=False, ws_intercept_dirs=["c2s", "s2c"], pending_ws={},
    listeners=set(), mnr_rules=[],
    compile_passthrough=lambda raw: None,
    compile_insecure=lambda raw: None,
    broadcast=lambda msg: None, finish=lambda flow: None,
    release_all_ws=lambda: 0,
)
api.attach_core(core)
client = TestClient(api.app)


# ---------------------------------------------------------------- C1
def test_c1_sqli_regex_matches_python_style_errors():
    hit = "sqlite3.OperationalError: no such table: users"
    assert active.SQL_ERRORS.search(hit), "python sqlite3 errors must be caught"
    hit2 = "psycopg2.OperationalError: connection to server at ... failed"
    assert active.SQL_ERRORS.search(hit2), "psycopg2 errors must be caught"
    # classics still work
    assert active.SQL_ERRORS.search("You have an error in your SQL syntax")
    assert active.SQL_ERRORS.search("SQLite3::query(): unable to open")
    # and plain non-SQL tracebacks do not fire
    assert not active.SQL_ERRORS.search("ValueError: invalid literal for int()")


# ---------------------------------------------------------------- C2
def test_c2_openredirect_covers_field_report_param_names():
    for name in ("to", "u", "out", "link"):
        assert name in active.REDIR_PARAMS, f"'{name}' must be probed"
        f = active._check("openredir", name, "", 302,
                          {"location": "https://myproxy-openredir.example/zq9"})
        assert f and f["title"] == "Open redirect"
    # a random param still does not fire
    assert active._check("openredir", "page", "", 302,
                         {"location": "https://myproxy-openredir.example/zq9"}) is None


def test_c2_openredirect_short_params_no_false_positive_without_redirect():
    # same params, but no off-site Location → no finding
    for name in ("to", "u", "out", "link"):
        assert active._check("openredir", name, "", 200,
                             {"location": "/login"}) is None


# ---------------------------------------------------------------- C3
def test_c3_bypass_payload_shape():
    assert "....//" in active.TRAV_BYPASS_MARK
    assert active.TRAV_BYPASS_MARK.endswith("/etc/passwd")
    # the classic semantics: one round of '../' removal turns ....// into ../
    assert active.TRAV_BYPASS_MARK.replace("../", "", 1) != active.TRAV_BYPASS_MARK


def test_c3_traversal_singlestrip_bypass_found_end_to_end(monkeypatch):
    """Plain ../ is filtered by the target; the ....// bypass form must still
    produce the High finding through the real run_scan() path."""
    calls = []

    def handler(request):
        u = str(request.url)
        calls.append(u)
        if "....//" in u:
            return Response(200, text="root:x:0:0:root:/root:/bin/sh\n")
        return Response(200, text="blocked by filter")

    class FakeClient(active.httpx.AsyncClient):
        def __init__(self, **kw):
            kw["transport"] = MockTransport(handler)
            super().__init__(**kw)

    monkeypatch.setattr(active.httpx, "AsyncClient", FakeClient)
    raw = "GET /download?f=report.pdf HTTP/1.1\nHost: mock.local\n\n"
    findings = asyncio.run(active.run_scan(raw, "http", probes=["traversal"]))
    assert any("Path traversal" in f["title"] for f in findings), calls
    assert any("single-strip bypass" in f["detail"] for f in findings)


# ---------------------------------------------------------------- C4
def _seed(history_rows):
    db = dbmod.connect()
    ids = []
    for host, path in history_rows:
        cur = db.execute(
            "INSERT INTO history (ts, method, scheme, host, port, path, url,"
            " status) VALUES (?,?,?,?,?,?,?,?)",
            (1.0, "GET", "http", host, 80, path, f"http://{host}{path}", 200))
        ids.append(cur.lastrowid)
    db.commit()
    return ids


def test_c4_issues_dedupe_collapses_cross_response_duplicates():
    from backend.api import connect_db
    ids = _seed([("shop.local", "/orders/1002"), ("shop.local", "/orders/1003"),
                 ("shop.local", "/orders/1004"), ("api.local", "/orders/1002")])
    dup = {"severity": "Info", "title": "Cookie without SameSite",
           "detail": "d"}
    dbmod.save_issues(ids[0], [dup])
    dbmod.save_issues(ids[1], [dict(dup)])
    dbmod.save_issues(ids[2], [{"severity": "Info",
                                "title": "Cookie without SameSite", "detail": "d"},
                               {"severity": "High", "title": "SQL error on quote probe",
                                "detail": "x"}])
    dbmod.save_issues(ids[3], [dict(dup)])
    try:
        rows = client.get("/api/issues").json()
        samesite = [r for r in rows if r["title"] == "Cookie without SameSite"]
        assert len(samesite) == 2, "shop.local rows collapse, api.local stays"
        shop = next(r for r in samesite if r["host"] == "shop.local")
        assert shop["occurrences"] == 3
        assert shop["path"] == "/orders/1002"      # first (highest-sev-order) kept
        # raw list still available
        raw_rows = client.get("/api/issues", params={"dedupe": "0"}).json()
        assert len([r for r in raw_rows
                    if r["title"] == "Cookie without SameSite"]) == 4
        assert all("occurrences" not in r for r in raw_rows)
        assert connect_db() is not None            # sanity: same DB handle
    finally:
        db = dbmod.connect()
        db.execute("DELETE FROM issues WHERE history_id IN (?,?,?,?)", ids)
        db.execute("DELETE FROM history WHERE id IN (?,?,?,?)", ids)
        db.commit()


# ---------------------------------------------------------------- C5
def test_c5_job_ack_unified_id():
    a = api._job_ack("scan", "s1")
    assert a == {"scan": "s1", "id": "s1"}
    assert api._job_ack("job", "n1", templates=3) == {
        "job": "n1", "id": "n1", "templates": 3}


def test_c5_every_job_start_endpoint_returns_unified_id():
    src = inspect.getsource(api)
    for kind in ("scan", "race", "attack", "job", "fuzz"):
        assert f'_job_ack("{kind}"' in src, f"{kind} start must use _job_ack"


# ---------------------------------------------------------------- C6
def test_c6_proxyaddr_reads_env_configured_port(monkeypatch):
    monkeypatch.setenv("MYPROXY_PROXY_PORT", "9099")
    assert client.get("/api/proxyaddr").json() == {"proxy": "127.0.0.1:9099"}
    monkeypatch.delenv("MYPROXY_PROXY_PORT", raising=False)
    assert client.get("/api/proxyaddr").json() == {"proxy": "127.0.0.1:8080"}


def test_c6_console_has_no_hardcoded_proxy_addr_left_in_js_logic():
    frontend = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "frontend", "index.html")
    html = open(frontend, encoding="utf-8").read()
    # every copy spot is rewritable: 4 display elements + the JS selector +
    # the explanatory comment
    assert html.count("js-proxy-addr") == 6
    assert "loadProxyAddr()" in html
    assert "window.__PROXY_ADDR" in html
    # remaining literals are FALLBACKS only: 4 display defaults + the
    # loadProxyAddr fallback + the Repeater through_proxy fallback
    assert html.count("127.0.0.1:8080") == 6
