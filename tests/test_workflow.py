"""
Workflow layer test suite:

  * HAR import        — parse + store + search imported traffic
  * API spec import   — OpenAPI 3 / Swagger 2 / Postman → method-level endpoints
  * IDOR auto-probe   — analyze, harvest, variants, live probe with verdicts
  * OOB correlation   — token origin → hit attribution → auto-issue
  * Webhooks          — severity filter, payload shapes, live dispatch

Every test is local: mocked transports, throwaway SQLite files, and one
ephemeral HTTP sink for webhook delivery. Nothing touches the internet.
"""
import asyncio
import base64
import json
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from backend import apispec, db, harimport, hooks, idor, oob


# ---------------------------------------------------------------- fixtures
@pytest.fixture()
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("MYPROXY_DB", str(tmp_path / "p3.db"))
    db.reopen(str(tmp_path / "p3.db"))
    yield db
    db.reopen(str(tmp_path / "unused.db"))


@pytest.fixture()
def sink():
    """One-shot local HTTP server that records webhook POSTs."""
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            received.append({"path": self.path,
                             "body": json.loads(body or b"{}")})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield {"url": f"http://127.0.0.1:{srv.server_port}/hook",
           "received": received}
    srv.shutdown()


# ---------------------------------------------------------------- HAR import
def _har(entries):
    return {"log": {"version": "1.2", "creator": {"name": "t"},
                    "entries": entries}}


def test_har_parse_and_import(tmp_db):
    entry = {
        "startedDateTime": "2026-02-01T10:00:00Z", "time": 88,
        "request": {"method": "get", "url": "http://app.local:8080/a/b?x=1",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "Host", "value": "app.local:8080"}],
                    "postData": {"mimeType": "application/json",
                                 "text": "{\"k\":1}"}},
        "response": {"status": 201, "headers": [{"name": "Content-Type",
                                                 "value": "application/json"}],
                     "content": {"size": 9, "mimeType": "application/json",
                                 "text": base64.b64encode(b"created!!\n").decode(),
                                 "encoding": "base64"}}}
    flow = harimport.parse_entry(entry)
    assert flow["method"] == "GET"
    assert flow["host"] == "app.local" and flow["port"] == 8080
    assert flow["path"] == "/a/b?x=1"
    assert flow["status"] == 201
    assert flow["resp_body"] == b"created!!\n"        # base64 decoded
    assert flow["req_body"] == b'{"k":1}'
    assert flow["duration_ms"] == 88

    out = harimport.import_har(_har([entry, {}, {"request": {"url": "x"}}]))
    assert out["imported"] == 1 and out["skipped"] == 2
    rows = db.connect().execute(
        "SELECT url, mime, tags FROM history").fetchall()
    assert len(rows) == 1
    assert json.loads(rows[0]["tags"])["source"] == "har-import"
    # imported traffic is FTS-searchable like any capture
    ids = db.search_history("created", body_search=True)
    assert ids, "imported body must be full-text searchable"


def test_har_rejects_non_har(tmp_db):
    assert "error" in harimport.import_har({"nope": True})
    assert "error" in harimport.import_har("not a dict")


# ------------------------------------------------------------- API spec import
def test_spec_detect_formats():
    assert apispec.detect({"openapi": "3.0.1"}) == "openapi3"
    assert apispec.detect({"swagger": "2.0"}) == "swagger2"
    assert apispec.detect({"info": {"schema": "…/v2.1.0/collection.json"},
                           "item": []}) == "postman"
    assert apispec.detect({}) == ""


def test_openapi3_import(tmp_db):
    spec = {"openapi": "3.0.1",
            "servers": [{"url": "https://api.x.io/v1",
                         "variables": {"unused": {"default": "z"}}}],
            "paths": {"/users": {"get": {}, "post": {}},
                      "/users/{id}": {"get": {}, "delete": {}}}}
    out = apispec.import_spec(spec)
    assert out["format"] == "openapi3" and out["endpoints"] == 4
    rows = {(r["host"], r["path"], r["method"]) for r in
            db.connect().execute(
                "SELECT host, path, method FROM endpoints").fetchall()}
    assert ("api.x.io", "/users", "GET") in rows
    assert ("api.x.io", "/users", "POST") in rows
    assert ("api.x.io", "/users/{id}", "DELETE") in rows
    # re-import is idempotent (no duplicates)
    apispec.import_spec(spec)
    n = db.connect().execute("SELECT COUNT(*) c FROM endpoints").fetchone()["c"]
    assert n == 4


def test_openapi3_no_server_needs_base(tmp_db):
    out = apispec.import_spec({"openapi": "3.0.1",
                               "paths": {"/p": {"get": {}}}})
    assert out["endpoints"] == 1
    assert any("base" in n.lower() for n in out["notes"])
    out2 = apispec.import_spec({"openapi": "3.0.1", "paths": {"/p": {"get": {}}}},
                               base_url="http://fallback.local:3000")
    assert "fallback.local:3000" in out2["hosts"]


def test_swagger2_and_postman(tmp_db):
    sw = {"swagger": "2.0", "host": "old.io", "basePath": "/api",
          "paths": {"/things": {"get": {}}}}
    out = apispec.import_spec(sw)
    assert out["hosts"] == {"old.io": 1} and out["endpoints"] == 1

    pm = {"info": {"schema": "https://schema.getpostman.com/json/"
                              "collection/v2.1.0/collection.json"},
          "item": [{"name": "f", "item": [
              {"request": {"method": "GET",
                           "url": {"raw": "http://p.io/2/ok?q=1"}}}]},
              {"request": {"method": "POST", "url": "http://p.io/2/ok"}}]}
    out = apispec.import_spec(pm)
    assert out["format"] == "postman" and out["hosts"] == {"p.io": 2}
    rows = {(r["path"], r["method"]) for r in db.connect().execute(
        "SELECT path, method FROM endpoints WHERE host='p.io'").fetchall()}
    assert ("/2/ok", "GET") in rows and ("/2/ok", "POST") in rows  # query stripped


# ---------------------------------------------------------------- IDOR probes
RAW = ("GET /api/invoices/1041?invoice_id=1041 HTTP/1.1\n"
       "Host: app.local\nCookie: session=mine\n")


def test_idor_analyze_finds_identifiers():
    a = idor.analyze("http://app.local/invoices/1041?invoice_id=1041",
                     '{"order_id": 5001, "note": "hi"}', "application/json")
    assert {"name": "invoice_id", "value": "1041",
            "kind": "numeric"} in a["query"]
    assert {"name": "order_id", "value": "5001",
            "kind": "numeric"} in a["body"]
    assert a["path"] and a["path"][0]["kind"] == "numeric"
    # non-identifier names stay out
    a2 = idor.analyze("http://x/?q=hello&sort=asc")
    assert a2["query"] == []


def test_idor_variants(tmp_db):
    vs = idor.variants_for("1041", "numeric", harvested=["2041", "1041"])
    origins = {v["origin"] for v in vs}
    assert {"+1", "-1", "zero", "harvested"} <= origins
    vals = [v["value"] for v in vs]
    assert "1042" in vals and "2041" in vals and "1041" not in vals
    u = idor.variants_for("3f2b8c1a-9d11-4a22-8e77-000000000001", "uuid")
    assert any(v["origin"] == "nil-uuid" for v in u)


def test_idor_harvest_from_history(tmp_db):
    for i, url in enumerate([
            "http://app.local/api/invoice?id=9001",
            "http://app.local/api/invoice?id=9002",
            "http://app.local/api/other?id=77"]):
        db.save_raw_flow(ts=time.time(), method="GET", scheme="http",
                         host="app.local", port=80, path="/x", url=url,
                         status=200, mime="", req_headers="", req_body=b"",
                         resp_headers="", resp_body=b"")
    got = idor.harvest("id", exclude_value="9001")
    assert "9002" in got and "9001" not in got
    got2 = idor.harvest("id")          # no exclusion keeps both
    assert set(got2) >= {"9001", "9002"}


def test_idor_probe_live(tmp_db):
    """A deliberately vulnerable mock: foreign id returns different data."""
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "invoice_id=1042" in url:
            return httpx.Response(200, json={"owner": "someone-else",
                                             "amount": 999})
        if "invoice_id=1043" in url:
            return httpx.Response(403, text="forbidden")
        return httpx.Response(200, json={"owner": "me", "amount": 1})

    values = idor.variants_for("1041", "numeric", harvested=["1042"])
    out = asyncio.run(idor.probe(
        RAW, "http", param="invoice_id", location="query",
        values=values, transport=httpx.MockTransport(handler)))
    assert out["base"]["status"] == 200
    hot = [r for r in out["rows"] if r["flag"] == "hot"]
    assert hot, "swapped id returning different data must be hot"
    assert hot[0]["value"] == "1042"
    assert "DATA DIFFERS" in hot[0]["verdict"]
    assert out["findings"], "hot rows produce issue dicts"
    assert out["findings"][0]["severity"] == "High"
    # enforced 403 is not a finding
    assert any(r["verdict"].startswith("ENFORCED")
               for r in out["rows"] if r["value"] == "1043")


def test_idor_probe_rejects_bad_location(tmp_db):
    out = asyncio.run(idor.probe(RAW, "http", param="x", location="weird",
                                 values=[{"value": "1", "origin": "t"}],
                                 transport=httpx.MockTransport(
                                     lambda r: httpx.Response(200))))
    assert "error" in out


# --------------------------------------------------------------- OOB origin
def test_oob_correlation_end_to_end(tmp_db):
    async def run():
        await oob.stop()
        await oob.start("127.0.0.1", 0)
        st = oob.status()
        p = oob.new_token(origin={"kind": "scan", "label": "probe /fetch",
                                  "url": "http://lab/fetch",
                                  "auto_issue": True}, history_id=7)
        async with httpx.AsyncClient(timeout=5) as c:
            await c.get(f"http://127.0.0.1:{st['port']}/{p['token']}")
        await asyncio.sleep(0.3)
        # manual mint: origin-less, must NOT create an issue
        p2 = oob.new_token()
        async with httpx.AsyncClient(timeout=5) as c:
            await c.get(f"http://127.0.0.1:{st['port']}/{p2['token']}")
        await asyncio.sleep(0.3)
        await oob.stop()
        return p

    p = asyncio.run(run())
    hits = db.oob_hits()
    assert len(hits) == 2
    mine = next(h for h in hits if h["token"] == p["token"])
    other = next(h for h in hits if h["token"] != p["token"])
    assert mine["origin"]["label"] == "probe /fetch"
    assert other["origin"] is None
    issues = db.connect().execute(
        "SELECT severity, title, history_id, detail FROM issues").fetchall()
    assert len(issues) == 1, "only the correlated token auto-issues"
    assert issues[0]["history_id"] == 7
    assert "probe /fetch" in issues[0]["title"]
    assert "Callback:" in issues[0]["detail"]


# ---------------------------------------------------------------- webhooks
def test_hooks_config_roundtrip(tmp_db):
    cfg = hooks.config()
    assert cfg["kind"] == "slack" and cfg["min_severity"] == "High"
    cfg = hooks.set_config(enabled=True, url="http://127.0.0.1:1/x",
                           kind="discord", min_severity="low")
    assert cfg["enabled"] and cfg["kind"] == "discord"
    with pytest.raises(ValueError):
        hooks.set_config(url="ftp://nope")
    with pytest.raises(ValueError):
        hooks.set_config(kind="carrier-pigeon")
    with pytest.raises(ValueError):
        hooks.set_config(min_severity="apocalyptic")


def test_hooks_payload_shapes(tmp_db):
    issues = [{"severity": "High", "title": "t1", "detail": "d"},
              {"severity": "Info", "title": "t2", "detail": "d"}]
    text = hooks._message(issues, "app.local")
    assert "2 finding(s)" in text and "app.local" in text
    assert "[High] t1" in text
    assert hooks._payload("slack", text, issues, "") == {"text": text}
    assert hooks._payload("discord", text, issues, "") == {"content": text}
    gen = hooks._payload("generic", text, issues, "h")
    assert gen["issues"] == issues and gen["host"] == "h"
    # severity gate: High floor keeps the Info issue out
    assert hooks._severity_at_least("High", "High")
    assert not hooks._severity_at_least("Info", "High")
    assert hooks._severity_at_least("Medium", "Low")


def test_hooks_live_dispatch(tmp_db, sink):
    hooks.install()                       # api.py does this at import time
    hooks.set_config(enabled=True, url=sink["url"], kind="generic",
                     min_severity="Medium")
    hid = db.save_raw_flow(ts=time.time(), method="GET", scheme="http",
                           host="app.local", port=80, path="/", url="http://x/",
                           status=200, mime="", req_headers="", req_body=b"",
                           resp_headers="", resp_body=b"")
    db.save_issues(hid, [{"severity": "High", "title": "SQLi", "detail": "d"},
                         {"severity": "Info", "title": "noise", "detail": "d"}])
    deadline = time.time() + 5
    while time.time() < deadline and not sink["received"]:
        time.sleep(0.05)
    assert sink["received"], "webhook must fire through the event bus"
    body = sink["received"][0]["body"]
    assert body["host"] == "app.local"
    assert [i["title"] for i in body["issues"]] == ["SQLi"]   # Info filtered
    # disabled → nothing sent
    hooks.set_config(enabled=False)
    n = len(sink["received"])
    db.save_issues(hid, [{"severity": "High", "title": "again", "detail": "d"}])
    time.sleep(0.4)
    assert len(sink["received"]) == n


def test_hooks_test_send(tmp_db, sink):
    hooks.install()
    hooks.set_config(enabled=True, url=sink["url"], kind="slack")
    out = asyncio.run(hooks.test_send())
    assert out["ok"] is True
    assert "webhook test" in sink["received"][0]["body"]["text"]
