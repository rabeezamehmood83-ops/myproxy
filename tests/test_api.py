"""
API tests via FastAPI TestClient — covers the security middleware
(host/origin guard), scope validation, JWT endpoints, export, report, stats,
and the static console.

Env for DB + trusted hosts is set in test_pure.py (imported first by pytest
alphabetical order not guaranteed, so we set it here too, before imports).
"""
import os

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_unit.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

import base64  # noqa: E402
import hashlib  # noqa: E402
import hmac  # noqa: E402
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import api, db as dbmod, scope  # noqa: E402

dbmod.reopen(os.environ["MYPROXY_DB"])
scope.set_rules([], [])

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


def _mk_token(payload, secret="k"):
    b = lambda o: base64.urlsafe_b64encode(
        json.dumps(o).encode()).decode().rstrip("=")
    hp = f"{b({'alg': 'HS256', 'typ': 'JWT'})}.{b(payload)}"
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), hp.encode(), hashlib.sha256).digest()
    ).decode().rstrip("=")
    return f"{hp}.{sig}"


# ------------------------------------------------------------ security
def test_host_guard_blocks_dns_rebinding():
    r = client.get("/api/history", headers={"Host": "evil.example.com"})
    assert r.status_code == 403


def test_origin_guard_blocks_cross_site_requests():
    r = client.post("/api/clear", headers={"Origin": "https://evil.example.com"})
    assert r.status_code == 403


def test_trusted_origin_and_no_origin_pass():
    assert client.get("/api/stats").status_code == 200
    r = client.get("/api/stats", headers={"Origin": "http://127.0.0.1:8000"})
    assert r.status_code == 200


def test_csp_headers_present():
    r = client.get("/api/stats")
    assert r.headers["content-security-policy"].startswith("default-src 'self'")
    assert r.headers["x-content-type-options"] == "nosniff"


# ------------------------------------------------------------ console
def test_console_served():
    r = client.get("/")
    assert r.status_code == 200
    assert "myproxy console" in r.text
    #  removed the Google Fonts CDN dependency
    assert "fonts.googleapis.com" not in r.text


# ------------------------------------------------------------ scope
def test_scope_roundtrip_and_validation():
    r = client.post("/api/scope", json={"include": [r"lab\.local$"], "exclude": []})
    assert r.status_code == 200
    assert client.get("/api/scope").json() == {"include": [r"lab\.local$"], "exclude": []}
    # bad regex must be a 400 with a helpful message, not a 500
    r = client.post("/api/scope", json={"include": ["[unclosed"], "exclude": []})
    assert r.status_code == 400
    assert "Invalid regex" in r.json()["detail"]
    scope.set_rules([], [])  # restore


# ------------------------------------------------------------ history
def test_history_empty_and_band_filters():
    d = client.get("/api/history").json()
    assert {"rows", "total"} <= set(d)
    #  bug: empty band param caused a 422; now it is accepted
    r = client.get("/api/history?band=")
    assert r.status_code == 200
    r = client.get("/api/history?band=4")
    assert r.status_code == 200


def test_history_empty_bool_params_accepted():
    #  bug class: empty-string bool params (body=, dedupe=) must not 422
    for url in ("/api/history?body=", "/api/history?dedupe=",
                "/api/history?body=1&dedupe=", "/api/history?band=err"):
        r = client.get(url)
        assert r.status_code == 200, url


def test_history_item_404():
    assert client.get("/api/history/999999").status_code == 404


def test_export_bad_format_400():
    assert client.get("/api/history/1/export?format=nope").status_code == 400


def test_export_404():
    assert client.get("/api/history/999999/export").status_code == 404


# ------------------------------------------------------------ decoder/jwt
def test_decoder_endpoint():
    r = client.post("/api/decoder", json={"text": "hello", "chain": ["b64_encode"]})
    assert r.json()["result"] == "aGVsbG8="


def test_jwt_endpoints():
    tok = _mk_token({"sub": "1", "role": "admin"})
    d = client.post("/api/jwt/decode", json={"token": tok}).json()
    assert d["payload"]["role"] == "admin"
    assert d["expired"] is False
    assert client.post("/api/jwt/decode", json={"token": "garbage"}).status_code == 400
    d = client.post("/api/jwt/verify", json={"token": tok, "secret": "k"}).json()
    assert d["valid"] is True
    d = client.post("/api/jwt/verify", json={"token": tok, "secret": "bad"}).json()
    assert d["valid"] is False
    d = client.post("/api/jwt/resign", json={"token": tok, "secret": "s2"}).json()
    assert d["token"].count(".") == 2
    d = client.post("/api/jwt/none", json={"token": tok}).json()
    assert d["token"].endswith(".")


# ------------------------------------------------------------ rules
def test_rules_endpoints():
    r = client.post("/api/rules/mnr", json={"rules": [
        {"enabled": True, "target": "request_header", "match": "stale", "replace": "fresh"}]})
    assert r.json() == {"ok": True, "count": 1}
    r = client.post("/api/rules/intercept", json={"url_regex": "[bad"})
    assert r.status_code == 400
    r = client.post("/api/rules/intercept", json={"url_regex": r"\.php$"})
    assert r.json()["ok"] is True
    r = client.post("/api/rules/tls", json={"hosts": [r"^pinned\.local$"]})
    assert r.json() == {"ok": True, "count": 1}
    r = client.post("/api/rules/tls", json={"hosts": ["[bad"]})
    assert r.status_code == 400
    # per-host "allow insecure upstream" — off by default, validates regex,
    # persists, and compiles into the running core.
    r = client.post("/api/rules/tls-insecure", json={"hosts": [r"^dvwa\.local$"]})
    assert r.json() == {"ok": True, "count": 1}
    r = client.post("/api/rules/tls-insecure", json={"hosts": ["[bad"]})
    assert r.status_code == 400
    s = client.get("/api/settings").json()
    assert s["intercept"]["url_regex"] == r"\.php$"
    assert len(s["mnr"]) == 1
    assert s["tls_passthrough"] == [r"^pinned\.local$"]
    assert s["tls_insecure"] == [r"^dvwa\.local$"]
    # default is empty — never on unless a host is added
    client.post("/api/rules/tls-insecure", json={"hosts": []})
    assert client.get("/api/settings").json()["tls_insecure"] == []


# ------------------------------------------------------------ intruder validation
def test_intruder_start_validation():
    r = client.post("/api/intruder/start", json={
        "template": "GET / HTTP/1.1\nHost: x.local\n\n", "payload_sets": [["a"]],
        "scheme": "http", "mode": "nope"})
    assert r.status_code == 400
    r = client.post("/api/intruder/start", json={
        "template": "GET / HTTP/1.1\nHost: x.local\n\n", "payload_sets": [[]],
        "scheme": "http"})
    assert r.status_code == 400
    # cluster bomb with <2 positions
    r = client.post("/api/intruder/start", json={
        "template": "GET /?q=§a§ HTTP/1.1\nHost: x.local\n\n",
        "payload_sets": [["a"]], "scheme": "http", "mode": "cluster_bomb"})
    assert r.status_code == 400
    # unparseable template
    r = client.post("/api/intruder/start", json={
        "template": "nonsense", "payload_sets": [["a"]], "scheme": "http"})
    assert r.status_code == 400
    # out-of-scope target is refused (scope currently allows all → use include)
    scope.set_rules([r"lab\.local$"], [], use_defaults=False)
    r = client.post("/api/intruder/start", json={
        "template": "GET / HTTP/1.1\nHost: other.local\n\n",
        "payload_sets": [["a"]], "scheme": "http"})
    assert "out of scope" in r.json()["error"]
    scope.set_rules([], [], use_defaults=False)


# ------------------------------------------------------------ stats/report/ws
def test_stats_shape():
    d = client.get("/api/stats").json()
    for key in ("total", "by_status", "by_host", "avg_ms", "p95_ms",
                "slowest", "timeline", "issues", "ws_messages"):
        assert key in d


def test_report_markdown():
    r = client.get("/api/report.md")
    assert r.status_code == 200
    assert "text/markdown" in r.headers["content-type"]
    assert "# MyProxy assessment report" in r.text


def test_ws_and_endpoints_lists():
    assert client.get("/api/wsmsg").status_code == 200
    assert client.get("/api/endpoints").status_code == 200
