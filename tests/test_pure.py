"""
Unit tests for pure functions — v2. No network needed except one local
loopback server for the async intruder test.
Run from the project root:   python -m pytest -q
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

# Must be set before backend imports (db path + trusted host for TestClient).
os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_unit.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

from backend import comparer, decoder, discover, exporter, jwtutil, scope  # noqa: E402
from backend import db as dbmod  # noqa: E402
from backend import intruder, scanner  # noqa: E402
from backend.repeater import RequestParseError, parse_raw  # noqa: E402

# keep tests isolated from any real project.db
dbmod.reopen(os.environ["MYPROXY_DB"])
scope.set_rules([], [])


# ---------------------------------------------------------------- decoder
def test_decoder_roundtrip():
    assert decoder.run(["b64_encode", "b64_decode"], "hello") == "hello"
    assert decoder.run(["url_encode"], "a b&c") == "a%20b%26c"
    assert decoder.run(["sha256"], "") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


def test_decoder_chain():
    token = base64.b64encode(b"a b").decode()
    assert decoder.run(["b64_decode", "url_encode"], token) == "a%20b"


def test_decoder_bad_input_is_friendly():
    out = decoder.run(["hex_decode"], "zzz")
    assert out.startswith("[hex_decode failed")


# ---------------------------------------------------------------- parse_raw
def test_parse_raw():
    raw = "POST /login HTTP/1.1\nHost: site.local\nX-Test: 1\n\nuser=admin"
    method, url, headers, body = parse_raw(raw, "http")
    assert method == "POST"
    assert url == "http://site.local/login"
    assert headers["X-Test"] == "1"
    assert body == "user=admin"


def test_parse_raw_rejects_garbage():
    with pytest.raises(RequestParseError):
        parse_raw("not a request", "http")
    with pytest.raises(RequestParseError):
        parse_raw("GET /x HTTP/1.1\n\n", "http")  # no Host header


# ---------------------------------------------------------------- scope
def test_scope_include_exclude():
    scope.set_rules([r"juice-shop\.local$"], [r"ads\.local$"], use_defaults=False)
    assert scope.in_scope("http://juice-shop.local/rest") is True
    assert scope.in_scope("http://ads.local/track") is False
    assert scope.in_scope("http://other.local/") is False
    scope.set_rules([], [], use_defaults=False)  # reset: allow all
    assert scope.in_scope("http://anything.local/") is True


def test_scope_bad_regex_raises_scopeerror():
    with pytest.raises(scope.ScopeError):
        scope.set_rules(["[unclosed"], [])
    scope.set_rules([], [])  # restore


# ---------------------------------------------------------------- intruder
def test_sniper_positions():
    variants = list(intruder.prepare_jobs("a=§1§&b=§2§", "sniper", [["X"]]))
    rendered = {v[2] for v in variants}
    assert "a=X&b=2" in rendered
    assert "a=1&b=X" in rendered
    assert len(variants) == 2


def test_battering_ram():
    variants = list(intruder.prepare_jobs("u=§A§&p=§B§", "ram", [["pw"]]))
    assert variants[0][2] == "u=pw&p=pw"


def test_pitchfork_pairs_positions():
    jobs = list(intruder.prepare_jobs(
        "u=§user§&p=§pass§", "pitchfork", [["admin", "root"], ["p1", "p2"]]))
    assert len(jobs) == 2
    assert jobs[0][2] == "u=admin&p=p1"
    assert jobs[1][2] == "u=root&p=p2"


def test_cluster_bomb_cartesian():
    jobs = list(intruder.prepare_jobs(
        "u=§u§&p=§p§", "cluster_bomb", [["a", "b"], ["1", "2"]]))
    assert len(jobs) == 4
    rendered = {j[2] for j in jobs}
    assert "u=a&p=1" in rendered and "u=b&p=2" in rendered


def test_detect_anomalies():
    results = [
        {"status": 200, "length": 100}, {"status": 200, "length": 100},
        {"status": 200, "length": 100}, {"status": 403, "length": 9},
    ]
    intruder.detect_anomalies(results)
    assert [r.get("anomaly") for r in results] == [False, False, False, True]


# ---------------------------------------------------------------- jwt
def _mk_token(payload, secret="k", header=None):
    header = header or {"alg": "HS256", "typ": "JWT"}
    b = lambda o: base64.urlsafe_b64encode(
        json.dumps(o).encode()).decode().rstrip("=")
    hp = f"{b(header)}.{b(payload)}"
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), hp.encode(), hashlib.sha256).digest()
    ).decode().rstrip("=")
    return f"{hp}.{sig}"


def test_jwt_decode_and_verify():
    tok = _mk_token({"sub": "1", "role": "admin"})
    info = jwtutil.decode(tok)
    assert info["payload"]["role"] == "admin"
    assert info["expired"] is False
    assert jwtutil.verify_hs256(tok, "k") is True
    assert jwtutil.verify_hs256(tok, "wrong") is False


def test_jwt_resign_changes_signature_only():
    tok = _mk_token({"sub": "1"}, secret="old")
    new = jwtutil.resign_hs256(tok, "new")
    info = jwtutil.split(new)
    assert info["payload"] == {"sub": "1"}
    assert jwtutil.verify_hs256(new, "new") is True
    assert jwtutil.verify_hs256(new, "old") is False


def test_jwt_alg_none_strips_signature():
    tok = _mk_token({"sub": "1", "role": "admin"})
    none_tok = jwtutil.alg_none(tok)
    info = jwtutil.split(none_tok)
    assert info["header"]["alg"] == "none"
    assert info["payload"]["role"] == "admin"
    assert info["signature"] == b""


def test_jwt_garbage_raises():
    with pytest.raises(jwtutil.JWTError):
        jwtutil.decode("not-a-jwt")


# ---------------------------------------------------------------- exporter
def test_export_curl_escapes():
    cmd = exporter.to_curl(
        "POST", "http://h.local/login", "Host: h.local\nX-A: 1",
        "user=admin&pass=two words")
    assert cmd.startswith("curl -sk -X POST http://h.local/login")
    assert "'X-A: 1'" in cmd
    assert "'user=admin&pass=two words'" in cmd
    assert "Host:" not in cmd and "Content-Length" not in cmd


def test_export_python_and_raw():
    py = exporter.to_python("GET", "http://h.local/x", "Host: h.local", "")
    assert "httpx.request(" in py and "'GET'" in py
    raw = exporter.raw("GET", "http://h.local/x?a=1", "Host: h.local\nX-A: 1", "")
    assert raw.startswith("GET /x?a=1 HTTP/1.1\nHost: h.local")
    assert "X-A: 1" in raw


# ---------------------------------------------------------------- discover
def test_discover_extracts_endpoints():
    js = """
    fetch('/api/v2/users?page=1');
    axios.post("/rest/login", data);
    const base = '/api/admin/destroy/{id}';
    const img = '/static/logo.png';
    """
    eps = discover.extract_endpoints(js)
    assert "/api/v2/users" in eps or any("/api/v2/users" in e for e in eps)
    assert any("rest/login" in e for e in eps)
    assert not any("logo.png" in e for e in eps)


# ---------------------------------------------------------------- scanner
class FakeHeaders(dict):
    def items(self, multi=True):  # match mitmproxy's Headers API
        return super().items()

    def get_all(self, key):
        return [v for k, v in self.items() if k.lower() == key.lower()]


class FakeResp:
    def __init__(self, headers, body):
        self.headers = FakeHeaders(headers)
        self._body = body
        self.content = body.encode()
        self.raw_content = body.encode()

    def get_text(self, strict=False):
        return self._body


class FakeReq:
    def __init__(self, scheme="https", url="https://t.local/x"):
        self.scheme = scheme
        self.pretty_url = url


class FakeFlow:
    def __init__(self, headers, body, scheme="https"):
        self.request = FakeReq(scheme)
        self.response = FakeResp(headers, body)


def test_scanner_secrets_high():
    # build fake credentials at runtime so scanners/redactors
    # do not trip over literal-looking secrets in the test source
    fake_aws = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    body = "config = {key: " + repr(fake_aws) + "}"
    issues = scanner.passive_scan(FakeFlow({"Content-Type": "text/plain"}, body))
    by_title = {i["title"]: i for i in issues}
    aws = by_title["AWS access key in response"]
    assert aws["severity"] == "High"
    assert fake_aws in aws["detail"]


def test_scanner_private_key_and_luhn():
    pem_head = "-----BEGIN " + "RSA PRIVATE " + "KEY-----"
    pem_tail = "-----END " + "RSA PRIVATE " + "KEY-----"
    body = f"{pem_head}\nMIIEow...\n{pem_tail}\n"
    body += "card: 4111 1111 1111 1111"
    issues = scanner.passive_scan(FakeFlow({"Content-Type": "text/plain"}, body))
    titles = [i["title"] for i in issues]
    assert "Private key block in response" in titles
    assert "Credit card number in response" in titles


def test_scanner_luhn_rejects_fake_card():
    body = "ref: 1234 5678 9012 3456"  # fails Luhn
    issues = scanner.passive_scan(FakeFlow({"Content-Type": "text/plain"}, body))
    assert "Credit card number in response" not in [i["title"] for i in issues]


def test_scanner_modern_headers():
    issues = scanner.passive_scan(FakeFlow(
        {"Content-Type": "text/html", "Server": "nginx/1.2"},
        "<html></html>", scheme="http"))
    titles = [i["title"] for i in issues]
    assert "Missing X-Content-Type-Options" in titles
    assert "Missing Referrer-Policy" in titles
    assert "Missing Permissions-Policy" in titles


# ---------------------------------------------------------------- db
def test_db_migration_from_v1(tmp_path):
    p = str(tmp_path / "old.db")
    con = sqlite3.connect(p)
    con.executescript(
        """CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,
           method TEXT, scheme TEXT, host TEXT, port INTEGER, path TEXT, url TEXT,
           status INTEGER, mime TEXT, req_headers TEXT, req_body BLOB,
           resp_headers TEXT, resp_body BLOB, length INTEGER, duration_ms INTEGER,
           notes TEXT, highlight TEXT);
           CREATE TABLE issues (id INTEGER PRIMARY KEY, history_id INTEGER,
           severity TEXT, title TEXT, detail TEXT);
           INSERT INTO history (method, host) VALUES ('GET', 'old.local');""")
    con.commit()
    con.close()
    dbmod.reopen(p)
    cols = {r[1] for r in dbmod.connect().execute("PRAGMA table_info(history)")}
    assert "error" in cols                      # migrated
    row = dbmod.connect().execute("SELECT host FROM history").fetchone()
    assert row["host"] == "old.local"           # data preserved
    dbmod.reopen(os.environ["MYPROXY_DB"])      # restore


def test_db_fts_body_search(tmp_path):
    p = str(tmp_path / "fts.db")
    dbmod.reopen(p)

    class F:  # minimal flow stub
        pass

    f = F()
    f.request = FakeReq(url="http://t.local/search")
    f.request.method, f.request.scheme, f.request.host, f.request.port =\
        "GET", "http", "t.local", 80
    f.request.path = "/search"
    f.request.headers = FakeHeaders({"Host": "t.local"})
    f.request.content = b"q=needle-in-haystack"
    f.request.timestamp_start = 0
    f.response = FakeResp({"Content-Type": "text/html"}, "found the secret token here")
    f.response.status_code = 200
    f.response.timestamp_end = 0.01
    rid = dbmod.save_flow(f)
    assert rid
    ids = dbmod.search_history("secret token", body_search=True)
    assert rid in ids
    ids = dbmod.search_history("nomatchxyz", body_search=True)
    assert ids == []
    dbmod.reopen(os.environ["MYPROXY_DB"])


# ---------------------------------------------------------------- async attack
class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_run_attack_streams_and_flags():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    seen = []

    async def go():
        return await intruder.run_attack(
            f"GET /?q=§p§ HTTP/1.1\nHost: 127.0.0.1:{port}\n\n",
            [["a", "b", "c"]], scheme="http", mode="sniper",
            concurrency=2, delay=0.01, on_result=seen.append)

    try:
        results = asyncio.run(go())
    finally:
        srv.shutdown()
    assert len(results) == 3
    assert len(seen) == 3                       # streamed
    assert all(r["status"] == 200 for r in results)
