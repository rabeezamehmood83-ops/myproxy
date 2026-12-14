"""Red-team regression tests, each pinned by a lock test.

Every correction below is pinned so it can never silently regress.

    vault tail truncation (DB-only attacker deleted 43 of 87 records,
        verifier said ok=True)         → chain_head anchor, verify refuses
    chunked transfer-encoding shipped 70 MB past the 413 body cap
                                        → bounded chunked read
    CRLF inside a grant session smuggled headers onto the wire
        (raw-byte captured)            → refuse at creation + harvest + inject
    exfil fuse was check-then-act across awaits: 10 concurrent requests
        pulled 300 KB through a 2 KB budget → in-flight byte reservation
    scope lint bypass: (.*)(.*)(.*)x$ froze the tool ≥40 s per request
        on ordinary-length junk hostnames → measured stress gate
    csv_safe only saw the first char — whitespace-led formulas passed
        raw (LO stored them as text; hardening) → lstrip-aware defusal
"""
import base64
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import zipfile

import pytest

from backend import db as dbmod
from backend import exporter, grants, scope, vault
from backend.export_ci import build_bundle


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


# ================================================================ 
def test_vault_head_matches_last_record():
    vault.reset_key_cache()
    vault.ensure_genesis()
    vault.record("finding", {"fp": "r4head", "note": "tail anchor"})
    head = vault.head()
    last = dbmod.connect().execute(
        "SELECT seq, hash FROM vault ORDER BY seq DESC LIMIT 1").fetchone()
    assert head["last_seq"] == last["seq"]
    assert head["last_hash"] == last["hash"]


def test_truncated_evidence_fails_head_check():
    """The  exploit, replayed: delete tail records from a copy of the
    exported evidence — the FULL excerpt still hash-verifies, but verify.py
    must refuse it against the published chain_head."""
    vault.reset_key_cache()
    vault.ensure_genesis()
    for i in range(3):
        vault.record("finding", {"fp": f"trunc{i}", "n": i})
    blob, manifest = build_bundle(specs=[])
    files = {n: zipfile.ZipFile(io.BytesIO(blob)).read(n)
             for n in ("evidence.json", "verify.py")}
    ev = json.loads(files["evidence.json"])
    assert ev["chain_head"]["last_hash"] == vault.head()["last_hash"]

    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "mpx-r4-trunc")
    os.makedirs(tmp, exist_ok=True)
    open(os.path.join(tmp, "verify.py"), "wb").write(files["verify.py"])

    # control: intact evidence verifies (dry-run — no target contact)
    open(os.path.join(tmp, "evidence.json"), "w").write(
        json.dumps(ev, ensure_ascii=False))
    p = subprocess.run([sys.executable, "verify.py", "--dry-run"], cwd=tmp,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout[-400:]

    # attack: delete the tail, keep the chain otherwise intact
    ev["records"] = ev["records"][:-2]
    open(os.path.join(tmp, "evidence.json"), "w").write(
        json.dumps(ev, ensure_ascii=False))
    p = subprocess.run([sys.executable, "verify.py", "--dry-run"], cwd=tmp,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 2, p.stdout[-400:]
    assert "CHAIN HEAD MISMATCH" in p.stdout or "BROKEN" in p.stdout


# ================================================================ 
def test_chunked_body_is_capped(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import api
    monkeypatch.setattr(api, "MAX_BODY", 1024)
    monkeypatch.setattr(api, "MAX_BODY_MB", 1)
    c = TestClient(api.app, base_url="http://127.0.0.1")
    # chunked request: iterator content → no content-length header
    body = b'{"log":{"entries":[]},"pad":"' + b"A" * 4096 + b'"}'
    r = c.post("/api/har/import",
               content=iter([body[:2048], body[2048:]]),
               headers={"content-type": "application/json",
                        "transfer-encoding": "chunked"})
    assert r.status_code == 413, r.status_code
    # under the cap: chunked body still reaches the route intact (replay)
    small = b'{"log":{"entries":[{"a":"x"}]}}'
    r = c.post("/api/har/import",
               content=iter([small[:5], small[5:]]),
               headers={"content-type": "application/json",
                        "transfer-encoding": "chunked"})
    assert r.status_code != 413


# ================================================================ 
@pytest.mark.usefixtures("session_row")
def test_crlf_session_refused_at_grant_creation():
    for evil in ("sid=1\r\nX-MyProxy-Pwn: smuggled", "sid=1\nX-Evil: 1",
                 "sid=\x001", "sid=\x7f1"):
        with pytest.raises(grants.GrantError):
            grants.create_grant("r4-crlf", "lab.local", "/",
                                session=evil, port=None)


@pytest.mark.usefixtures("session_row")
def test_crlf_session_never_reaches_the_wire():
    """Last line of defence: even a cookie that slipped through every gate
    cannot carry control bytes into the injected header value."""
    merged = grants._merge_cookies("a=1", "sid=ok\r\nX-MyProxy-Pwn: smuggled")
    assert "\r" not in merged and "\n" not in merged
    assert "X-MyProxy-Pwn" not in merged
    # the whole poisoned pair is dropped — never reconstructed into
    # attacker semantics (conservative by design)
    assert merged == "a=1"
    # control bytes in a HARVESTED Set-Cookie are never collected either
    hid = dbmod.save_raw_flow(
        ts=time.time(), method="GET", scheme="http", host="lab.local",
        port=80, path="/lf", url="http://lab.local/lf",
        status=200, mime="text/html", req_headers="", req_body=b"",
        resp_headers="HTTP/1.1 200 OK\nSet-Cookie: hc=1\nX-From-SetCookie: "
                     "harvested\n", resp_body=b"ok")
    assert hid
    jar = grants._jar_for_host("lab.local")
    assert "X-From-SetCookie" not in (jar or "")
    assert "sess=S3CRET" in (jar or "")          # the safe pair still lands


# ================================================================ 
@pytest.mark.usefixtures("session_row")
def test_budget_reservation_denies_concurrent_requests():
    g = grants.create_grant("r4-fuse", "lab.local", "/", methods=["GET"],
                            budget_kb=2, max_uses=50, ttl_min=5)
    tok = g["token"]
    th = grants._token_hash(tok)
    d1 = grants.evaluate(tok, "GET", "http://lab.local/api/x")
    assert d1["allowed"]
    assert grants.inflight_bytes(th) >= 1024      # something is reserved
    # a concurrent request sees the reservation and is denied — this is the
    # exact scenario that pulled 300 KB through a 2 KB budget in 
    d2 = grants.evaluate(tok, "GET", "http://lab.local/api/y")
    assert not d2["allowed"] and "budget" in d2["reason"]
    # settle the response: reservation released, real bytes counted
    grants.spend(tok, 150_000)
    assert grants.inflight_bytes(th) == 0
    d3 = grants.evaluate(tok, "GET", "http://lab.local/api/z")
    assert not d3["allowed"] and "budget" in d3["reason"]   # 150 KB > 2 KB
    # a request that dies before responding must not leak the reservation
    grants.evaluate(tok, "GET", "http://lab.local/api/w")   # would reserve
    grants.release_reserve(tok)
    assert grants.inflight_bytes(th) == 0


@pytest.mark.usefixtures("session_row")
def test_budget_reservation_keeps_sequential_semantics():
    """Small pulls under the budget keep flowing one after another — the
    reservation is capped at the REMAINING budget, so sequential use is
    unchanged (only concurrency is denied)."""
    g = grants.create_grant("r4-seq", "lab.local", "/", methods=["GET"],
                            budget_kb=2, max_uses=50, ttl_min=5)
    tok = g["token"]
    for i in range(4):
        d = grants.evaluate(tok, "GET", f"http://lab.local/api/p{i}")
        assert d["allowed"], (i, d["reason"])
        grants.spend(tok, 100)                    # 100 B each — far under 2 KB
    row = dbmod.connect().execute(
        "SELECT bytes_out FROM grants WHERE id=?", (g["id"],)).fetchone()
    assert row["bytes_out"] == 400


# ================================================================ 
def test_scope_stress_gate_refuses_greedy_star():
    # 's bypass: no nested quantifier — pure sequential greedy stars
    with pytest.raises(scope.ScopeError):
        scope.set_rules(["(.*)(.*)(.*)(.*)(.*)(.*)(.*)x$"], [])
    # bounded quantifiers are nested quantifiers in disguise
    with pytest.raises(scope.ScopeError):
        scope.set_rules(["(a{1,10}){1,100}b$"], [])
    # the classic  shape is still refused by the shape lint
    with pytest.raises(scope.ScopeError):
        scope.set_rules(["(a+)+$"], [])
    # healthy rules still compile
    scope.set_rules([r"lab\.local$", r"^127\.0\.0\.1$"], [])
    assert scope.in_scope("http://lab.local/x")
    assert scope.in_scope("http://127.0.0.1/y")
    scope.set_rules([], [])


def test_scope_stress_gate_fallback_also_refuses(monkeypatch):
    # R5 (2026-11-19): when the worker pool can't start (restricted / locked-
    # down host) the gate degrades to an inline path. The old fallback checked
    # only an absolute 1s cap on two constant sizes and ACCEPTED `(.*a){20}$`
    # (~0.28s @20 chars) — which then explodes to minutes at 30+ char hosts
    # and freezes the proxy, since in_scope() runs per request. The fallback
    # must enforce the SAME ladder/ratio guard as the pooled path.
    import backend.scope as s

    class _NoPool:
        def __init__(self, *a, **k):
            raise OSError("no spawn/fork available in this environment")

    monkeypatch.setattr(s, "ProcessPoolExecutor", _NoPool)
    monkeypatch.setattr(s, "_POOL", None)

    # catastrophic pattern must be refused even with no worker pool
    with pytest.raises(scope.ScopeError):
        scope._compile([r"(.*a){20}$"])
    with pytest.raises(scope.ScopeError):
        scope._compile([r"(.*)(.*)(.*)(.*)(.*)(.*)(.*)x$"])
    # benign rules must still compile on the fallback path
    scope._compile([r"^demo\.testfire\.net$", r"httpbin\.org", r"^127\.0\.0\.1$"])


# ================================================================ 
def test_csv_safe_defuses_whitespace_led_formulas():
    for evil in (" =1+1", "\u00a0=1+1", "\u000b=1+1", "\u000c=1+1",
                 " =HYPERLINK(\"http://evil\",\"pwn\")",
                 "=1+1", "\t=1+1", "\r=1+1", "+2+2", "@SUM(A1)",
                 "-2+cmd|' /C calc'!A0"):
        out = exporter.csv_safe(evil)
        assert out.startswith("'"), (evil, out)
    # untouched data stays untouched
    assert exporter.csv_safe("/api/users?id=3") == "/api/users?id=3"
    assert exporter.csv_safe("text/html") == "text/html"
    assert exporter.csv_safe("GET /search") == "GET /search"
