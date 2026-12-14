"""
Tests for login macros + session auto-reauth (backend/macro.py).

No network: httpx.MockTransport stands in for the target. The scanner
integration itself is proven live by scripts/e2e_macro.sh.
"""
import asyncio

import httpx
import pytest

from backend import macro
from backend.macro import (MacroError, ReauthProvider, check_success,
                           cookie_header_from, macro_from_json,
                           macro_scope_hosts, macro_to_json, run_macro)


def run(coro):
    return asyncio.run(coro)


RAW_GET = "GET /login HTTP/1.1\nHost: lab\nAccept: */*\n\n"
RAW_POST = ("POST /login HTTP/1.1\nHost: lab\n"
            "Content-Type: application/x-www-form-urlencoded\n"
            "Content-Length: 25\n\nuser=admin&pass=admin\n")


def _mock(handler):
    return httpx.MockTransport(handler)


def lab_handler(stats, secret="s3cret"):
    """Mini version of the lab's auth: /admin requires the session cookie."""
    def handler(request: httpx.Request) -> httpx.Response:
        stats.append((request.method, request.url.path,
                      request.headers.get("cookie", "")))
        if request.url.path == "/login" and request.method == "POST":
            return httpx.Response(200, json={"ok": True},
                                  headers=[("Set-Cookie",
                                            f"session={secret}; Path=/")])
        if request.url.path == "/admin":
            if "session=" not in request.headers.get("cookie", ""):
                return httpx.Response(401, json={"error": "unauthorized"})
            return httpx.Response(200, text="<p>Welcome, admin. Item: 1</p>")
        return httpx.Response(200, text="index")
    return handler


# ------------------------------------------------------------------ engine
def test_check_success_regex():
    ok, _ = check_success({"regex": r"token=[a-f0-9]+"}, 200,
                          "token=abc123", {})
    assert ok
    bad, _ = check_success({"regex": r"token=[a-f0-9]+"}, 200, "nope", {})
    assert not bad
    with pytest.raises(MacroError):
        check_success({"regex": "[unclosed"}, 200, "", {})


def test_merge_cookie_header():
    m = macro._merge_cookie_header
    assert m("a=1; b=2", {"b": "9", "c": "3"}) == "a=1; b=9; c=3"
    assert m(None, {"s": "1"}) == "s=1"
    assert m("a=1", {}) == "a=1"


def test_macro_json_roundtrip():
    name, reqs, expect = macro_from_json(
        macro_to_json("lab", [RAW_POST], {"word": "ok"}))
    assert name == "lab" and reqs == [RAW_POST] and expect == {"word": "ok"}
    with pytest.raises(MacroError):
        macro_from_json("{nope")


def test_scope_hosts():
    hs = macro_scope_hosts(["GET /x HTTP/1.1\nHost: example.com\n\n",
                            "GET http://other.net/y HTTP/1.1\n\n"])
    assert "example.com" in hs and "other.net" in hs


# ------------------------------------------------------- reauth provider
def test_reauth_single_flight():
    provider = ReauthProvider(
        [RAW_POST.replace("Host: lab", "Host: localhost")], "http",
        {"word": "ok"}, cooldown=30)
    calls = {"n": 0}

    async def fake_run_macro(requests, scheme, expect):
        calls["n"] += 1
        return {"ok": True, "cookies": {"session": "s3cret"},
                "transcript": [], "reason": "ok"}

    import backend.macro as m
    orig = m.run_macro
    m.run_macro = fake_run_macro
    try:
        async def burst():
            return await asyncio.gather(*(provider() for _ in range(20)))

        results = run(burst())
    finally:
        m.run_macro = orig
    assert calls["n"] == 1, "20 concurrent calls must share ONE replay"
    assert all(r == {"session": "s3cret"} for r in results)


def test_reauth_failure_returns_none():
    async def fake_fail(requests, scheme, expect):
        return {"ok": False, "cookies": {}, "transcript": [],
                "reason": "bad credentials"}

    import backend.macro as m
    orig = m.run_macro
    m.run_macro = fake_fail
    try:
        p = ReauthProvider(["x"], "http", {})
        assert run(p()) is None
    finally:
        m.run_macro = orig


def test_reauth_cooldown_shares_jar():
    calls = {"n": 0}

    async def fake_run_macro(requests, scheme, expect):
        calls["n"] += 1
        return {"ok": True, "cookies": {"session": str(calls["n"])},
                "transcript": [], "reason": "ok"}

    import backend.macro as m
    orig = m.run_macro
    m.run_macro = fake_run_macro
    try:
        p = ReauthProvider(["x"], "http", {}, cooldown=60)

        async def two():
            a = await p()
            b = await p()
            return a, b

        a, b = run(two())
    finally:
        m.run_macro = orig
    assert calls["n"] == 1 and a == b


def test_reauth_reports_to_callback():
    seen = []

    async def fake_ok(requests, scheme, expect):
        return {"ok": True, "cookies": {"s": "1"}, "transcript": [[1]],
                "reason": "ok"}

    import backend.macro as m
    orig = m.run_macro
    m.run_macro = fake_ok
    try:
        p = ReauthProvider(["x"], "http", {},
                           on_reauth=lambda t, ok: seen.append(ok))
        run(p())
    finally:
        m.run_macro = orig
    assert seen == [True]


def test_run_macro_against_real_mock():
    """Full engine run via a real local server socket (loopback only)."""
    import threading
    import uvicorn
    from fastapi import FastAPI, Request

    app = FastAPI()
    seen = []

    @app.post("/login")
    async def login(request: Request):
        from fastapi.responses import Response as FResponse, JSONResponse
        body = (await request.body()).decode()
        seen.append(body)
        if "user=admin&pass=admin" in body:
            return FResponse(status_code=200, content='{"ok": true}',
                             headers={"Set-Cookie": "session=zz9; Path=/"})
        return JSONResponse({"ok": False}, status_code=401)

    config = uvicorn.Config(app, host="127.0.0.1", port=5499,
                            log_level="error")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    import time as _t
    for _ in range(40):
        if server.started:
            break
        _t.sleep(0.1)
    try:
        res = run(run_macro(
            ["POST /login HTTP/1.1\nHost: 127.0.0.1:5499\n"
             "Content-Type: application/x-www-form-urlencoded\n"
             "Content-Length: 21\n\nuser=admin&pass=x\n",
             "POST /login HTTP/1.1\nHost: 127.0.0.1:5499\n"
             "Content-Type: application/x-www-form-urlencoded\n"
             "Content-Length: 25\n\nuser=admin&pass=admin\n"],
            "http", {"word": "ok"}))
        assert res["ok"] is True
        assert res["cookies"] == {"session": "zz9"}
        assert len(res["transcript"]) == 2
        assert res["transcript"][1]["status"] == 200

        bad = run(run_macro(
            ["POST /login HTTP/1.1\nHost: 127.0.0.1:5499\n"
             "Content-Type: application/x-www-form-urlencoded\n"
             "Content-Length: 21\n\nuser=x&pass=y\n"],
            "http", {}))
        assert bad["ok"] is False and "401" in bad["reason"]
    finally:
        server.should_exit = True
        t.join(timeout=3)
