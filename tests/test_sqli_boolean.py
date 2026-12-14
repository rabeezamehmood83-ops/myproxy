"""Boolean / auth-bypass SQL injection detection (field correct 2026-11-18).
import re

The error-based sqli probe missed AltoroMutual's login bypass because /doLogin
answers 302 + empty body (no SQL error to match). These tests drive the
differential detector with a stubbed sender that models a vulnerable login,
a safe parameter, and a noisy endpoint.
"""
import urllib.parse

import pytest

from backend import active


class Resp:
    def __init__(self, status, location="", set_cookie=False, text=""):
        self.status_code = status
        self.headers = {}
        if location:
            self.headers["location"] = location
        if set_cookie:
            self.headers["set-cookie"] = "SESSION=abc"
        self.text = text


def _decoded_uid(body_or_url):
    # pull uid= value out of a raw request and URL-decode it
    import re
    m = re.search(r"uid=([^&\s]*)", body_or_url)
    return urllib.parse.unquote(m.group(1)) if m else ""


RAW = ("POST /doLogin HTTP/1.1\r\nHost: t\r\n"
       "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
       "uid=admin&passw=x&btnSubmit=Login")


def _run(send):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(
        active._sqli_boolean(send, RAW, "body", "uid", "http"))


def test_detects_login_bypass():
    async def send(method, url, headers, body):
        uid = _decoded_uid(body or "")
        # model a SQL login: WHERE user='<uid>' AND pass='x'
        if "OR '1'='1'" in uid:            # always true → logged in
            return Resp(302, "/bank/main.jsp", set_cookie=True)
        return Resp(302, "/login.jsp")     # everything else fails identically
    f = _run(send)
    assert f and f["severity"] == "High"
    assert "boolean" in f["title"].lower()
    assert "main.jsp" in f["detail"] and "login.jsp" in f["detail"]


def test_safe_parameter_not_flagged():
    async def send(method, url, headers, body):
        # a param that never reaches SQL: same answer for everything
        return Resp(200, text="<html>results</html>")
    assert _run(send) is None


def test_noisy_endpoint_is_skipped():
    # controls themselves differ (random redirect) → must not flag
    seq = iter([
        Resp(302, "/a.jsp"), Resp(302, "/b.jsp"),   # ctrl_a, ctrl_b differ
        Resp(302, "/bank/main.jsp", set_cookie=True), Resp(302, "/login.jsp"),
    ])

    async def send(method, url, headers, body):
        return next(seq)
    assert _run(send) is None


def test_length_only_difference_needs_margin():
    async def send(method, url, headers, body):
        uid = _decoded_uid(body or "")
        if "OR '1'='1'" in uid:
            return Resp(200, text="X" * 5000)      # much larger
        return Resp(200, text="X" * 100)
    f = _run(send)
    assert f and "body length" in f["detail"]


def test_run_scan_end_to_end_flags_login(monkeypatch):
    """The whole scanner (run_scan) must surface the bypass as a finding."""
    import asyncio
    import urllib.parse as _u

    class R:
        def __init__(s, status, loc="", cookie=False, text=""):
            s.status_code = status; s.headers = {}; s.text = text
            if loc: s.headers["location"] = loc
            if cookie: s.headers["set-cookie"] = "S=1"

    async def fake_request(self, method, url, headers=None, content=None):
        body = (content or b"").decode() if content else ""
        src = body + " " + url
        m = re.search(r"uid=([^&\s]*)", src)
        uid = _u.unquote(m.group(1)) if m else ""
        if "OR '1'='1'" in uid:
            return R(302, "/bank/main.jsp", cookie=True)
        if "root:" in uid or "passwd" in uid:
            return R(200, text="nope")
        return R(302, "/login.jsp")

    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)
    import re  # noqa
    findings = asyncio.new_event_loop().run_until_complete(
        active.run_scan(RAW, scheme="http", probes=["sqli"]))
    titles = [f["title"] for f in findings]
    assert any("boolean" in t.lower() for t in titles), titles
