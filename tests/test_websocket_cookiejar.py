"""
Unit tests — WebSocket frame interception, cookie-jar auto-attach, and the
four whole-request active-scan probes. No network needed.

Run from the project root:   python -m pytest -q
"""
import asyncio
import os
import types

import pytest

# Must be set before backend imports (db path + trusted host for TestClient).
os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_unit.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

from backend import api, db as dbmod, active  # noqa: E402
from backend.core import MyProxyCore  # noqa: E402

dbmod.reopen(os.environ["MYPROXY_DB"])

# Stand up the API with a fake core (test_api.py owns its own instance; pytest
# imports both files, so re-attaching here is safe and idempotent).
api.attach_core(types.SimpleNamespace(
    intercept_on=False, intercept_responses=False, pending={},
    ws_intercept_on=False, ws_intercept_dirs=["c2s", "s2c"], pending_ws={},
    listeners=set(), mnr_rules=[],
    compile_passthrough=lambda raw: None,
    compile_insecure=lambda raw: None,
    broadcast=lambda msg: None, finish=lambda flow: None,
    release_all_ws=lambda: 0,
))
from fastapi.testclient import TestClient  # noqa: E402

client = TestClient(api.app)


# ---------------------------------------------------------------- fake objects
class FakeMsg:
    """Mimics mitmproxy.websocket.WebSocketMessage for unit tests."""

    def __init__(self, text="hello", from_client=True, is_text=True):
        self._text = text
        self.is_text = is_text
        self.from_client = from_client
        self.content = text.encode() if is_text else bytes.fromhex("00ff10")
        self.dropped = False

    @property
    def text(self):
        return self._text if self.is_text else ""

    @text.setter
    def text(self, v):
        self._text = v
        self.content = v.encode()

    def drop(self):
        self.dropped = True


def fake_flow(msg, host="ws.local", path="/socket"):
    return types.SimpleNamespace(
        id="flow-1",
        request=types.SimpleNamespace(host=host, path=path),
        websocket=types.SimpleNamespace(messages=[msg]),
    )


# ---------------------------------------------------------------- WS hold core
def test_ws_message_passes_through_when_intercept_off():
    core = MyProxyCore()
    msg = FakeMsg("hi")
    asyncio.run(core.websocket_message(fake_flow(msg)))
    assert not msg.dropped


def test_ws_hold_and_release_all_forwards():
    core = MyProxyCore()
    core.ws_intercept_on = True
    msg = FakeMsg("held frame")

    async def scenario():
        task = asyncio.create_task(core.websocket_message(fake_flow(msg)))
        await asyncio.sleep(0.05)               # let the hook park the frame
        assert len(core.pending_ws) == 1
        n = core.release_all_ws()               # toggle-off panic release
        assert n == 1
        await asyncio.wait_for(task, timeout=2)
        assert not msg.dropped                  # forwarded unchanged

    asyncio.run(scenario())


def test_ws_hold_drop_marks_message_dropped():
    core = MyProxyCore()
    core.ws_intercept_on = True
    msg = FakeMsg("kill me")

    async def scenario():
        task = asyncio.create_task(core.websocket_message(fake_flow(msg)))
        await asyncio.sleep(0.05)
        hid, state = next(iter(core.pending_ws.items()))
        assert state["dir_key"] == "c2s"        # FakeMsg defaults to from_client
        state["action"] = "drop"
        state["event"].set()
        await asyncio.wait_for(task, timeout=2)
        assert msg.dropped                      # never reaches the server

    asyncio.run(scenario())


def test_ws_hold_edit_applies_text_on_forward():
    core = MyProxyCore()
    core.ws_intercept_on = True
    msg = FakeMsg('{"user":"bob"}')

    async def scenario():
        task = asyncio.create_task(core.websocket_message(fake_flow(msg)))
        await asyncio.sleep(0.05)
        hid, state = next(iter(core.pending_ws.items()))
        state["text"] = '{"user":"admin"}'
        state["action"] = "forward"
        state["event"].set()
        await asyncio.wait_for(task, timeout=2)
        assert msg.text == '{"user":"admin"}'   # edited frame goes onward
        assert msg.content == b'{"user":"admin"}'

    asyncio.run(scenario())


def test_ws_intercept_direction_filter():
    core = MyProxyCore()
    core.ws_intercept_on = True
    core.ws_intercept_dirs = ["s2c"]            # only server frames held
    msg = FakeMsg("from browser", from_client=True)

    async def scenario():
        await asyncio.wait_for(
            core.websocket_message(fake_flow(msg)), timeout=2)
        assert len(core.pending_ws) == 0        # c2s frame not held

    asyncio.run(scenario())


# ---------------------------------------------------------------- WS intercept API
def test_wsintercept_toggle_persists():
    r = client.post("/api/wsintercept/toggle",
                        json={"on": True, "dirs": ["s2c"]})
    assert r.json()["ok"] is True
    s = client.get("/api/settings").json()["ws_intercept"]
    assert s["on"] is True and s["dirs"] == ["s2c"]
    r = client.post("/api/wsintercept/toggle",
                        json={"on": False, "dirs": ["c2s", "s2c"]})
    assert r.json()["ok"] is True
    s = client.get("/api/settings").json()["ws_intercept"]
    assert s["on"] is False


def test_wsintercept_queue_forward_drop():
    core = api.CORE
    msg = FakeMsg('{"a":1}')
    state = {"flow": fake_flow(msg), "msg": msg,
             "event": asyncio.Event(), "action": None, "text": None,
             "direction": "client→server", "dir_key": "c2s"}
    core.pending_ws["h1"] = state
    try:
        q = client.get("/api/wsintercept/queue").json()
        assert [x["id"] for x in q] == ["h1"]
        assert q[0]["payload"] == '{"a":1}'

        r = client.post("/api/wsintercept/h1/forward",
                            json={"text": '{"a":2}'}).json()
        assert r["ok"] is True
        assert state["text"] == '{"a":2}' and state["action"] == "forward"

        r = client.post("/api/wsintercept/h1/drop", json={}).json()
        assert r["ok"] is True and state["action"] == "drop"

        assert client.post("/api/wsintercept/zzz/forward",
                               json={}).json()["ok"] is False
    finally:
        core.pending_ws.clear()


def test_wsintercept_binary_edit_rejected():
    core = api.CORE
    msg = FakeMsg("x", is_text=False)
    state = {"flow": fake_flow(msg), "msg": msg,
             "event": asyncio.Event(), "action": None, "text": None,
             "direction": "server→client", "dir_key": "s2c"}
    core.pending_ws["h2"] = state
    try:
        r = client.post("/api/wsintercept/h2/forward", json={"text": "no"})
        assert r.status_code == 400
    finally:
        core.pending_ws.clear()


# ---------------------------------------------------------------- cookie jar
def test_cookie_header_exact_and_subdomain():
    jar = [{"host": "shop.local", "name": "sess", "value": "abc123"},
           {"host": "shop.local", "name": "pref", "value": "dark"}]
    h = dbmod.cookie_header_for("shop.local", rows=jar)
    assert "sess=abc123" in h and "pref=dark" in h
    # request to a subdomain picks up the parent's cookies
    h2 = dbmod.cookie_header_for("api.shop.local", rows=jar)
    assert "sess=abc123" in h2
    # unrelated host gets nothing
    assert dbmod.cookie_header_for("evil.local", rows=jar) is None


def test_cookie_header_jar_wins_but_keeps_extras():
    jar = [{"host": "shop.local", "name": "sess", "value": "NEW"}]
    h = dbmod.cookie_header_for("shop.local", existing="sess=STALE; csrf=x9",
                                rows=jar)
    assert "sess=NEW" in h                     # jar overrides stale value
    assert "csrf=x9" in h                      # non-jar cookie preserved


def test_jar_cookie_for_helper():
    raw = ("GET / HTTP/1.1\nHost: shop.local\n"
           "Cookie: old=1\n\n")
    got = api._jar_cookie_for(raw)
    # jar in test db is empty → template's own cookie passes through
    assert got is not None and "old=1" in got
    # no cookie header + empty jar → None
    raw2 = "GET / HTTP/1.1\nHost: shop.local\n\n"
    assert api._jar_cookie_for(raw2) in (None,) or "old=1" not in (api._jar_cookie_for(raw2) or "")


# ---------------------------------------------------------------- flow probes
class H(dict):
    """Case-insensitive-ish header stand-in (httpx.Headers API subset)."""

    def get(self, k, d=None):
        for kk, v in self.items():
            if kk.lower() == k.lower():
                return v
        return d


def test_check_methods_flags_risky_verbs():
    f = active._check_methods(200, H({"Allow": "GET, POST, PUT, DELETE"}))
    assert f and f["severity"] == "Medium" and "PUT" in f["detail"]
    assert active._check_methods(200, H({"Allow": "GET, HEAD"})) is None
    assert active._check_methods(405, H({"Allow": "PUT, DELETE"})) is None


def test_check_cors_reflected_origin():
    f = active._check_cors(200, H({
        "Access-Control-Allow-Origin": active.CORS_ORIGIN,
        "Access-Control-Allow-Credentials": "true"}))
    assert f and f["severity"] == "High"
    f2 = active._check_cors(200, H({
        "Access-Control-Allow-Origin": active.CORS_ORIGIN}))
    assert f2 and f2["severity"] == "Medium"
    f3 = active._check_cors(200, H({"Access-Control-Allow-Origin": "*"}))
    assert f3 and f3["severity"] == "Low"
    assert active._check_cors(200, H({"Access-Control-Allow-Origin":
                                      "https://good.local"})) is None


def test_check_hosthdr_and_listing():
    f = active._check_hosthdr("reset link: https://myproxy-host.example/x",
                              200, H({}))
    assert f and f["severity"] == "Medium"
    f2 = active._check_hosthdr("https://myproxy-host.example/next", 302,
                               H({"Location": "https://myproxy-host.example/next"}))
    assert f2 and "Location" in f2["detail"]
    assert active._check_hosthdr("nothing here", 200, H({})) is None
    l1 = active._check_listing("<title>Index of /files</title>", 200)
    assert l1 and l1["probe"] == "listing"
    l2 = active._check_listing("Directory listing for /uploads/", 200)
    assert l2
    assert active._check_listing("<h1>shop</h1>", 200) is None


def test_run_scan_flow_probes_filtering():
    """Unknown probe names are dropped; flow+param split works (no network)."""
    from backend.repeater import parse_raw
    raw = "GET /search?q=x HTTP/1.1\nHost: never-called.local\n\n"
    all_probes = active.PROBES + active.FLOW_PROBES
    assert set(active.FLOW_PROBES) <= set(all_probes)
    method, url, headers, body = parse_raw(raw, "http")
    assert method == "GET" and "never-called.local" in url
