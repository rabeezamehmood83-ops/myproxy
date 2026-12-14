"""Live streams (SSE etc.) pass through as they arrive — but never past a
firewall, fuse, intercept or body rewrite.

Field finding 2026-11-18: mitmproxy buffers every body by default, so a
claude.ai / ChatGPT token stream reached the browser only when the server
closed it (first event 5.02 s through the proxy vs 0.05 s direct).
"""
from mitmproxy.test import tflow

from backend import telos
from backend.core import MyProxyCore


def _sse_flow(ct="text/event-stream"):
    f = tflow.tflow(resp=True)
    f.request.url = "http://lab.example/feed"
    f.response.headers["content-type"] = ct
    f.response.content = b""
    return f


def _core():
    c = MyProxyCore()
    c.intercept_on = False
    c.intercept_responses = False
    c.mnr_rules = []
    return c


def test_sse_streams_and_history_keeps_a_copy():
    core, f = _core(), _sse_flow()
    core.responseheaders(f)
    assert callable(f.response.stream), "SSE must stream"
    # chunks pass through unchanged
    assert f.response.stream(b"data: a\n\n") == b"data: a\n\n"
    assert f.response.stream(b"data: b\n\n") == b"data: b\n\n"
    core.response(f)
    assert f.response.raw_content == b"data: a\n\ndata: b\n\n"
    assert f.metadata.get("mpx_streamed") is True


def test_history_copy_is_capped():
    core, f = _core(), _sse_flow()
    core.STREAM_KEEP = 10
    core.responseheaders(f)
    f.response.stream(b"0123456789ABCDEF")
    core.response(f)
    assert f.response.raw_content == b"0123456789"


def test_ndjson_streams_too():
    core, f = _core(), _sse_flow("application/x-ndjson")
    core.responseheaders(f)
    assert callable(f.response.stream)


def test_ordinary_responses_stay_buffered():
    for ct in ("text/html", "application/json", "", "image/png"):
        core, f = _core(), _sse_flow(ct)
        core.responseheaders(f)
        assert not f.response.stream, ct


def test_grant_flows_stay_buffered():
    core, f = _core(), _sse_flow()
    f.metadata["mpx_grant_token"] = "tok"
    core.responseheaders(f)
    assert not f.response.stream, "byte/harm fuses need the whole body"


def test_contract_flows_stay_buffered(monkeypatch):
    core, f = _core(), _sse_flow()
    monkeypatch.setattr(telos, "match_contracts", lambda url, gid=None: [{"id": 1}])
    core.responseheaders(f)
    assert not f.response.stream, "instruction firewall must scan the body"


def test_contract_lookup_failure_fails_closed(monkeypatch):
    core, f = _core(), _sse_flow()

    def boom(*a, **k):
        raise RuntimeError("db gone")
    monkeypatch.setattr(telos, "match_contracts", boom)
    core.responseheaders(f)
    assert not f.response.stream


def test_response_intercept_keeps_buffering(monkeypatch):
    from backend import core as core_mod
    core, f = _core(), _sse_flow()
    # intercept only applies in scope; pin it so earlier tests' scope
    # rules cannot change the outcome
    monkeypatch.setattr(core_mod.scope, "in_scope", lambda url: True)
    monkeypatch.setattr(core, "_should_intercept", lambda url: True)
    core.intercept_on = True
    core.intercept_responses = True
    core.responseheaders(f)
    assert not f.response.stream, "operator wants to edit the response"


def test_response_body_rewrite_keeps_buffering():
    core, f = _core(), _sse_flow()
    core.mnr_rules = [{"enabled": True, "target": "response_body",
                       "match": "a", "replace": "b"}]
    core.responseheaders(f)
    assert not f.response.stream
    core2, f2 = _core(), _sse_flow()
    core2.mnr_rules = [{"enabled": False, "target": "response_body",
                        "match": "a", "replace": "b"}]
    core2.responseheaders(f2)
    assert callable(f2.response.stream), "a disabled rule must not block streaming"
