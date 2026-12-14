"""
WebSocket volume, path normalisation and alt-svc tests.

Measured live before the corrections:
    WS frames were invisible to the grant fuses — 800 KB pushed
         through a 16 KB budget with bytes_out stuck at 0 (one WebSocket
         upgrade = unlimited exfil channel);
    the grant prefix check was lexical only — /api/../admin and
         /api/%2e%2e/admin were ALLOWED and a normalizing upstream served
         the /admin zone through an /api grant;
    alt-svc h3 advertisements passed through verbatim in regular
         proxy mode (cloudflare + google, live) — the perimeter taught
         the client its own QUIC bypass;
    a decimal-IP host ("2130706433" == 127.0.0.1) was accepted at
         grant creation and the proxy dialed the aliased host.
"""
import os

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_unit.db")

import pytest  # noqa: E402

from backend import core as coremod, grants  # noqa: E402

# ------------------------------------------------------- traversal
def _grant(prefix="/api", **kw):
    return grants.create_grant("t10-" + prefix.strip("/"), "lab.local",
                               prefix, session="sess=X", **kw)


def test_f102_dot_segment_traversal_denied():
    g = _grant()
    for u in ("http://lab.local/api/../admin",
              "http://lab.local/api/%2e%2e/admin",
              "http://lab.local/api/..%2fadmin",
              "http://lab.local/api/sub/../../admin"):
        d = grants.evaluate(g["token"], "GET", u)
        assert not d["allowed"], f"traversal allowed: {u}"
        assert "traversal" in d["reason"] or "outside prefix" in d["reason"]


def test_f102_in_prefix_and_normalized_inside_still_allowed():
    g = _grant()
    assert grants.evaluate(g["token"], "GET",
                           "http://lab.local/api/x")["allowed"]
    # /api/x/../y normalizes to /api/y — INSIDE the prefix: must pass
    d = grants.evaluate(g["token"], "GET", "http://lab.local/api/x/../y")
    assert d["allowed"], "legitimate in-prefix dot path refused (FP)"


def test_f102_boundary_regression_h1():
    g = _grant()
    for u in ("http://lab.local/api-EVIL", "http://lab.local/apix",
              "http://lab.local/admin"):
        assert not grants.evaluate(g["token"], "GET", u)["allowed"], u


def test_f102_root_prefix_unaffected():
    g = grants.create_grant("t10-root", "lab.local", "/", session="sess=X")
    assert grants.evaluate(g["token"], "GET",
                           "http://lab.local/anything/goes")["allowed"]


# ------------------------------------------------- WS frame metering
def test_f101_ws_frame_accrues_and_trips_fuse():
    g = grants.create_grant("t10ws", "lab.local", "/", session="sess=X",
                            budget_kb=16)
    st = grants.spend_ws(g["token"], 100_000, b"B" * 100_000)
    assert st is not None and st["over"] is True
    assert st["bytes_out"] == 100_000
    assert st["budget_kb"] == 16


def test_f101_ws_small_frame_under_budget_passes():
    g = grants.create_grant("t10ws2", "lab.local", "/", session="sess=X",
                            budget_kb=2048)
    st = grants.spend_ws(g["token"], 1_000, b"hello frame")
    assert st is not None and st["over"] is False


def test_f101_ws_unknown_token_settles_none():
    assert grants.spend_ws("mpxg_notarealtoken", 10) is None


# ---------------------------------------------------- alt-svc strip
def _resp(**headers):
    from mitmproxy import http
    return http.Response.make(200, b"x", headers or
                              {"content-type": "text/html"})


def test_f103_alt_svc_stripped():
    r = _resp(**{"alt-svc": 'h3=":443"; ma=86400'})
    assert coremod.strip_alt_svc(r) is True
    assert "alt-svc" not in r.headers


def test_f103_alt_used_stripped_and_benign_untouched():
    r = _resp(**{"alt-used": 'h3=":443"'})
    assert coremod.strip_alt_svc(r) is True
    assert "alt-used" not in r.headers
    r2 = _resp()
    assert coremod.strip_alt_svc(r2) is False
    assert r2.headers["content-type"] == "text/html"
    assert "alt-svc" not in r2.headers and "alt-used" not in r2.headers


def test_f103_none_response_safe():
    assert coremod.strip_alt_svc(None) is False


# ------------------------------------------------- alias host guard
def test_h101_decimal_ip_host_refused():
    with pytest.raises(grants.GrantError):
        grants.create_grant("t10dec", "2130706433", "/", session="sess=X")


def test_h101_hex_ip_host_refused():
    with pytest.raises(grants.GrantError):
        grants.create_grant("t10hex", "0x7f000001", "/", session="sess=X")


def test_h101_normal_hosts_still_accepted():
    g = grants.create_grant("t10ok", "lab.local", "/", session="sess=X")
    assert g["host"] == "lab.local"
