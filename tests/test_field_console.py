"""Field corrections from the first real-website session (2026-11-18).

Live browsing captures dozens of flows per second. The console used to reload
History, the whole Issues list and the setup checks on EVERY flow, blew
through its own API rate limit (600 / 30 s) and buried the screen in
"Rate limited" toasts; Google's /gen_204 beacons also tripped the brute-force
banner. These tests pin the corrections in the single-file console.
"""
import os
import re

INDEX = os.path.join(os.path.dirname(__file__), "..", "frontend", "index.html")


def _js() -> str:
    with open(INDEX, encoding="utf-8") as f:
        return f.read()


def _live_history_handler(js: str) -> str:
    start = js.index("if(m.type==='history'){")
    return js[start:js.index("} else if(m.type==='intercepted'", start)]


def test_live_history_events_are_throttled_not_per_flow():
    h = _live_history_handler(_js())
    assert "_liveHistory()" in h and "_liveIssues()" in h
    # no direct per-event reloads left in the handler
    assert "loadHistory(true)" not in h
    assert "loadIssuesBadge()" not in h


def test_throttle_intervals():
    js = _js()
    assert "const _liveHistory=throttle(()=>loadHistory(true),1000);" in js
    assert "const _liveIssues=throttle(()=>loadIssuesBadge(),3000);" in js
    assert "const _setupTick=throttle(()=>refreshSetup(),5000);" in js


def test_throttle_has_trailing_call():
    js = _js()
    m = re.search(r"const throttle = \(fn,ms\)=>\{.*?\};\};", js, re.S)
    assert m, "throttle helper missing"
    # trailing timer guarantees the final burst state is rendered
    assert "setTimeout" in m.group(0)


def test_identical_toasts_collapse():
    js = _js()
    assert "_toastSeen" in js
    assert "if(now-(_toastSeen.get(key)||0)<5000) return;" in js


def test_setup_facts_survive_failed_calls():
    js = _js()
    # a null (429/failed) API answer keeps the last known state
    assert "tls: tls ? (setupFacts.tls||" in js
    assert ": setupFacts.tls," in js


def test_setup_refresh_stops_when_complete():
    js = _js()
    assert "if((rows.length||histTotal) && !setupComplete()) _setupTick();" in js


def test_cancelled_requests_are_labelled_not_errors():
    js = _js()
    assert "function isCancelled(r){" in js
    assert "client disconnected" in js
    assert ">CANCEL</span>" in js
    assert "'cancel':'Cancelled by the browser'" in js


def test_endpoints_badge_refreshes_live():
    js = _js()
    assert "_liveEndpoints()" in _live_history_handler(js)
    assert "const _liveEndpoints=throttle(" in js


def test_error_rows_record_real_wait_time():
    """A cancelled/failed flow must not be stored as 0 ms."""
    import time
    from mitmproxy import flow as mflow
    from mitmproxy.test import tflow
    from backend import db
    f = tflow.tflow()
    f.request.timestamp_start = time.time() - 0.75
    f.error = mflow.Error("Client disconnected.")
    f.error.timestamp = f.request.timestamp_start + 0.5
    hid = db.save_flow(f, error=f.error.msg)
    row = db.connect().execute(
        "SELECT duration_ms, error FROM history WHERE id=?", (hid,)).fetchone()
    assert 480 <= row["duration_ms"] <= 520, row["duration_ms"]


def test_tls_rule_buttons_are_distinct():
    """Two 'Save hosts' buttons on the Rules screen caused users to save the
    wrong field; labels must be unambiguous (field finding 2026-11-18)."""
    js = _js()
    assert "Save passthrough hosts" in js
    assert "Save insecure-upstream hosts" in js
    assert js.count(">Save hosts<") == 0
