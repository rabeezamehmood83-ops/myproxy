"""Console load on a real session (field HAR review, 2026-11-18).

A 2.6-minute DevTools HAR of the console showed 15 MB downloaded just to
refresh it (the full ~120 KB issues list every 3 s for a badge count, the
endpoint list every 10 s for another) and /api/stats at ~0.9 s per call —
on the event loop the proxy shares — because duration_ms is stored after
the response body, so its queries walked every body.
"""
import os

os.environ.setdefault("MYPROXY_DB", "/tmp/myproxy_test_unit.db")
os.environ.setdefault("MYPROXY_TRUSTED_HOSTS", "testserver")

from fastapi.testclient import TestClient  # noqa: E402

from backend import api, db  # noqa: E402

INDEX = os.path.join(os.path.dirname(__file__), "..", "frontend", "index.html")
client = TestClient(api.app)
H = {"x-myproxy-token": api.API_TOKEN} if api.API_TOKEN else {}


def _plan(sql):
    return " | ".join(r[3] for r in db.connect().execute("EXPLAIN QUERY PLAN " + sql))


def test_stats_latency_queries_use_covering_index():
    p = _plan("SELECT duration_ms FROM history WHERE status>0 "
              "ORDER BY duration_ms LIMIT 5000")
    assert "COVERING INDEX idx_dur_status" in p, p
    p2 = _plan("SELECT url, duration_ms FROM history WHERE +status>0 "
               "ORDER BY duration_ms DESC LIMIT 5")
    assert "idx_dur_status" in p2 and "TEMP B-TREE" not in p2, p2


def test_stats_group_bys_use_indexes():
    assert "COVERING INDEX idx_method" in _plan(
        "SELECT method, COUNT(*) FROM history GROUP BY method")


def test_stats_route_uses_the_index_friendly_query():
    import inspect
    src = inspect.getsource(api.stats)
    assert "WHERE +status>0" in src


def test_issue_summary_matches_full_list():
    full = client.get("/api/issues", headers=H).json()
    s = client.get("/api/issues/summary", headers=H).json()
    assert s["total"] == len(full)
    assert s["alert"] == any(r["severity"] in ("High", "Medium") for r in full)


def test_endpoint_count_matches_list():
    full = client.get("/api/endpoints", headers=H).json()
    n = client.get("/api/endpoints/count", headers=H).json()["total"]
    assert n == len(full)


def test_badges_use_the_small_endpoints():
    js = open(INDEX, encoding="utf-8").read()
    badge = js[js.index("async function loadIssuesBadge(){"):]
    badge = badge[:badge.index("}")]
    assert "/api/issues/summary" in badge and "'/api/issues'" not in badge
    assert "api('/api/endpoints/count')" in js
