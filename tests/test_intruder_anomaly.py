"""Intruder must flag a login brute-force hit that differs only by redirect.

Field audit 2026-11-19: results stored only (status, length); a 302+empty-body
login (wrong -> /login, right -> /bank) looked identical, so the hit was
invisible. Now (status, length, words, location) key the anomaly.
"""
from backend import intruder


def _rows():
    base = [{"status": 302, "length": 0, "words": 0, "location": "/login.jsp"}
            for _ in range(6)]
    hit = {"status": 302, "length": 0, "words": 0, "location": "/bank/main.jsp"}
    return base + [hit]


def test_redirect_only_hit_is_flagged():
    rows = _rows()
    intruder.detect_anomalies(rows)
    assert rows[-1]["anomaly"] is True, "the /bank redirect must be flagged"
    assert all(r["anomaly"] is False for r in rows[:-1]), "losers must not flag"


def test_word_count_difference_is_flagged():
    rows = ([{"status": 200, "length": 500, "words": 40, "location": ""}] * 6 +
            [{"status": 200, "length": 505, "words": 95, "location": ""}])
    intruder.detect_anomalies(rows)
    assert rows[-1]["anomaly"] is True


def test_errors_never_flag_as_anomaly():
    rows = [{"status": 200, "length": 10, "words": 2, "location": ""}] * 4
    rows.append({"error": "boom"})
    intruder.detect_anomalies(rows)
    assert rows[-1]["anomaly"] is False
