"""
Timeline burst rule (brute-force warning) — parameter lock.

The History timeline flags brute-force bursts: 5+ requests to one host+path,
same method, inside a 30-second window. POSTs count whatever their status —
the practice labs answer failed logins with plain 200/303, so watching only
for 401/403 would never fire — and 401/403s count whatever their method
(lockout tests). The host is part of the key: two different targets answering
on /login must not cross-trigger.

These tests are static on purpose: the rule is inline console JS, so they pin
the exact parameters and key shape. An edit that widens, narrows, or drops
any of them must update this file knowingly.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "..", "frontend", "index.html")


def _js() -> str:
    with open(INDEX, encoding="utf-8") as f:
        return f.read()


def test_burst_rule_keys_on_host_method_path():
    js = _js()
    assert "const key=r=>(r.host||'')+' '+r.method+' '+r.path.split('?')[0];" in js


def test_burst_rule_threshold_is_5_and_window_is_30s():
    js = _js()
    assert "n>=5" in js                    # flag only at 5+ hits
    assert "g[i].ts-g[j].ts>30" in js      # sliding 30-second window


def test_burst_rule_candidates_status_agnostic():
    js = _js()
    # POSTs whatever the status (labs answer failures with 200/303),
    # 401/403s whatever the method (lockout tests) — except 204 telemetry
    # beacons (Google /gen_204 etc.), which fire constantly on real sites
    # POST bursts only on authentication-looking paths (telemetry
    # POSTs like Shopify /v1/metrics fired false alarms on real sites)
    assert "r.status===401||r.status===403||(r.method==='POST'&&!beacon(r)&&authPath(r))" in js
    assert "const beacon=r=>r.status===204;" in js


def test_burst_flag_names_the_host():
    js = _js()
    # the warning line shows which target was hit, not just the path
    assert "best.a.host?best.a.host+' ':''" in js
