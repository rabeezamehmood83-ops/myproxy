"""Passive-scanner accuracy on real-site traffic (field review 2026-11-18).

One browsing session produced 31 High "credit card" findings (all-zero
placeholders, 13-digit product IDs), 27 Medium CORS findings that browsers
cannot exploit, and 8 High Google *browser* keys that are public by design.
"""
from backend import active, scanner


class Req:
    def __init__(self, scheme="https", url="https://shop.example/p"):
        self.scheme, self.pretty_url, self.content = scheme, url, b""

    def get_text(self, strict=False):
        return ""


class Resp:
    def __init__(self, headers, body):
        self.headers = _H(headers)
        self._b = body
        self.status_code = 200

    def get_text(self, strict=False):
        return self._b


class _H(dict):
    def get_all(self, k):
        v = self.get(k)
        return [v] if v else []


class Flow:
    def __init__(self, headers, body=""):
        self.request, self.response = Req(), Resp(headers, body)


def _titles(headers, body=""):
    return {i["title"]: i for i in scanner.passive_scan(Flow(headers, body))}


# values seen in the field session — none is a card
FIELD_FALSE_POSITIVES = ["9517852524788", "0000-000000000000", "6552400625749",
                         "0000 0000 0000 0000", "1111111111111111"]


def test_field_false_positive_cards_are_ignored():
    for v in FIELD_FALSE_POSITIVES:
        assert "Credit card number in response" not in _titles(
            {"Content-Type": "application/javascript"}, f"var x='{v}';"), v


def test_real_test_cards_still_found_and_masked():
    cases = {"4111 1111 1111 1111": "Visa", "5555555555554444": "Mastercard",
             "378282246310005": "Amex", "6011111111111117": "Discover",
             "3530111333300000": "JCB"}
    for num, brand in cases.items():
        t = _titles({"Content-Type": "text/plain"}, f"card: {num}")
        f = t.get("Credit card number in response")
        assert f and f["severity"] == "High", num
        digits = num.replace(" ", "")
        assert brand in f["detail"] and digits not in f["detail"], f["detail"]
        assert f["detail"].startswith(f"{brand} {digits[:6]}…{digits[-4:]}")


def test_wildcard_cors_with_credentials_is_info_not_medium():
    t = _titles({"Access-Control-Allow-Origin": "*",
                 "Access-Control-Allow-Credentials": "true"})
    assert "Permissive CORS with credentials" not in t
    f = t["CORS wildcard with credentials (browsers ignore it)"]
    assert f["severity"] == "Info"


def test_null_origin_with_credentials_is_medium():
    t = _titles({"Access-Control-Allow-Origin": "null",
                 "Access-Control-Allow-Credentials": "true"})
    assert t["CORS allows the 'null' origin with credentials"]["severity"] == "Medium"


def test_legit_specific_origin_is_not_flagged():
    t = _titles({"Access-Control-Allow-Origin": "https://shop.example",
                 "Access-Control-Allow-Credentials": "true"})
    assert not [k for k in t if "CORS" in k]


def test_google_browser_key_is_low():
    key = "AIza" + "SyBOaOvXv7YstMweTdQkI1uQXpsqGQaiXIA"
    f = _titles({"Content-Type": "text/html"}, f"k='{key}'")["Google API key in response"]
    assert f["severity"] == "Low"


def test_active_cors_wildcard_credentials_is_low_and_reflection_stays_high():
    w = active._check_cors(200, {"access-control-allow-origin": "*",
                                 "access-control-allow-credentials": "true"})
    assert w["severity"] == "Low"
    r = active._check_cors(200, {"access-control-allow-origin": active.CORS_ORIGIN,
                                 "access-control-allow-credentials": "true"})
    assert r["severity"] == "High"
