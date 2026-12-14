"""apply_identity must not crash on a malformed identity (field audit 2026-11-19:
headers sent as a string surfaced as a 500 'not enough values to unpack')."""
from backend import authmatrix

RAW = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n"


def test_string_headers_do_not_crash():
    out = authmatrix.apply_identity(RAW, {"name": "a", "headers": "Authorization: Bearer x"})
    assert "GET /x" in out                      # returns a valid request, no raise


def test_proper_pair_headers_applied():
    out = authmatrix.apply_identity(RAW, {"name": "a", "headers": [["Authorization", "Bearer x"]]})
    assert "Authorization: Bearer x" in out


def test_cookie_identity_applied():
    out = authmatrix.apply_identity(RAW, {"name": "a", "cookie": "session=abc"})
    assert "Cookie: session=abc" in out
