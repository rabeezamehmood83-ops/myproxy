""" field finding F5 — default scope excludes must never swallow
real browsable sites.

The old default exclude r"\\.mozilla\\." was written to silence browser
update/telemetry noise, but its shape also matched www.mozilla.org and
developer.mozilla.org. Measured live (): four proxied fetches of
www.mozilla.org returned the real page to the client while History recorded
ZERO rows — hook-level instrumentation proved request()/response() both
returned early at the scope gate. Proxied-but-invisible traffic is the
worst failure mode a capture-first proxy can have, so the noise list is now
anchored to the actual noise subdomains, with teeth: these tests re-run on
every battery and any broadening of the patterns that re-swallows a main
site will fail here first.
"""
import pytest

from backend import scope


def _fresh_rules():
    scope.load_persisted() if scope.__dict__.get("load_persisted") else None
    scope.RULES["include"] = []
    scope.RULES["exclude"] = scope._compile(scope.DEFAULT_EXCLUDES)


@pytest.fixture(autouse=True)
def _clean_rules():
    _fresh_rules()
    yield
    _fresh_rules()


# ------------------------------------------------- main sites MUST be scoped
@pytest.mark.parametrize("url", [
    "https://www.mozilla.org/en-US/",
    "https://www.mozilla.org/",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP",
    "https://support.mozilla.org/questions/1",
])
def test_main_mozilla_sites_are_in_scope(url):
    # F5 regression: the broad r"\.mozilla\." rule made these invisible in
    # History while the client still got the page (silent under-recording).
    assert scope.in_scope(url) is True


# ------------------------------------------------- noise hosts MUST stay out
@pytest.mark.parametrize("url", [
    "https://telemetry.mozilla.org/submit",
    "https://aus5.mozilla.org/update/3/x",
    "https://data.mozilla.org/events",
    "https://crash-stats.mozilla.org/report",
    "https://crash-reports.mozilla.org/submit",
    "https://snippets.mozilla.com/all",
    "https://ats.mozilla.org/1",
    "https://firefox.settings.services.mozilla.com/v1/buckets",
    "https://location.services.mozilla.com/v1/country",
    "https://contile.services.mozilla.com/v1/tiles",
    "https://content-signature-2.cdn.mozilla.net/chains",
])
def test_mozilla_infrastructure_noise_stays_excluded(url):
    assert scope.in_scope(url) is False


def test_other_default_noise_unchanged():
    assert scope.in_scope("https://fonts.googleapis.com/css") is False
    assert scope.in_scope("https://www.gstatic.com/x") is False
    assert scope.in_scope("https://safebrowsing.example/lookup") is False
    assert scope.in_scope("https://www.google-analytics.com/collect") is False
    assert scope.in_scope("https://incoming.telemetry.mozilla.org/x") is False
    assert scope.in_scope("https://ctldl.windowsupdate.com/x") is False


def test_empty_rules_wildcard_still_true():
    # Day-one usability: no include rules = everything not excluded is scoped.
    assert scope.in_scope("https://example.com/") is True
    assert scope.in_scope("https://github.com/") is True
