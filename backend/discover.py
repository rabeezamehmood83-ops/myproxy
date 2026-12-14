"""
Passive API-endpoint discovery.

Reads JS/JSON responses that already passed through the proxy and extracts
API endpoint paths — the kind of recon that normally needs an extension
(LinkFinder / JS Parser). Zero extra requests are sent; everything comes
from traffic you already captured.
"""
import re

# /api/... style paths, fetch/axios URLs, and quoted absolute-ish paths
PATTERNS = [
    re.compile(r'["\'`](/(?:api|v[0-9]|rest|graphql|gql|service)[A-Za-z0-9_\-./{}%?=&]*)["\'`]'),
    re.compile(r'(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?)\(\s*["\'`]([^"\'`\s]{2,200})["\'`]'),
    re.compile(r'["\']((?:/[A-Za-z0-9_\-]+){2,}/?)(?:\?[^"\']*)?["\']'),
]
_NOISE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|css|js|woff2?|ico|map)$|/\*|//", re.I)
_TEMPLATE = re.compile(r"\{[^{}]*\}")


def extract_endpoints(text: str) -> set[str]:
    """Return a set of plausible endpoint paths found in JS/JSON text."""
    if not text or len(text) > 5_000_000:
        return set()
    found = set()
    for rx in PATTERNS:
        for m in rx.finditer(text):
            ep = m.group(1)
            if not ep or len(ep) < 3 or _NOISE.search(ep):
                continue
            if ep.count("//") > 2:      # protocol-relative or comment debris
                continue
            found.add(ep)
    # normalise template params to a single form: /user/{id}
    return {_TEMPLATE.sub("{param}", e) for e in found} if found else set()
