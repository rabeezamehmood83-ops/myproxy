"""
Safe by construction — the target lock.

Every automation surface that can send traffic (re-verification now, the
exported pytest bundle, the standalone verifier) is built around an
EXPLICIT allowlist of hosts instead of a free-form URL. Requests outside
the lock are refused before a socket opens — a typo in a config, a stale
export or a hallucinating agent cannot turn your verifier into an
off-target scanner.

Two layers, both enforced:
  * hard lock: the exact host set a finding/export was born from;
  * scope lock: the tool's own scope rules at run time.
"""
from urllib.parse import urlsplit

from . import scope


class SafeViolation(ValueError):
    """Raised when a request would leave the locked target set."""


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def guard(url: str, allowed_hosts: set[str]):
    """Refuse out-of-lock requests BEFORE any traffic happens."""
    h = host_of(url)
    if not h:
        raise SafeViolation(f"no hostname in url: {url!r}")
    locked = {x.lower() for x in allowed_hosts if x}
    if h not in locked:
        raise SafeViolation(
            f"target lock: {h} is not in the allowed set "
            f"({', '.join(sorted(locked)) or 'empty'}) — refusing to send")


def in_scope_url(url: str) -> bool:
    return scope.in_scope(url)


def hosts_from_scope(include_patterns: list[str] | None = None) -> set[str]:
    """Best-effort literal hosts out of the scope include rules.

    Regexes that are plain escaped hostnames (what "add to scope" produces)
    resolve exactly; anything fancier contributes nothing — the hard lock
    always comes from recorded findings, never from parsing guesses.
    """
    import re
    out: set[str] = set()
    rules = include_patterns
    if rules is None:
        rules = [p.pattern for p in scope.RULES["include"]]
    for p in rules or []:
        m = re.fullmatch(r"\^\(\.\*\\\.\)\?([a-z0-9.\\-]+)\$", p, re.I)
        if m:
            out.add(m.group(1).replace("\\", "").lower())
    return out
