"""
Target scope — decides which traffic is recorded and which hosts the
tools (Repeater, Intruder) are allowed to touch.

: rules are validated (bad regex → ScopeError, surfaced as HTTP 400),
persisted in the `settings` table, and survive restarts.
"""
import json
import os
import re
from concurrent.futures import ProcessPoolExecutor
import multiprocessing
from urllib.parse import urlsplit

from . import db

RULES = {"include": [], "exclude": []}


class ScopeError(ValueError):
    """Raised when a user-supplied regex fails to compile."""


_MAX_PATTERN = 300
# red-team a pathological include rule froze the WHOLE tool —
# in_scope() runs on every proxied request on the shared event loop, and
# re.search(r"(a+)+$", 28×'a') took 32.5 SECONDS in the live lab. The classic
# catastrophic shapes (nested quantifiers, alternation-in-a-quantified-group)
# are refused at set time, with the reason spelled out.
_CATASTROPHIC = (
    re.compile(r"\([^()]+\)[*+]"),        # (x+)*  (x+)+  (?:x*)+
    re.compile(r"\([^()]+\|[^()]+\)[*+]"),  # (a|aa)+
)

# the shape lint above is a BLACKLIST, and
#  walked straight past it. `(.*)(.*)(.*)(.*)(.*)(.*)(.*)x$` contains
# no nested quantifier — the groups are not quantified — yet a 50-character
# junk hostname (a perfectly ordinary DNS shape a malicious tested page can
# drive through the proxy at will) froze the tool ≥40 s PER REQUEST; 40
# characters alone cost 10.4 s (measured, exponential). Correction: stop guessing
# shapes and MEASURE every candidate rule against an adversarial corpus in
# a worker process with a hard timeout. Whatever the shape, a rule that
# takes too long on adversarial input never reaches the live RULES.
_POOL = None


# probe ladder sizes — see _stress_probe. Hosts ~50 chars are the live
# freeze zone (: ≥40 s per request); the ladder never goes near it.
_SCOPE_TIMEOUT_S = float(os.environ.get("MYPROXY_SCOPE_TEST_TIMEOUT", "1.0"))


def _stress_probe(pattern: str) -> float:
    """Runs in a worker process. Ladder of SHORT adversarial hosts with an
    early abort — the point is to never compute the catastrophic sizes: a
    20-char probe that is slow, or explodes >8x between steps, marks the
    pattern as catastrophic and refuses it before any expensive search."""
    import time as _t
    p = re.compile(pattern, re.I)
    prev = 0.0
    for n in (10, 20):
        host = "a" * n + ".com"
        t0 = _t.perf_counter()
        p.search(host)
        dt = _t.perf_counter() - t0
        if dt > _SCOPE_TIMEOUT_S or (prev and dt > max(prev * 8, 0.02)):
            raise TimeoutError(
                f"scope regex backtracks catastrophically "
                f"({dt:.3f}s at a {n}-char host) — it would freeze the "
                f"proxy on attacker-chosen hostnames")
        prev = dt
    # failing-anchor probe on a short input (bounded work, classic trap)
    t0 = _t.perf_counter()
    p.search("b" * 30)
    dt = _t.perf_counter() - t0
    if dt > _SCOPE_TIMEOUT_S:
        raise TimeoutError(
            f"scope regex took {dt:.3f}s on a failing input — "
            "catastrophic backtracking")
    return prev


def _stress_test(pattern: str) -> float:
    """Run _stress_probe in a worker process with a hard timeout so a
    pathological pattern can't freeze the API that is judging it.
    Falls back to short-probe inline timing if the pool can't start."""
    global _POOL
    try:
        if _POOL is None:
            ctx = multiprocessing.get_context("spawn")
            _POOL = ProcessPoolExecutor(max_workers=1, mp_context=ctx)
        fut = _POOL.submit(_stress_probe, pattern)
        try:
            return fut.result(timeout=_SCOPE_TIMEOUT_S + 5)
        except TimeoutError as e:
            raise ScopeError(str(e)) from None
        except Exception as e:
            raise ScopeError(
                f"scope regex {pattern!r} is too dangerous to allow: {e}")\
                from None
    except ScopeError:
        raise
    except Exception:
        # no worker pool (restricted environment / locked-down host): degrade
        # to the SAME ladder inline, NOT a weaker absolute-only check.
        #
        # R5 (2026-11-19): the old fallback measured only two constant sizes
        # ("a"*20 and "b"*40) and allowed anything under _SCOPE_TIMEOUT_S.
        # `(.*a){20}$` costs ~0.28s at 20 chars (under 1.0s) so it sailed
        # through — then explodes to minutes at 30+ char hostnames (measured:
        # 2.9s@24, >5s@26). Because in_scope() runs on every proxied request,
        # an attacker-chosen hostname would freeze the proxy — the exact R3/R4
        # class this gate exists to stop, reintroduced on the fallback path.
        # _stress_probe uses only SHORT hosts (≤20 chars) with an explosion-
        # ratio early-abort, so it is itself bounded (<1s) even for a
        # catastrophic pattern and is safe to run inline.
        try:
            return _stress_probe(pattern)
        except TimeoutError as e:
            raise ScopeError(str(e)) from None


DEFAULT_EXCLUDES = [
    #  ( field finding F5): the old broad r"\.mozilla\." noise rule
    # ALSO matched www.mozilla.org (and developer.mozilla.org) — the main
    # browsable site was silently never recorded: proxied fine, decrypted
    # fine, but History never saw it. Measured live in  (4 fetches,
    # 0 history rows, hook-level debug proved the scope gate returned early).
    # Browser noise lives on SUBdomains only; every pattern below is
    # anchored so the main sites can never match.
    r"^(?:aus5|telemetry|data|crash-stats|crash-reports|snippets|ats)\."
    r"mozilla\.(?:org|com)$",
    r"\.services\.mozilla\.(?:com|org)$",
    r"\.cdn\.mozilla\.(?:net|org)$",
    r"\.googleapis\.com$",
    r"\.gstatic\.com$",
    r"safebrowsing\.",
    r"\.google-analytics\.com$",
    r"incoming\.telemetry\.",
    r"\.windowsupdate\.com$",
]


def _compile(rules: list[str]) -> list:
    out = []
    for p in rules:
        if len(p) > _MAX_PATTERN:
            raise ScopeError(
                f"scope regex too long ({len(p)} > {_MAX_PATTERN} chars) — "
                "scope rules run against EVERY proxied request")
        for pat in _CATASTROPHIC:
            if pat.search(p):
                raise ScopeError(
                    f"scope regex {p!r} contains a nested quantifier that can "
                    "freeze the tool (catastrophic backtracking — 32 s per "
                    "request in the lab). Rewrite it without (x+)+ shapes.")
        try:
            compiled = re.compile(p, re.I)
        except re.error as e:
            raise ScopeError(f"Invalid regex {p!r}: {e}") from e
        # measured gate — catches every shape the lint cannot
        # name (sequential greedy stars, bounded-quantifier nesting, …).
        try:
            _stress_test(p)
        except ScopeError:
            raise
        out.append(compiled)
    return out


def set_rules(include, exclude, use_defaults=True, persist=True):
    """Replace the include/exclude lists (lists of regex strings)."""
    ex = list(exclude) + (DEFAULT_EXCLUDES if use_defaults else [])
    RULES["include"] = _compile(include)
    RULES["exclude"] = _compile(ex)
    if persist:
        db.set_setting("scope", json.dumps(
            {"include": list(include), "exclude": list(exclude)}))


def load_persisted():
    """Restore scope rules saved in a previous run (before defaults are applied)."""
    raw = db.get_setting("scope")
    if raw:
        try:
            data = json.loads(raw)
            set_rules(data.get("include", []), data.get("exclude", []),
                      use_defaults=True, persist=False)
            return
        except (json.JSONDecodeError, ScopeError):
            pass
    set_rules([], [])


def in_scope(url: str) -> bool:
    """
    Return True if `url`'s host is in scope.

    Exclude wins over include. With no include rules, everything that is
    not explicitly excluded is in scope (so the proxy is useful on day one).
    """
    host = urlsplit(url).hostname or ""
    if any(p.search(host) for p in RULES["exclude"]):
        return False
    if not RULES["include"]:
        return True
    return any(p.search(host) for p in RULES["include"])


def current_rules() -> dict:
    return {
        "include": [p.pattern for p in RULES["include"]],
        "exclude": [p.pattern for p in RULES["exclude"]],
    }


def add_host(host: str, exclude: bool = False) -> dict:
    r"""One-click 'add to scope' from a history row.

    Escapes the host into a safe regex `^(.*\.)?host$` so dots in names are
    never treated as wildcards, appends it to include (or exclude) and
    persists. Returns the updated rule lists.

    A port in `host` ("127.0.0.1:5077") is stripped before matching: rules
    are matched against urlsplit().hostname, which never carries a port.
    (Field-test bug: the port made the rule unmatchable, so "add to scope"
    silently blocked every scan/intruder/race/nuclei run afterwards.)
    """
    host = (host or "").strip().lower()
    if not host or "/" in host or " " in host:
        raise ScopeError(f"not a valid host: {host!r}")
    if ":" in host and host.count(":") == 1:      # host:port (not IPv6)
        host = host.split(":", 1)[0]
    if not host:
        raise ScopeError("not a valid host: empty after port strip")
    pattern = rf"^(.*\.)?{re.escape(host)}$"
    rules = current_rules()
    # current_rules() includes the default browser-noise excludes; strip them
    # back out so they are applied at runtime (use_defaults=True) but never
    # copied into the user's persisted config.
    user_excludes = [p for p in rules["exclude"] if p not in DEFAULT_EXCLUDES]
    if exclude:
        if pattern not in user_excludes:
            user_excludes.append(pattern)
    elif pattern not in rules["include"]:
        rules["include"] = rules["include"] + [pattern]
    set_rules(rules["include"], user_excludes, use_defaults=True)
    return current_rules()
