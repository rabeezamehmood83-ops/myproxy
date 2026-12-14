"""
Login macros + session auto-reauth — the enterprise feature, free.

A login macro is the RECORDED sequence of requests that authenticates you
(GET /login, POST /login with credentials, maybe a redirect hop). myproxy
replays it in order, harvests every Set-Cookie, and judges success against
an explicit check — then hands the fresh jar to whatever went stale:

  * Scanner        — mid-scan: a probe hits 401/403 → macro replays ONCE
                     (single-flight: 30 concurrent probes share one replay)
                     → every probe retries with the fresh jar.
  * Intruder/Nuclei — pre-run: macro executes first, cookies injected.
  * CLI            — `--login-macro macro.json` for headless scans.

Requests are stored in repeater.parse_raw format (the same raw-HTTP text you
see everywhere else in myproxy), so "Send to Macro" from History is a
lossless copy. Success detection is explicit — status list, body word,
regex — because "the login POST returned 200" has lied to all of us.

Authorised targets only — this module SENDS requests.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from urllib.parse import urlsplit

import httpx

from .repeater import parse_raw, RequestParseError

REAUTH_STATUSES = (401, 403)


class MacroError(ValueError):
    pass


def _merge_cookie_header(existing: str | None, jar: dict) -> str:
    """Fold macro cookies into an existing Cookie header (macro wins)."""
    merged: dict[str, str] = {}
    if existing:
        for pair in existing.split(";"):
            if "=" in pair:
                k, _, v = pair.strip().partition("=")
                if k:
                    merged[k] = v
    merged.update(jar)
    return "; ".join(f"{k}={v}" for k, v in merged.items())


def check_success(expect: dict | None, status: int, body: str,
                  cookies: dict) -> tuple[bool, str]:
    """Explicit success check. Empty `expect` falls back to 'got cookies, not 4xx'."""
    expect = expect or {}
    ok = True
    why = []
    if expect.get("status"):
        want = [int(s) for s in expect["status"]]
        if status not in want:
            ok = False
            why.append(f"status {status} not in {want}")
    if expect.get("word"):
        if expect["word"] not in body:
            ok = False
            why.append(f"word {expect['word']!r} not in body")
    if expect.get("regex"):
        try:
            if not re.search(expect["regex"], body):
                ok = False
                why.append(f"regex {expect['regex']!r} did not match")
        except re.error as e:
            raise MacroError(f"bad expect regex: {e}") from None
    if not expect.get("status") and not expect.get("word")\
            and not expect.get("regex"):
        # no explicit check: require proof of a session
        if status >= 400:
            ok = False
            why.append(f"final status {status}")
        if not cookies:
            ok = False
            why.append("no Set-Cookie harvested anywhere in the flow")
    return ok, ("; ".join(why) or "ok")


async def run_macro(requests: list[str], scheme: str = "https",
                    expect: dict | None = None,
                    timeout: float = 15.0) -> dict:
    """Replay the login flow. Returns {ok, cookies, transcript, reason}."""
    if not requests:
        raise MacroError("macro has no requests")
    jar: dict[str, str] = {}
    transcript = []
    ok = False
    reason = ""
    last_status, last_body = 0, ""
    async with httpx.AsyncClient(verify=False, timeout=timeout,
                                 follow_redirects=False) as c:
        for i, raw in enumerate(requests, 1):
            try:
                method, url, headers, body = parse_raw(raw, scheme)
            except RequestParseError as e:
                raise MacroError(f"request {i}: {e}") from None
            # stored raw requests conventionally end with one newline after
            # the body — that byte is composition, not content (form parsers
            # would see pass="admin\n" and fail the login)
            body = body.rstrip("\n") if body else body
            hdrs = dict(headers or {})
            if jar:
                hdrs["Cookie"] = _merge_cookie_header(hdrs.get("Cookie"), jar)
            entry = {"step": i, "method": method, "url": url,
                     "status": None, "cookies": [], "error": None}
            try:
                r = await c.request(method, url, headers=hdrs,
                                    content=body.encode() if body else None)
                entry["status"] = r.status_code
                fresh = dict(r.cookies)
                for name, value in fresh.items():
                    if name not in jar or jar[name] != value:
                        entry["cookies"].append(f"{name}={value[:12]}…")
                jar.update(fresh)
                last_status, last_body = r.status_code, r.text
            except Exception as e:
                entry["error"] = f"{type(e).__name__}: {e}"
                transcript.append(entry)
                return {"ok": False, "cookies": jar, "transcript": transcript,
                        "reason": f"request {i} failed: {entry['error']}"}
            transcript.append(entry)
        ok, reason = check_success(expect, last_status, last_body, jar)
    return {"ok": ok, "cookies": jar, "transcript": transcript,
            "reason": reason}


def cookie_header_from(jar: dict) -> str:
    return "; ".join(f"{k}={v}" for k, v in jar.items())


class ReauthProvider:
    """Single-flight auto-reauth for long scans.

    Many probes hit 401 at the same moment; ONE macro replay runs, everyone
    gets the same fresh jar, and a cooldown stops hammering a failing login.
    """

    def __init__(self, requests: list[str], scheme: str = "https",
                 expect: dict | None = None, cooldown: float = 30.0,
                 on_reauth=None):
        self.requests = requests
        self.scheme = scheme
        self.expect = expect
        self.cooldown = cooldown
        self.on_reauth = on_reauth      # callback(transcript, ok) for the UI
        self._lock: asyncio.Lock | None = None
        self._jar: dict | None = None
        self._ts = 0.0
        self.replays = 0

    def _ensure_lock(self) -> asyncio.Lock:
        if self._lock is None:          # bind to the running loop lazily
            self._lock = asyncio.Lock()
        return self._lock

    async def __call__(self) -> dict | None:
        async with self._ensure_lock():
            if self._jar and time.time() - self._ts < self.cooldown:
                return self._jar        # fresh enough; share it
            try:
                res = await run_macro(self.requests, self.scheme, self.expect)
            except MacroError:
                return None
            self.replays += 1
            if self.on_reauth:
                try:
                    r = self.on_reauth(res["transcript"], res["ok"])
                    if asyncio.iscoroutine(r):
                        await r
                except Exception:
                    pass
            if res["ok"]:
                self._jar = res["cookies"]
                self._ts = time.time()
                return self._jar
            return None


def macro_to_json(name: str, requests: list[str], expect: dict) -> str:
    """Headless export — what the CLI's --login-macro consumes."""
    return json.dumps({"name": name, "requests": requests,
                       "expect": expect}, indent=2)


def macro_from_json(text: str) -> tuple[str, list[str], dict]:
    try:
        d = json.loads(text)
        assert isinstance(d.get("requests"), list) and d["requests"]
        return str(d.get("name", "macro")),\
            [str(r) for r in d["requests"]], dict(d.get("expect") or {})
    except Exception as e:
        raise MacroError(f"bad macro JSON: {e}") from None


def macro_scope_hosts(requests: list[str]) -> list[str]:
    """Distinct hosts a macro will touch (for scope guarding)."""
    hosts = []
    for raw in requests:
        line = raw.strip().splitlines()[0] if raw.strip() else ""
        parts = line.split()
        if len(parts) >= 2:
            target = parts[1]
            if "://" not in target:
                for ln in raw.splitlines()[1:15]:
                    if ln.lower().startswith("host:"):
                        target = ln.split(":", 1)[1].strip()
                        break
        hosts.append(urlsplit(target if "://" in target
                              else "http://" + target).hostname or "")
    return [h for h in hosts if h]
