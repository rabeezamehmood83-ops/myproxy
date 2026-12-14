"""
Webhooks — findings leave the console the moment they land.

Every issue that enters the shared Issues table — passive scan, active
scan, Nuclei templates, IDOR probes, OOB auto-issues — fires ONE event
(db.add_issue_listener). This module listens and pushes a formatted
message to Slack, Discord, or any generic HTTP endpoint:

  * Slack:      POST {"text": "..."}            (incoming webhook)
  * Discord:    POST {"content": "..."}         (webhook URL)
  * generic:    POST {"text", "issues", "host"} (n8n / Zapier / your SIEM)

Dispatch is fire-and-forget in a daemon thread: a dead webhook can never
slow a scan or break a save. Severity filtering (min_severity) keeps
channels quiet until it matters. Config persists in `settings` so it
survives restarts, and the Issues view gets a Test button that sends a
real message so setup is verified in one click.
"""
import json
import logging
import threading

import httpx

from . import db

log = logging.getLogger("myproxy.hooks")

_KEY = "webhooks"
_SEV_ORDER = {"info": 3, "low": 2, "medium": 1, "high": 0}
_KINDS = ("slack", "discord", "generic")

_DEFAULTS = {"enabled": False, "url": "", "kind": "slack",
             "min_severity": "High"}

_last = {"ok": None, "status": None, "error": None, "when": 0.0}


def config() -> dict:
    try:
        stored = json.loads(db.get_setting(_KEY, "") or "{}")
    except ValueError:
        stored = {}
    cfg = {**_DEFAULTS, **stored}
    if cfg.get("kind") not in _KINDS:
        cfg["kind"] = "slack"
    if str(cfg.get("min_severity", "")).lower() not in _SEV_ORDER:
        cfg["min_severity"] = "High"
    return cfg


def set_config(enabled: bool | None = None, url: str | None = None,
               kind: str | None = None, min_severity: str | None = None) -> dict:
    cfg = config()
    if enabled is not None:
        cfg["enabled"] = bool(enabled)
    if url is not None:
        url = str(url).strip()
        if url and not url.lower().startswith(("http://", "https://")):
            raise ValueError("webhook URL must start with http:// or https://")
        cfg["url"] = url
    if kind is not None:
        if kind not in _KINDS:
            raise ValueError(f"kind must be one of {_KINDS}")
        cfg["kind"] = kind
    if min_severity is not None:
        if str(min_severity).lower() not in _SEV_ORDER:
            raise ValueError("min_severity must be High|Medium|Low|Info")
        cfg["min_severity"] = str(min_severity)
    db.set_setting(_KEY, json.dumps(cfg))
    return cfg


def _severity_at_least(sev: str, floor: str) -> bool:
    return _SEV_ORDER.get((sev or "info").lower(), 9) <=\
        _SEV_ORDER.get((floor or "info").lower(), 0)


def _message(issues: list, host: str = "") -> str:
    """Human text shared by every sink."""
    counts = {}
    for i in issues:
        counts[i.get("severity", "?")] = counts.get(i.get("severity", "?"), 0) + 1
    sev = " · ".join(f"{s}×{n}" for s, n in
                     sorted(counts.items(),
                            key=lambda kv: _SEV_ORDER.get(
                                kv[0].lower(), 9)))
    titles = []
    for i in issues[:6]:
        titles.append(f"• [{i.get('severity', '?')}] {i.get('title', '?')}")
    more = ("" if len(issues) <= 6
            else f"\n• … and {len(issues) - 6} more")
    return (f"myproxy — {len(issues)} finding(s) "
            f"{'on ' + host if host else ''} ({sev})\n"
            + "\n".join(titles) + more)


def _payload(kind: str, text: str, issues: list, host: str) -> dict:
    if kind == "discord":
        return {"content": text}
    if kind == "slack":
        return {"text": text}
    return {"text": text, "issues": issues[:20],
            "host": host, "tool": "myproxy"}


def _deliver(url: str, kind: str, issues: list, host: str):
    """Runs in a daemon thread — never raises."""
    global _last
    import time as _t
    try:
        text = _message(issues, host)
        body = _payload(kind, text, issues, host)
        r = httpx.post(url, json=body, timeout=8.0, follow_redirects=False)
        _last = {"ok": r.status_code < 400, "status": r.status_code,
                 "error": None, "when": _t.time()}
        log.info("webhook %s → %s (%s)", kind, url, r.status_code)
    except Exception as e:
        _last = {"ok": False, "status": None, "error": str(e)[:160],
                 "when": _t.time()}
        log.warning("webhook failed: %s", e)


def notify(history_id: int, issues: list):
    """db issue-listener entry point. Filters + dispatches async."""
    cfg = config()
    if not cfg.get("enabled") or not cfg.get("url"):
        return
    sel = [i for i in issues
           if _severity_at_least(str(i.get("severity", "Info")),
                                 cfg.get("min_severity", "High"))]
    if not sel:
        return
    host = ""
    if history_id:
        try:
            row = db.connect().execute(
                "SELECT host FROM history WHERE id = ?",
                (history_id,)).fetchone()
            host = (row and row["host"]) or ""
        except Exception:
            pass
    threading.Thread(target=_deliver, daemon=True,
                     args=(cfg["url"], cfg["kind"], sel, host)).start()


def install():
    """Register the listener (idempotent). Call once at startup."""
    db.add_issue_listener(notify)


async def test_send() -> dict:
    """Send a synthetic finding so the user can verify the wiring."""
    cfg = config()
    if not cfg.get("url"):
        return {"ok": False, "error": "no webhook URL configured"}
    issues = [{"severity": "Info",
               "title": "myproxy webhook test",
               "detail": "If you can read this, findings will arrive here."}]
    try:
        text = _message(issues, "test.local")
        body = _payload(cfg["kind"], text, issues, "test.local")
        r = await httpx.AsyncClient(verify=False, timeout=8.0,
                                    follow_redirects=False).post(
            cfg["url"], json=body)
        ok = r.status_code < 400
        _last = {"ok": ok, "status": r.status_code, "error": None,
                 "when": __import__("time").time()}
        return {"ok": ok, "status": r.status_code,
                "error": None if ok else f"HTTP {r.status_code}"}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


def last_result() -> dict:
    """The most recent fire-and-forget dispatch (for the UI's status dot)."""
    return dict(_last)
