"""
Drop-in checks — extensibility without Jython pain.

Burp's extension story means installing Jython and learning its API. Ours is a
folder: drop a .py file into `checks/` and myproxy picks it up — for passive
scanning, active probing, or both. No restart needed (the console has a
Reload button); a broken file is skipped with the error shown in the UI.

A check file defines plain functions:

    TITLE = "My XSS echo check"          # optional metadata

    def check(req_headers, req_body, resp_headers, resp_body, status, url):
        # passive: called for every in-scope response; return a dict (a
        # finding) or None / a list of dicts. Signature is kwargs-tolerant:
        # declare only the parameters you need.
        if "<script>alert" in resp_body.lower():
            return {"severity": "High", "title": TITLE,
                    "detail": "reflected marker found"}
        return None

    async def probe(raw, scheme, send):
        # active: called once per scanned request. `send(method, url,
        # headers, body)` performs an HTTP request and returns an object
        # with .status_code, .headers, .text. Return a finding dict or None.
        r = await send("GET", scheme + "://example.com/", {}, "")
        if r.status_code == 200:
            return {"severity": "Info", "title": "reach"}
        return None

Loading happens in an importlib sandbox-ish namespace: the file runs like any
Python import — only drop checks you have read and trust.
"""
import asyncio
import importlib.util
import inspect
import logging
import os

log = logging.getLogger("myproxy.checks")

CHECKS_DIR = os.environ.get(
    "MYPROXY_CHECKS_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "checks"))

_state = {
    "loaded": [],     # [{name, file, has_check, has_probe, title, error}]
    "passive": [],    # callables
    "active": [],     # async callables
    "errors": [],     # [name]
}


def _param_names(fn) -> set:
    try:
        return set(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        return set()


def load(directory: str | None = None) -> dict:
    """(Re)load every *.py check from the checks folder. Never raises."""
    d = directory or CHECKS_DIR
    _state["loaded"], _state["passive"], _state["active"], _state["errors"] =\
        [], [], [], []
    if not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
        return summary()
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        path = os.path.join(d, fn)
        name = fn[:-3]
        entry = {"name": name, "file": path, "has_check": False,
                 "has_probe": False, "title": "", "error": ""}
        try:
            spec = importlib.util.spec_from_file_location(
                f"myproxy_checks_{name}", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)           # user code — guard it
            chk = getattr(mod, "check", None)
            prb = getattr(mod, "probe", None)
            if chk is None and prb is None:
                entry["error"] = "no check() and no probe() defined"
                _state["errors"].append(name)
            else:
                if callable(chk):
                    _state["passive"].append(chk)
                    entry["has_check"] = True
                if callable(prb) and inspect.iscoroutinefunction(prb):
                    _state["active"].append(prb)
                    entry["has_probe"] = True
                entry["title"] = str(getattr(mod, "TITLE", "") or name)
        except Exception as e:                     # a broken check must not
            entry["error"] = f"{type(e).__name__}: {e}"[:200]   # kill the proxy
            _state["errors"].append(name)
            log.warning("check %s failed to load: %s", name, e)
        _state["loaded"].append(entry)
    log.info("checks loaded: %d passive, %d active, %d errors",
             len(_state["passive"]), len(_state["active"]),
             len(_state["errors"]))
    return summary()


def summary() -> dict:
    return {"dir": CHECKS_DIR, "checks": _state["loaded"],
            "passive": len(_state["passive"]),
            "active": len(_state["active"]),
            "errors": list(_state["errors"])}


# ------------------------------------------------------------------ passive
def run_passive(url: str, status: int, req_headers: str, req_body: str,
                resp_headers, resp_body: str) -> list:
    """Run every loaded passive check against one response; return findings."""
    out: list = []
    if not _state["passive"] or not resp_body and status == 0:
        return out
    for fn in list(_state["passive"]):
        try:
            kwargs = {}
            params = _param_names(fn)
            avail = {"url": url, "status": status, "req_headers": req_headers,
                     "req_body": req_body, "resp_headers": resp_headers,
                     "resp_body": resp_body}
            for p in params & set(avail):
                kwargs[p] = avail[p]
            r = fn(**kwargs)
            for item in (r if isinstance(r, list) else ([r] if r else [])):
                if isinstance(item, dict) and item.get("title"):
                    out.append({
                        "severity": str(item.get("severity", "Info")).title(),
                        "title": str(item["title"])[:200],
                        "detail": str(item.get("detail", ""))[:800]})
        except Exception as e:                     # user code — contain it
            log.warning("passive check %s error: %s", getattr(fn, "__name__",
                                                              "?"), e)
    return out


# ------------------------------------------------------------------- active
async def run_active_probes(raw: str, scheme: str, send) -> list:
    """Run every loaded active probe against one request template.

    `send(method, url, headers, body)` -> response-like with status_code,
    headers, text; it is the caller's httpx wrapper (shared client + limits).
    """
    out: list = []
    for fn in list(_state["active"]):
        try:
            r = fn(raw, scheme, send)
            if inspect.isawaitable(r):
                r = await asyncio.wait_for(r, timeout=60)
            for item in (r if isinstance(r, list) else ([r] if r else [])):
                if isinstance(item, dict) and item.get("title"):
                    out.append({
                        "probe": "custom:" + getattr(fn, "__name__", "check"),
                        "severity": str(item.get("severity", "Info")).title(),
                        "title": str(item["title"])[:200],
                        "detail": str(item.get("detail", ""))[:800]})
        except Exception as e:
            log.warning("active probe %s error: %s", getattr(fn, "__name__",
                                                             "?"), e)
    return out
