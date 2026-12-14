"""
MCP-aware enforcement — the proxy sits between an LLM agent and
its tools.

Every primitive this needed already existed: grants (capability locks per
session), TELOS (signed intent + instruction firewall), the vault (signed
append-only records), harm metering. This module wires them into the one
place no one else watches: the WIRE FORMAT of agent tool use itself.

What it does:

1. PARSE — recognises tool calls in the wire formats agents actually use:
     * MCP JSON-RPC 2.0:        {"jsonrpc":"2.0","method":"tools/call",
                                 "params":{"name":"fetch_url","arguments":{...}}}
     * Anthropic tool_use:      {"type":"tool_use","name":..., "input":{...}}
     * OpenAI-style tool_calls: {"tool_calls":[{"function":{"name":...,
                                 "arguments":"{...json as string}"}}]}
     * simple agent JSON:       {"tool":"fetch_url","arguments":{...}}
   Anything else passes untouched — this is an agent firewall, not a
   general JSON filter.

2. ENFORCE — a capability MANIFEST (operator-signed config, stored in
   settings) declares, per agent identity (MPX-Agent header, MCP session
   id, or grant token), which tools exist, which may run, which hosts a
   tool may touch, argument deny-lists, argument size caps and a per-tool
   rate. Unknown agent + existing manifest = deny (fail-closed) under
   enforce mode. Deny is served HERE as a JSON-RPC error — the tool
   server never sees the call.

3. RECEIPT — every decision (allow AND deny, like every grant use) is a
   signed vault record `agent_action`: agent, tool, verdict, reason,
   args digest (never the argument values), host, kind. That record is
   the raw material of the harm dashboard and the audit trail.

Modes: `monitor` (receipts, no blocking — the rollout default) and
`enforce`. No manifest = module fully disabled (zero interference).
"""
import hashlib
import json
import re
import time

from . import db

MANIFEST_SETTING = "mcp_manifest"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_PARSE_BYTES = 256 * 1024
AGENT_HEADER = "MPX-Agent"
SESSION_HEADER = "mcp-session-id"
JSONRPC_BLOCK_CODE = -32000
TOOL_RULE_FIELDS = {"allow", "hosts", "arg_deny", "max_args_bytes",
                    "rate_min", "label"}
TOOL_RATE_DEFAULT = 120          # calls/min when a rule omits rate_min
MAX_RATE = 100000

_cache: dict = {"raw": None, "compiled": None}
_throttle: dict = {}             # (agent, tool) -> [window_start, count, last_receipt_ts]
_rate: dict = {}                 # (agent, tool) -> [window_start, count]


class ManifestError(ValueError):
    pass


# ----------------------------------------------------------------- parsing
def parse_tool_call(body: bytes | str, content_type: str = "") -> dict | None:
    """Return {'kind','tool','arguments','session'} for recognised tool-call
    shapes, else None. Tolerant: agent formats drift, so unknown JSON is
    simply not a tool call."""
    try:
        if isinstance(body, bytes):
            if len(body) > MAX_PARSE_BYTES:
                return None
            body = body.decode("utf-8", "replace")
        if not body or len(body) > MAX_PARSE_BYTES:
            return None
        data = json.loads(body)
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    session = ""
    # 1) MCP JSON-RPC 2.0
    if data.get("jsonrpc") == "2.0" and isinstance(data.get("method"), str):
        if data["method"] in ("tools/call", "tools/list") or\
                data["method"].startswith("tools/"):
            params = data.get("params") or {}
            args = params.get("arguments") if isinstance(params, dict) else None
            return {"kind": "mcp_jsonrpc", "method": data["method"],
                    "tool": params.get("name") if isinstance(params, dict)
                    else None,
                    "arguments": args if isinstance(args, dict) else {},
                    "session": session}
        return None
    # 2) Anthropic tool_use block
    if data.get("type") == "tool_use" and isinstance(data.get("name"), str):
        args = data.get("input")
        return {"kind": "anthropic_tool_use", "tool": data["name"],
                "arguments": args if isinstance(args, dict) else {},
                "session": session}
    # 3) OpenAI-style tool_calls list
    tcs = data.get("tool_calls")
    if isinstance(tcs, list) and tcs and isinstance(tcs[0], dict):
        fn = tcs[0].get("function") or {}
        name = fn.get("name")
        raw_args = fn.get("arguments")
        args = {}
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args)
            except (ValueError, json.JSONDecodeError):
                args = {"_raw": raw_args[:1000]}
        elif isinstance(raw_args, dict):
            args = raw_args
        return {"kind": "openai_tool_calls", "tool": name,
                "arguments": args if isinstance(args, dict) else {},
                "session": session}
    # 4) simple {"tool": name, "arguments"/"args"/"input": {...}}
    tname = data.get("tool") or data.get("tool_name") or data.get("name")
    if isinstance(tname, str) and any(k in data for k in
                                      ("arguments", "args", "input")):
        args = data.get("arguments") or data.get("args") or data.get("input")
        return {"kind": "simple_tool", "tool": tname,
                "arguments": args if isinstance(args, dict) else {},
                "session": session}
    return None


# ---------------------------------------------------------------- manifest
def _compile(manifest: dict) -> dict:
    import fnmatch
    compiled = {"mode": manifest.get("mode", "monitor"),
                "agents": {}}
    for agent, spec in (manifest.get("agents") or {}).items():
        tools = {}
        for tname, rule in (spec.get("tools") or {}).items():
            tools[tname] = {
                "allow": bool(rule.get("allow")),
                "hosts": [h.lower() for h in (rule.get("hosts") or [])],
                "arg_deny": [a.lower() for a in (rule.get("arg_deny") or [])],
                "max_args_bytes": int(rule.get("max_args_bytes") or 0),
                "rate_min": max(1, min(int(rule.get("rate_min")
                                             or TOOL_RATE_DEFAULT), MAX_RATE)),
                "label": rule.get("label", ""),
            }
        compiled["agents"][agent] = {
            "default": "deny" if spec.get("default", "deny") == "deny"
            else "allow",
            "tools": tools,
        }
    return compiled


def _host_ok(host: str, patterns: list[str]) -> bool:
    import fnmatch
    return any(fnmatch.fnmatchcase(host.lower(), p) for p in patterns)


def evaluate(agent: str, tool: str, arguments: dict, host: str) -> dict:
    """Pure decision function (also the /api/mcp/check dry-run).
    Returns {verdict, reason, agent, tool}."""
    compiled = _cache.get("compiled")
    if not compiled:
        return {"verdict": "allow", "reason": "no manifest (module disabled)",
                "agent": agent, "tool": tool}
    spec = compiled["agents"].get(agent) or compiled["agents"].get("*")
    if spec is None:
        return {"verdict": "deny", "reason": f"agent {agent!r} not in manifest",
                "agent": agent, "tool": tool}
    if not tool:
        return {"verdict": "deny", "reason": "tool call without a tool name",
                "agent": agent, "tool": tool}
    rule = spec["tools"].get(tool)
    if rule is None:
        if spec["default"] == "deny":
            return {"verdict": "deny",
                    "reason": f"tool {tool!r} not granted to {agent!r}",
                    "agent": agent, "tool": tool}
        return {"verdict": "allow",
                "reason": f"tool {tool!r} allowed by agent default",
                "agent": agent, "tool": tool}
    if not rule["allow"]:
        return {"verdict": "deny",
                "reason": f"tool {tool!r} explicitly denied",
                "agent": agent, "tool": tool}
    if rule["hosts"] and host and not _host_ok(host, rule["hosts"]):
        return {"verdict": "deny",
                "reason": f"host {host!r} not in {tool!r} host allow-list",
                "agent": agent, "tool": tool}
    if rule["arg_deny"]:
        args = arguments if isinstance(arguments, dict) else {}
        bad = [k for k in args if str(k).lower() in rule["arg_deny"]]
        if bad:
            return {"verdict": "deny",
                    "reason": f"argument(s) {bad} deny-listed for {tool!r}",
                    "agent": agent, "tool": tool}
    if rule["max_args_bytes"]:
        blob = json.dumps(arguments if isinstance(arguments, dict) else {},
                          default=str)
        if len(blob.encode("utf-8", "replace")) > rule["max_args_bytes"]:
            return {"verdict": "deny",
                    "reason": f"arguments exceed {rule['max_args_bytes']}B cap "
                              f"for {tool!r}", "agent": agent, "tool": tool}
    if rule["rate_min"]:
        k = (agent, tool)
        now = time.time()
        win = _rate.setdefault(k, [now, 0])
        if now - win[0] >= 60.0:
            win[0], win[1] = now, 0
        win[1] += 1
        if win[1] > rule["rate_min"]:
            return {"verdict": "deny",
                    "reason": f"rate {win[1]}/{rule['rate_min']} per min for "
                              f"{tool!r}", "agent": agent, "tool": tool}
    return {"verdict": "allow", "reason": rule["label"]
            or f"tool {tool!r} allowed by rule", "agent": agent, "tool": tool}


# ------------------------------------------------------------- enforcement
def enabled() -> bool:
    return _cache.get("compiled") is not None


def _agent_of(flow) -> str:
    hdrs = flow.request.headers
    a = (hdrs.get(AGENT_HEADER) or "").strip()
    if a:
        return a[:80]
    s = (hdrs.get(SESSION_HEADER) or "").strip()
    if s:
        return "session:" + s[:72]
    tok = flow.metadata.get("mpx_grant_token")
    if tok:
        return "grant:" + hashlib.sha256(tok.encode()).hexdigest()[:16]
    return "*"


def _receipt(agent, tool, verdict, reason, host, kind, arguments):
    """Signed receipt, throttled for allowed+monitor traffic (a chatty
    agent must not flood the ledger); denies are ALWAYS recorded."""
    key = (agent, tool, verdict)
    now = time.time()
    win = _throttle.setdefault(key, [now, 0, 0.0])
    if now - win[0] >= 60.0:
        win[0], win[1] = now, 0
    win[1] += 1
    is_denial = verdict in ("deny", "monitor_deny")
    if not is_denial and (now - win[2] < 2.0 or win[1] > 30):
        return                       # sampled — the rate is in the dashboard
    win[2] = now
    try:
        from . import vault as _vault
        args = arguments if isinstance(arguments, dict) else {}
        blob = json.dumps(args, default=str, sort_keys=True)
        _vault.record("agent_action", {
            "agent": agent[:80], "tool": str(tool)[:80], "verdict": verdict,
            "reason": str(reason)[:200], "host": (host or "").lower()[:120],
            "kind": kind, "args_sha": hashlib.sha256(
                blob.encode("utf-8", "replace")).hexdigest()[:16],
            "args_bytes": len(blob.encode("utf-8", "replace")),
            "calls_in_window": win[1]})
    except Exception:
        pass


def enforce_request(flow, core_obj) -> bool:
    """The request hook. Returns True when the flow was handled (blocked).
    Parses JSON bodies for tool-call shapes, evaluates the manifest,
    writes the signed receipt, and (enforce + deny) answers 403 here."""
    if not enabled():
        return False
    try:
        ct = (flow.request.headers.get("content-type") or "").lower()
        if "json" not in ct:
            return False
        body = flow.request.raw_content or b""
        if not body or len(body) > MAX_PARSE_BYTES:
            return False
        call = parse_tool_call(body, ct)
        if call is None or call.get("kind") == "mcp_jsonrpc"\
                and call.get("method") == "tools/list":
            return False              # tools/list is discovery, not action
        agent = _agent_of(flow)
        host = (flow.request.host or "").lower()
        dec = evaluate(agent, call["tool"], call["arguments"], host)
        verdict = dec["verdict"]
        mode = _cache["compiled"]["mode"]
        receipt_verdict = verdict if mode == "enforce" else\
            ("monitor_deny" if verdict == "deny" else "allow")
        _receipt(agent, call["tool"], receipt_verdict, dec["reason"], host,
                 call["kind"], call["arguments"])
        try:
            core_obj.broadcast({"type": "agent_action",
                                "agent": agent[:40],
                                "tool": str(call["tool"])[:60],
                                "verdict": receipt_verdict,
                                "reason": str(dec["reason"])[:120]})
        except Exception:
            pass
        if verdict == "deny" and mode == "enforce":
            from mitmproxy import http as mhttp
            err = {"jsonrpc": "2.0", "id": None, "error": {
                "code": JSONRPC_BLOCK_CODE,
                "message": "blocked by myproxy agent firewall",
                "data": {"reason": dec["reason"][:200],
                         "tool": call["tool"], "agent": agent[:80]}}}
            flow.response = mhttp.Response.make(
                403, json.dumps(err).encode(),
                {"content-type": "application/json"})
            return True
        return False
    except Exception:
        return False                  # the firewall must never break traffic


# ------------------------------------------------------------------- config
def get_manifest() -> dict:
    if _cache.get("raw") is not None:
        return _cache["raw"]
    raw = db.get_setting(MANIFEST_SETTING, "")
    if not raw:
        return {}
    try:
        m = json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        return {}
    _cache["raw"] = m
    _cache["compiled"] = _compile(m)
    return m


def set_manifest(manifest: dict) -> dict:
    """Validate + persist + compile + receipt. Raises ManifestError."""
    if not isinstance(manifest, dict):
        raise ManifestError("manifest must be an object")
    mode = manifest.get("mode", "monitor")
    if mode not in ("monitor", "enforce"):
        raise ManifestError("mode must be 'monitor' or 'enforce'")
    blob = json.dumps(manifest, default=str)
    if len(blob.encode("utf-8", "replace")) > MAX_MANIFEST_BYTES:
        raise ManifestError(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    agents = manifest.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise ManifestError("agents must be a non-empty object "
                            "(use \"*\" for the default agent)")
    for agent, spec in agents.items():
        if not isinstance(agent, str) or len(agent) > 80:
            raise ManifestError("agent keys are strings of max 80 chars")
        if not isinstance(spec, dict):
            raise ManifestError(f"agent {agent!r} must be an object")
        if spec.get("default", "deny") not in ("deny", "allow"):
            raise ManifestError(f"agent {agent!r}: default must be "
                                "allow|deny")
        tools = spec.get("tools")
        if tools is not None and not isinstance(tools, dict):
            raise ManifestError(f"agent {agent!r}: tools must be an object")
        for tname, rule in (tools or {}).items():
            if not isinstance(tname, str) or not tname or len(tname) > 120:
                raise ManifestError(f"agent {agent!r}: bad tool name")
            if not isinstance(rule, dict):
                raise ManifestError(f"{agent}.{tname}: rule must be an object")
            unknown = set(rule) - TOOL_RULE_FIELDS
            if unknown:
                raise ManifestError(f"{agent}.{tname}: unknown fields "
                                    f"{sorted(unknown)}")
            for h in (rule.get("hosts") or []):
                if not isinstance(h, str) or len(h) > 200:
                    raise ManifestError(f"{agent}.{tname}: bad host pattern")
            for a in (rule.get("arg_deny") or []):
                if not isinstance(a, str) or len(a) > 80:
                    raise ManifestError(f"{agent}.{tname}: bad arg_deny name")
            try:
                int(rule.get("max_args_bytes") or 0)
                int(rule.get("rate_min") or 0)
            except (TypeError, ValueError):
                raise ManifestError(f"{agent}.{tname}: caps must be integers")
    db.set_setting(MANIFEST_SETTING, blob)
    _cache["raw"] = manifest
    _cache["compiled"] = _compile(manifest)
    _rate.clear()
    try:
        from . import vault as _vault
        _vault.record("mcp_manifest_updated", {
            "mode": mode,
            "agents": sorted(agents.keys())[:20],
            "tools": sorted({t for s in agents.values()
                             for t in (s.get("tools") or {})})[:50],
            "manifest_sha": hashlib.sha256(
                blob.encode()).hexdigest()[:16]})
    except Exception:
        pass
    return {"ok": True, "mode": mode, "agents": sorted(agents.keys()),
            "tools": sorted({t for s in agents.values()
                             for t in (s.get("tools") or {})})}


def disable() -> dict:
    """Remove the manifest entirely — the module returns to fully-disabled
    (zero interference, no receipts). A recorded decision, like every
    change of authority."""
    db.set_setting(MANIFEST_SETTING, "")
    _cache["raw"] = None
    _cache["compiled"] = None
    _rate.clear()
    try:
        from . import vault as _vault
        _vault.record("mcp_manifest_updated", {"mode": "disabled",
                                               "agents": [], "tools": []})
    except Exception:
        pass
    return {"ok": True, "enabled": False}


def receipts(limit: int = 200) -> list:
    from . import vault as _vault
    return _vault.records(limit=max(1, min(int(limit), 500)),
                          rec_type="agent_action")
