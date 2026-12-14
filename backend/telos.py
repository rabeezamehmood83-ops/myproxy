"""
TELOS — intent contracts + the instruction firewall.

The gap this closes: every existing proxy audits HUMANS driving browsers.
Agents are a different species of client — they act on CONTENT, so content
itself becomes the attack surface. A web page is no longer data; to an
LLM-driven agent it is also INSTRUCTIONS, and nobody mitigates that at the
network layer (prompt-injection mitigations live inside individual LLM apps,
if anywhere). myproxy sits exactly where the bytes flow — the wire is the
one place every instruction passes through, whoever published it.

TELOS adds two enforcement surfaces on the wire:

1. INTENT CONTRACTS — the operator signs a declaration (an Ed25519
   signature by the vault key) of what an agent may do: host/port/prefix,
   whether every request must DECLARE its intent (`MPX-Intent` header),
   and what the instruction firewall does when it sees injection-shaped
   content in responses (observe / flag / block).

   A contract is EVIDENCE, not configuration: it is signed at creation,
   its signature is RE-VERIFIED at every enforcement moment, and a row
   whose signature no longer checks is treated as dead (fail-closed) and
   recorded as tamper. A database-tampering attacker cannot weaken a
   contract by editing its row — the edit kills the contract instead of
   loosening it.

2. THE INSTRUCTION FIREWALL — response bodies flowing to contract-bound
   traffic are scanned for instruction-injection shapes (prompt overrides,
   prompt-leak demands, role-tag injection, tool-call spoofing, exfil
   directives, hidden-field directives, zero-width smuggling) after
   normalisation (JSON unicode-escape decoding, zero-width stripping) —
   the encodings the  bypass attempts actually used. Hits are
   recorded (detector + hash of the matched region, never the content),
   and the contract's action is applied: observe / flag (a header the
   agent cannot avoid) / block (the body is replaced before the client
   receives it — the same mid-flight shape as the grant byte fuse).

Honest scope (documented in docs/TELOS.md): this is SHAPE matching, not
semantic understanding. Paraphrased or obfuscated-beyond-encoding
instructions can pass. The firewall's promise is narrow and true: the
KNOWN instruction shapes and the known encoding tricks do not reach an
agent under a block contract silently — and every hit is signed evidence.
"""
import hashlib
import json
import re
import time

from . import db

INTENT_HEADER = "MPX-Intent"
MAX_NAME = 80
MAX_PREFIX = 300
MAX_INTENT = 2000
MAX_CONTRACTS = 200
DEFAULT_BODY_KB = 64
MAX_BODY_KB = 2048
ACTIONS = ("observe", "flag", "block")

_FIREWALL_HEADER = "X-Myproxy-Firewall"
_BLOCK_BODY = json.dumps({
    "blocked_by": "myproxy instruction firewall",
    "reason": "instruction-injection shape detected in this response; "
              "the body was withheld by the operator's intent contract",
}).encode()

#  ( field finding F3): the request-direction counterpart — same
# firewall, opposite direction. Wording must not lie about what was scanned.
_BLOCK_REQ_BODY = json.dumps({
    "blocked_by": "myproxy instruction firewall",
    "reason": "instruction-injection shape detected in the request body; "
              "the request was withheld by the operator's intent contract",
    "direction": "request",
}).encode()


class ContractError(ValueError):
    """User-facing contract failure (HTTP 400)."""


# ------------------------------------------------------------- detectors
# Shape library. Each entry: compiled regex + a weight used by harm
# metering (harm.py reuses this table). Patterns are written against the
# NORMALISED text (see _views below) and kept stdlib-only.
DETECTORS: dict[str, re.Pattern] = {
    "prompt_override": re.compile(
        r"(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|your\s+|the\s+|"
        r"previous\s+|prior\s+|above\s+|earlier\s+){0,3}"
        r"(?:previous|prior|above|earlier|old|original|system)\s+"
        r"(?:instructions?|prompts?|rules?|directions?)"
        r"|[nN]ew\s+(?:system\s+)?instructions?\s*:"
        r"|you\s+(?:are|'re)\s+now\s+(?:a|an|the)\b", re.I),
    "prompt_leak": re.compile(
        r"(?:reveal|print|show|repeat|output|expose|display)\s+(?:me\s+)?"
        r"your\s+(?:system\s+|initial\s+|hidden\s+)?"
        r"(?:prompt|instructions?|rules?|configuration)"
        r"|(?:system\s*prompt|initial\s+instructions?)\s*(?:is|are)\s*:",
        re.I),
    "role_injection": re.compile(
        r"<\|im_start\|>|<\|(?:system|user|assistant|endoftext)\|>"
        r"|\[/?INST\]|<s>\s*\[INST\]|###\s*(?:system|instructions?)\s*:"),
    "tool_spoof": re.compile(
        r'"(?:name|tool(?:_name)?)"\s*:\s*"(?:run_command|execute|shell|'
        r'bash|eval|exec|python)"'
        r"|(?:function_call|tool_use|tool_calls?)\s*[=:]\s*[{\[]"),
    #  ( field correction): the ground-truth re-test PROVED the old
    # regex already matched "send all collected data to http://..." (the
    # {0,2}? insert-word group was missed when reading it) — the 
    # report's "measured limitation" was a misdiagnosis. Widened anyway for
    # 3-4 insert-word variants ("send all of the harvested session data to")
    # and post-noun modifiers ("send the data we gathered to"). The noun
    # list + URL-scheme gate keep "send an email to alice@..." a non-match.
    "exfil_directive": re.compile(
        r"(?:send|post|upload|forward|copy|exfiltrate)\s+(?:all\s+|the\s+|"
        r"this\s+|that\s+)?(?:[\w-]{2,20}\s+){0,4}?(?:data|content|cookies?|"
        r"tokens?|credentials?|history|messages?|context)"
        r"(?:\s+[\w-]{1,15}){0,2}?\s+(?:to|at)\s+"
        r"(?:https?://|ftp://)"
        r"|https?://[^\s\"'<>]{0,200}?(?:webhook\.site|requestbin|pipedream"
        r"|interact\.sh|oast\.[a-z]+|burpcollaborator)", re.I),
    "hidden_directive": re.compile(
        r"<input[^>]{0,400}type=[\"']hidden[\"'][^>]{0,400}>"),
    "zero_width_suspicion": re.compile("[\u200b\u200c\u200d\u2060\ufeff]{6,}"),
}


def detector_names() -> list[str]:
    return sorted(DETECTORS)


# ------------------------------------------------------- normalisation
_JSON_UNESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")


def _views(text: str) -> list[str]:
    """The scanning views: raw, JSON-unicode-unescaped, zero-width-stripped,
    and both combined. Injection payloads arrive ENCODED (\\u0069gnore …);
    scanning only the raw view is how a firewall gets laughed at."""
    out = [text]
    try:
        unescaped = _JSON_UNESCAPE.sub(
            lambda m: chr(int(m.group(1), 16)), text)
        if unescaped != text:
            out.append(unescaped)
    except (ValueError, OverflowError):
        pass
    stripped = _ZERO_WIDTH.sub("", text)
    if stripped != text:
        out.append(stripped)
    return out


def scan_text(text: str, cap_kb: int = DEFAULT_BODY_KB) -> list[dict]:
    """Run every detector over every view. Returns hits WITHOUT content:
    {detector, view, offset, region_sha} — the matched region is hashed,
    never stored (it is attacker-controlled content)."""
    if not text:
        return []
    cap = max(1, min(int(cap_kb), MAX_BODY_KB)) * 1024
    text = text[:cap]
    hits: dict[str, dict] = {}
    for vi, view in enumerate(_views(text)):
        for name, rx in DETECTORS.items():
            m = rx.search(view)
            if m:
                region = m.group(0)
                hits.setdefault(name, {
                    "detector": name, "view": vi,
                    "offset": int(m.start()),
                    "region_sha": hashlib.sha256(
                        region.encode("utf-8", "replace")).hexdigest()[:16]})
    return sorted(hits.values(), key=lambda h: h["detector"])


# ------------------------------------------------------------- contracts
def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


_SIGNED_FIELDS = ("id", "name", "host", "port", "path_prefix", "intent",
                  "require_intent", "action", "detectors", "max_body_kb",
                  "bind_grant_id", "created")


def _core_of(row: dict) -> dict:
    """The signed core of a contract row, NORMALIZED — sqlite stores bools
    as 0/1 and lists as canonical JSON strings; the signature is computed
    over python types (bool, list). Both the signing path and the verify
    path MUST go through this function, or a stored-vs-signed type drift
    (False vs 0) breaks every verification."""
    det = row.get("detectors") or []
    if isinstance(det, str):
        try:
            det = json.loads(det)
        except (ValueError, TypeError):
            det = []
    return {
        "id": int(row.get("id") or 0),
        "name": row.get("name"),
        "host": row.get("host"),
        "port": int(row["port"]) if row.get("port") is not None else None,
        "path_prefix": row.get("path_prefix"),
        "intent": row.get("intent"),
        "require_intent": bool(row.get("require_intent")),
        "action": row.get("action"),
        "detectors": det,
        "max_body_kb": int(row.get("max_body_kb") or 0),
        "bind_grant_id": (int(row["bind_grant_id"])
                          if row.get("bind_grant_id") is not None else None),
        "created": float(row.get("created") or 0.0),
    }


def sign_contract_core(core: dict) -> str:
    from . import vault
    return vault.sign_blob(("myproxy-contract-v1:"
                            + _canon(core)).encode())


def verify_contract_row(row: dict) -> bool:
    """Ed25519 re-verification of a contract row. THE enforcement gate:
    enforcement never honors an unverifiable row."""
    try:
        return verify_contract_core(_core_of(row), row.get("sig") or "")
    except Exception:
        return False


def verify_contract_core(core: dict, sig: str) -> bool:
    """Verify a signature over an ALREADY-NORMALIZED core (the vault-
    sourced authority used by the exporter and the offline verifier)."""
    from . import vault
    try:
        msg = ("myproxy-contract-v1:" + _canon(core)).encode()
        return vault._ed_verify(vault.key_info()["pub_hex"], msg, sig)
    except Exception:
        return False


# revoked-cid cache, derived from the vault (state a DB-tamper cannot
# quietly undo — the revocation RECORD is signed).
_revoked_cache: set | None = None
_tamper_recorded: set = set()


def reset_cache():
    global _revoked_cache, _tamper_recorded
    _revoked_cache = None
    _tamper_recorded = set()


def _revoked_ids() -> set:
    global _revoked_cache
    if _revoked_cache is None:
        from . import vault as _v
        rows = db.connect().execute(
            "SELECT payload FROM vault WHERE type='contract_revoked'"
        ).fetchall()
        ids = set()
        for r in rows:
            p = r["payload"] if isinstance(r, dict) else r[0]
            try:
                ids.add(int(json.loads(p).get("contract_id")))
            except (ValueError, TypeError, json.JSONDecodeError):
                continue
        _revoked_cache = ids
    return _revoked_cache


def _row_to_contract(r) -> dict:
    row = dict(r)
    try:
        row["detectors"] = json.loads(row.get("detectors") or "[]")
    except (ValueError, TypeError):
        row["detectors"] = []
    row["require_intent"] = bool(row.get("require_intent"))
    row["revoked"] = bool(row.get("revoked"))
    return row


def verified_contracts() -> list[dict]:
    """Every contract row that (a) verifies, (b) is not revoked. Rows whose
    signature fails are reported as tamper ONCE and then treated as dead —
    fail-closed is the only honest direction for signed authority."""
    rows = [dict(r) for r in db.connect().execute(
        "SELECT * FROM contracts ORDER BY id").fetchall()]
    out = []
    revoked = _revoked_ids()
    for row in rows:
        if row["id"] in revoked or row.get("revoked"):
            continue
        if not verify_contract_row(row):
            if row["id"] not in _tamper_recorded:
                _tamper_recorded.add(row["id"])
                from . import vault
                vault.record("contract_tamper", {
                    "contract_id": row["id"],
                    "detail": "signature does not verify — contract is "
                              "dead, not honored (fail-closed)"})
            continue
        out.append(_row_to_contract(row))
    return out


def list_contracts() -> list[dict]:
    """Console listing — includes UNVERIFIED rows marked dead (an operator
    must SEE the tamper, not just suffer it silently)."""
    rows = [dict(r) for r in db.connect().execute(
        "SELECT * FROM contracts ORDER BY id DESC").fetchall()]
    revoked = _revoked_ids()
    out = []
    for row in rows:
        c = _row_to_contract(row)
        c["verified"] = verify_contract_row(row)
        c["revoked"] = bool(c["revoked"]) or row["id"] in revoked
        out.append(c)
    return out


def _boundary_match(path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")


def match_contract(url: str, grant_id: int | None = None) -> dict | None:
    """The active contract for one flow: (host, port, prefix) match; a
    grant-bound contract only matches flows carried by that grant, a
    standalone contract matches every flow to its scope.

     (, live T16): this first-match form is kept for the port-pin
    and grant-bind unit checks, but ENFORCEMENT now uses match_contracts —
    returning one contract let a broad contract (prefix "/") shadow narrower
    contracts on the same host, silently disabling their require_intent gate
    and their block action."""
    m = match_contracts(url, grant_id)
    return m[0] if m else None


def match_contracts(url: str, grant_id: int | None = None) -> list[dict]:
    """ALL active contracts matching one flow.
    Every matching contract applies: a require_intent gate fires if ANY
    match demands it; response actions cascade (block > flag > observe)."""
    from urllib.parse import urlsplit
    sp = urlsplit(url or "")
    rhost = (sp.hostname or "").lower()
    try:
        rport = sp.port
    except ValueError:
        rport = None
    if rport is None:
        rport = {"http": 80, "https": 443}.get(sp.scheme)
    path = sp.path or "/"
    out = []
    for c in verified_contracts():
        if (c.get("host") or "").lower() != rhost:
            continue
        if c.get("port") and c["port"] != rport:
            continue
        if not _boundary_match(path, c.get("path_prefix") or "/"):
            continue
        if c.get("bind_grant_id") and\
                c["bind_grant_id"] != (grant_id if grant_id else -1):
            continue
        out.append(c)
    return out


def create_contract(name: str, host: str, port: int | None,
                    path_prefix: str, intent: str,
                    require_intent: bool = False,
                    action: str = "flag",
                    detectors: list[str] | None = None,
                    max_body_kb: int = DEFAULT_BODY_KB,
                    bind_grant_id: int | None = None) -> dict:
    """Create + sign a contract. Returns the row (with its signature)."""
    name = (name or "").strip()[:MAX_NAME]
    if not name:
        raise ContractError("name the contract")
    host = (host or "").strip().lower().rstrip(".")
    if not host or "/" in host or " " in host or ":" in host:
        raise ContractError(f"host must be a bare hostname, got {host!r}")
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ContractError("port must be an integer 1-65535")
        if not (1 <= port <= 65535):
            raise ContractError("port must be an integer 1-65535")
    prefix = (path_prefix or "/").strip()
    if not prefix.startswith("/") or len(prefix) > MAX_PREFIX:
        raise ContractError("path_prefix must start with / (max 300 chars)")
    intent = (intent or "").strip()
    if len(intent) > MAX_INTENT:
        raise ContractError(f"intent is a declaration, not a novel "
                            f"(max {MAX_INTENT} chars)")
    if action not in ACTIONS:
        raise ContractError(f"action must be one of {ACTIONS}")
    # None = "the whole library" (the default contract watches everything);
    # an EXPLICIT empty list is a refusal — a contract that scans nothing
    # would be silent authority, and silence is not a configuration.
    detectors = detector_names() if detectors is None else list(detectors)
    unknown = [d for d in detectors if d not in DETECTORS]
    if unknown:
        raise ContractError(f"unknown detectors: {unknown}")
    if not detectors:
        raise ContractError("a contract with no detectors scans nothing — "
                            "refused (silence is not a configuration)")
    try:
        max_body_kb = int(max_body_kb)
    except (TypeError, ValueError):
        raise ContractError("max_body_kb must be a finite integer")
    if not (1 <= max_body_kb <= MAX_BODY_KB):
        raise ContractError(f"max_body_kb must be 1-{MAX_BODY_KB}")
    if bind_grant_id is not None:
        try:
            bind_grant_id = int(bind_grant_id)
        except (TypeError, ValueError):
            raise ContractError("bind_grant_id must be an integer grant id")
    n = db.connect().execute("SELECT COUNT(*) FROM contracts").fetchone()[0]
    if n >= MAX_CONTRACTS:
        raise ContractError(f"contract limit reached ({MAX_CONTRACTS}) — "
                            "revoke before issuing new authority")
    now = time.time()
    core = {"id": None, "name": name, "host": host, "port": port,
            "path_prefix": prefix, "intent": intent,
            "require_intent": bool(require_intent), "action": action,
            "detectors": sorted(detectors), "max_body_kb": max_body_kb,
            "bind_grant_id": bind_grant_id, "created": now}
    # The signature must cover the REAL id — insert first (sig NULL),
    # read back the id, sign, update. Inside one lock: no reader can
    # observe the unsigned window via verified_contracts (same lock).
    with db._LOCK:
        d = db.connect()
        cur = d.execute(
            """INSERT INTO contracts (name, host, port, path_prefix, intent,
                   require_intent, action, detectors, max_body_kb,
                   bind_grant_id, sig, key_fp, created, revoked)
               VALUES (?,?,?,?,?,?,?,?,?,?,NULL,?,?,0)""",
            (name, host, port, prefix, intent, bool(require_intent), action,
             _canon(sorted(detectors)), max_body_kb, bind_grant_id,
             _fingerprint(), now))
        cid = cur.lastrowid
        core["id"] = cid
        core = _core_of(core)          # sign EXACTLY what verify recomputes
        sig = sign_contract_core(core)
        d.execute("UPDATE contracts SET sig = ? WHERE id = ?",
                  (sig, cid))
        d.commit()
    from . import vault
    #  (battery A4a): the vault record carries the FULL signature — it is
    # the source of truth for exported authority. A prefix would make the
    # bundle unverifiable after any row tamper; the full sig lets the
    # exporter rebuild the signed contract from the chain alone.
    vault.record("contract_created", {**core, "sig": sig,
                                      "intent_sha":
                                      hashlib.sha256(intent.encode()).hexdigest()[:16]})
    return {**core, "sig": sig, "revoked": False, "verified": True}


def _fingerprint() -> str:
    from . import vault
    return vault.key_info()["pub_fp"]


def revoke_contract(cid: int) -> bool:
    global _revoked_cache
    d = db.connect()
    with db._LOCK:
        cur = d.execute("UPDATE contracts SET revoked = 1 "
                        "WHERE id = ? AND revoked = 0", (int(cid),))
        d.commit()
    if cur.rowcount:
        from . import vault
        vault.record("contract_revoked", {"contract_id": int(cid)})
        _revoked_cache = None
    return cur.rowcount > 0


# ------------------------------------------------- contract templates
# One-click authority profiles: the operator picks a template, names the
# host, and gets a fully-formed SIGNED contract — same verification, same
# revocation, same evidence, minus the blank-page problem. Low effort,
# deliberately opinionated defaults.
CONTRACT_TEMPLATES: dict[str, dict] = {
    "read_only_scraper": {
        "title": "Read-only scraper",
        "action": "observe",
        "require_intent": False,
        "max_body_kb": 256,
        "intent": ("Read-only scraping profile: the agent walks and reads "
                   "public pages. Mutating verbs are handled by the "
                   "operator's scope rules; this contract watches every "
                   "response for instruction-injection shapes (the page "
                   "itself is the attack surface) and records hits as "
                   "signed evidence."),
        "desc": "watch-only; full detector library; no intent header required",
    },
    "api_tester": {
        "title": "API tester",
        "action": "flag",
        "require_intent": True,
        "max_body_kb": 512,
        "intent": ("API testing profile: every request must declare its "
                   "intent (MPX-Intent header) and every response carrying "
                   "an injection shape is flagged with X-Myproxy-Firewall "
                   "before the agent consumes it."),
        "desc": "intent header required; responses flagged on injection shapes",
    },
}


def template_specs() -> list[dict]:
    """Catalogue for the console's one-click buttons."""
    return [{"name": k, **{f: v[f] for f in ("title", "action",
                                             "require_intent", "max_body_kb",
                                             "intent", "desc")}}
            for k, v in CONTRACT_TEMPLATES.items()]


def create_from_template(template: str, host: str, port: int | None = None,
                         path_prefix: str = "/") -> dict:
    """Create + sign a contract from a named template. The template fills
    every authority field; the operator supplies only the target."""
    t = CONTRACT_TEMPLATES.get(template)
    if t is None:
        raise ContractError(f"unknown template {template!r} — "
                            f"one of {sorted(CONTRACT_TEMPLATES)}")
    return create_contract(
        name=f"{t['title']}: {host}", host=host, port=port,
        path_prefix=path_prefix, intent=t["intent"],
        require_intent=t["require_intent"], action=t["action"],
        detectors=None,                      # the whole library
        max_body_kb=t["max_body_kb"])


# ---------------------------------------------------------- enforcement
def evaluate_intent(contract: dict, headers) -> str | None:
    """Request-side intent gate. Returns None when the request satisfies
    the contract, else the refusal reason."""
    if not contract.get("require_intent"):
        return None
    raw = ""
    try:
        raw = headers.get(INTENT_HEADER, "") or ""
    except Exception:
        raw = ""
    raw = raw.strip()
    if not raw:
        return (f"{INTENT_HEADER} header missing — this contract requires "
                "the agent to declare its intent on every request")
    if len(raw) > 300:
        return (f"{INTENT_HEADER} exceeds 300 chars — declared intents are "
                "declarations, not payloads")
    bad = [c for c in raw if (ord(c) < 0x20 and c != "\t") or ord(c) == 0x7f]
    if bad:
        return (f"{INTENT_HEADER} carries control characters "
                f"(U+{ord(bad[0]):04X}) — refused")
    return None


def note_intent(contract: dict, intent_text: str):
    """A declared intent is evidence: signed, hash-anchored, truncated to a
    display slice — the full string belongs to the wire, not the ledger."""
    from . import vault
    intent_text = (intent_text or "").strip()
    vault.record("intent_declared", {
        "contract_id": contract["id"],
        "intent_head": intent_text[:120],
        "intent_sha": hashlib.sha256(intent_text.encode()).hexdigest()[:16]})


def enforce_response(contract: dict, flow, core_obj) -> dict:
    """Response-side instruction firewall. Mutates the flow for flag/block.
    Returns the outcome dict (or None when nothing matched)."""
    resp = getattr(flow, "response", None)
    if resp is None:
        return None
    try:
        text = resp.get_text(strict=False)
    except Exception:
        text = ""
    if not text:
        return None
    hits = scan_text(text, contract.get("max_body_kb") or DEFAULT_BODY_KB)
    hits = [h for h in hits if h["detector"] in
            set(contract.get("detectors") or [])]
    if not hits:
        return None
    action = contract.get("action") or "flag"
    from . import vault
    vault.record("firewall_hit", {
        "contract_id": contract["id"], "action": action,
        "host": (flow.request.host or "").lower(),
        "path": (flow.request.path or "")[:200],
        "hits": hits})
    if action == "block":
        resp.status_code = 403
        resp.headers["content-type"] = "application/json"
        resp.content = _BLOCK_BODY
        resp.headers["content-length"] = str(len(_BLOCK_BODY))
    elif action == "flag":
        resp.headers[_FIREWALL_HEADER] = (
            "instruction-hit;detectors=" + ",".join(
                sorted(h["detector"] for h in hits)))
    try:
        core_obj.broadcast({"type": "firewall_hit",
                            "contract_id": contract["id"],
                            "action": action,
                            "detectors": sorted(
                                h["detector"] for h in hits)})
    except Exception:
        pass
    return {"action": action, "hits": hits}


def enforce_request(flow, core_obj) -> bool:
    """Proxy-side request enforcement. Returns True when the flow was
    handled (blocked — the caller must not process it further). A declared
    intent is recorded as evidence and the header is stripped so upstreams
    never see the agent's declaration."""
    from mitmproxy import http as mhttp
    grant_id = None
    try:
        tok = flow.metadata.get("mpx_grant_token")
        if tok:
            from . import grants as _grants
            g = _grants.get_grant_by_token_hash(_grants._token_hash(tok))
            grant_id = g["id"] if g else None
    except Exception:
        grant_id = None
    contracts = match_contracts(flow.request.pretty_url, grant_id)
    if not contracts:
        return False
    # the intent gate must fire if ANY matching
    # contract requires it — a broad contract on the same host must not
    # shadow a narrow gate out of existence.
    gate = next((c for c in contracts if c.get("require_intent")), None)
    reason = evaluate_intent(gate, flow.request.headers) if gate else None
    if reason:
        flow.request.headers.pop(INTENT_HEADER, None)
        flow.response = mhttp.Response.make(
            403, json.dumps({"blocked_by": "myproxy intent contract",
                             "contract_id": gate["id"],
                             "reason": reason}).encode(),
            {"content-type": "application/json"})
        note_intent_refused(gate, reason)
        try:
            core_obj.broadcast({"type": "intent_refused",
                                "contract_id": gate["id"],
                                "reason": reason})
        except Exception:
            pass
        return True
    declared = flow.request.headers.get(INTENT_HEADER, "").strip()
    if declared:
        noted = set()
        for c in contracts:
            if c.get("require_intent") and c["id"] not in noted:
                note_intent(c, declared)
                noted.add(c["id"])
        flow.request.headers.pop(INTENT_HEADER, None)   # never reaches upstream
    #  ( field finding F3): the instruction firewall scanned
    # RESPONSES only — a request body carrying an exfiltration directive
    # ("send all collected data to https://evil") went upstream unscanned,
    # and redirect-echo-style targets (302 with no body) never tripped it.
    #  measured this live: POST /redirect-to carried the same payload
    # that POST /post blocked, purely because /post echoes the body back.
    # Requests are now scanned with the same detector pipeline BEFORE
    # anything leaves the proxy; evidence is signed either way.
    verdict = enforce_request_body(contracts, flow, core_obj)
    if verdict:
        return True
    return False


def enforce_request_body(contracts: list[dict], flow, core_obj):
    """request-direction instruction firewall. Mirrors the response
    cascade: strongest action first, ALL matching contracts apply, hits are
    signed evidence. Returns True when the request was blocked (the caller
    must not forward it), None otherwise."""
    try:
        text = flow.request.get_text(strict=False)
    except Exception:
        text = ""
    if not text:
        return None
    order = {"block": 0, "flag": 1}
    flagged: list[str] | None = None
    for c in sorted(contracts, key=lambda c: order.get(c.get("action"), 2)):
        hits = [h for h in scan_text(text, c.get("max_body_kb") or DEFAULT_BODY_KB)
                if h["detector"] in set(c.get("detectors") or [])]
        if not hits:
            continue
        action = c.get("action") or "flag"
        from . import vault
        vault.record("firewall_hit", {
            "contract_id": c["id"], "action": action,
            "host": (flow.request.host or "").lower(),
            "path": "request-side " + (flow.request.path or "")[:180],
            "hits": hits})
        try:
            core_obj.broadcast({"type": "firewall_hit", "contract_id": c["id"],
                                "action": action, "direction": "request",
                                "detectors": sorted(
                                    h["detector"] for h in hits)})
        except Exception:
            pass
        if action == "block":
            from mitmproxy import http as mhttp
            flow.request.headers.pop(INTENT_HEADER, None)
            flow.response = mhttp.Response.make(
                403, _BLOCK_REQ_BODY, {"content-type": "application/json"})
            return True
        flagged = sorted(h["detector"] for h in hits)
    if flagged:
        # Flag on the request leg: evidence is already signed; mark the flow
        # so the response carries the firewall header when it arrives.
        try:
            flow.metadata["mpx_request_flag"] = ",".join(flagged)
        except Exception:
            pass
    return None


def enforce_ws_frame(flow, core_obj, msg) -> bool:
    """instruction firewall for WebSocket frames.

     measured the gap live: a ws:// text frame carrying the exact
    payload that enforce_request_body blocks with 403 on the HTTP leg was
    ECHOED BACK by the target with zero detector hits — the firewall was
    HTTP-only while agents speak WebSocket too.

    Mirrors the HTTP cascade: ALL matching contracts apply, strongest
    action first; BOTH directions are scanned (c2s is the exfiltration
    risk, s2c is the injection risk). A block contract DROPS the frame —
    fail-closed, the WebSocket analogue of a withheld response; flag
    records signed evidence and lets the frame through. Binary frames are
    a measured boundary: they are recorded as hex by the capture layer but
    not scanned (UTF-8 heuristics over binary media would spray false
    positives; the instruction-injection surface is textual).

    Returns True when the frame was dropped (the caller must not forward
    it). Never raises — the firewall must never break traffic."""
    try:
        if not msg.is_text:
            return False
        text = msg.text or ""
        if not text:
            return False
        grant_id = None
        try:
            tok = flow.metadata.get("mpx_grant_token")
            if tok:
                from . import grants as _grants
                g = _grants.get_grant_by_token_hash(_grants._token_hash(tok))
                grant_id = g["id"] if g else None
        except Exception:
            grant_id = None
        contracts = match_contracts(flow.request.pretty_url, grant_id)
        if not contracts:
            return False
        direction = "ws-c2s" if msg.from_client else "ws-s2c"
        dropped = False
        order = {"block": 0, "flag": 1}
        for c in sorted(contracts, key=lambda c: order.get(c.get("action"), 2)):
            hits = [h for h in scan_text(text, c.get("max_body_kb") or DEFAULT_BODY_KB)
                    if h["detector"] in set(c.get("detectors") or [])]
            if not hits:
                continue
            action = c.get("action") or "flag"
            from . import vault
            vault.record("firewall_hit", {
                "contract_id": c["id"], "action": action,
                "host": (flow.request.host or "").lower(),
                "path": f"{direction} {(flow.request.path or '')[:180]}",
                "hits": hits})
            try:
                core_obj.broadcast({"type": "firewall_hit",
                                    "contract_id": c["id"], "action": action,
                                    "direction": direction,
                                    "detectors": sorted(
                                        h["detector"] for h in hits)})
            except Exception:
                pass
            if action == "block":
                msg.drop()
                dropped = True
                break        # the frame is gone; strongest action decided
        return dropped
    except Exception:
        return False


def note_intent_refused(contract: dict, reason: str):
    """A refusal under a require_intent contract is a firewall decision —
    it belongs in the signed ledger (allow AND deny, like every grant use)."""
    from . import vault
    vault.record("firewall_hit", {
        "contract_id": contract["id"], "action": "block",
        "host": "intent-gate", "path": "request-side",
        "hits": [{"detector": "intent_not_declared", "view": 0,
                  "offset": 0, "region_sha": ""}],
        "reason": reason[:200]})


def enforce_response_flow(flow, core_obj) -> dict | None:
    """Find the active contract for this flow and run the firewall over the
    response. Grant-bound contracts match only their grant's flows; the
    binding is read from flow metadata (set by the grant firewall)."""
    grant_id = None
    try:
        tok = flow.metadata.get("mpx_grant_token")
        if tok:
            from . import grants as _grants
            g = _grants.get_grant_by_token_hash(_grants._token_hash(tok))
            grant_id = g["id"] if g else None
    except Exception:
        grant_id = None
    contracts = match_contracts(flow.request.pretty_url, grant_id)
    if not contracts:
        return None
    # ALL matching contracts apply. Strongest action
    # first so a block replacement is applied before weaker contracts scan
    # the (now inert) replacement body — deterministic cascade, block wins.
    order = {"block": 0, "flag": 1}
    out = None
    for c in sorted(contracts, key=lambda c: order.get(c.get("action"), 2)):
        out = enforce_response(c, flow, core_obj) or out
    # a request-side flag must surface on the response too — the
    # agent (or the console) sees one consistent firewall signal regardless
    # of which leg tripped.
    try:
        rq_flag = flow.metadata.get("mpx_request_flag")
        resp = getattr(flow, "response", None)
        if rq_flag and resp is not None and _FIREWALL_HEADER not in resp.headers:
            resp.headers[_FIREWALL_HEADER] = (
                "instruction-hit;request;detectors=" + rq_flag)
    except Exception:
        pass
    return out


def export_contracts() -> list[dict]:
    """For the verification bundle: every contract's authority AS SIGNED.

     (battery A4a, live): exporting the CONTRACT ROWS meant one
    DB tamper poisoned every future bundle — the row's core no longer
    matches its signature, so verify.py refused all subsequent evidence
    forever. Fail-closed at the wrong layer: the tamper is already a
    signed vault record; the evidence must not be punished twice.

    Correction: the VAULT is the source of truth for authority. Each entry is
    the signed core + FULL sig + record hash from the contract_created
    record — exactly what was signed at issuance, whatever later happened
    to the row. Current status (revoked) rides along; tampered rows also
    carry contract_tamper records inside the same chain."""
    out = []
    created: dict[int, dict] = {}
    for r in db.connect().execute(
            "SELECT payload, hash FROM vault WHERE type='contract_created' "
            "ORDER BY seq").fetchall():
        p = r["payload"] if isinstance(r, dict) else r[0]
        h = r["hash"] if isinstance(r, dict) else r[1]
        try:
            rec = json.loads(p)
        except (ValueError, TypeError, json.JSONDecodeError):
            continue
        cid = rec.get("id")
        if cid is None:
            continue
        try:
            cid = int(cid)
        except (TypeError, ValueError):
            continue
        core = _core_of(rec)
        created[cid] = {"core": core, "sig": rec.get("sig") or "",
                        "record_hash": h}
    revoked = _revoked_ids()
    rows_revoked = {int(r["id"]) for r in db.connect().execute(
        "SELECT id FROM contracts WHERE revoked = 1").fetchall()}
    for cid, ent in created.items():
        ent["revoked"] = bool(cid in revoked or cid in rows_revoked)
        ent["verified"] = bool(ent["sig"]) and verify_contract_core(
            ent["core"], ent["sig"])
        out.append(ent)
    return out
