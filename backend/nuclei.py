"""
Nuclei template engine — the community's ~9,000 checks, inside myproxy.

Nuclei (projectdiscovery) templates are YAML files describing HTTP requests
plus matchers ("did the response contain X?") and extractors ("pull Y out of
the response for the next request"). Instead of reinventing that ecosystem we
RUN it: drop the official template repo next to myproxy (or any subset) and
every template becomes a myproxy probe — same findings, same SARIF, same UI.

What this engine supports:
  * http templates: multiple requests per template, per-request paths, custom
    method/headers/body, redirects
  * matchers: word, status, regex, binary, size, dsl (safe subset), with
    matchers-condition and/or, matcher condition and/or, part (body/header/
    all), case-insensitive, negative
  * extractors: regex (groups), json (dot/bracket paths), kval (headers /
    cookies), word — internal ones feed later requests as {{variables}}
  * variables: {{BaseURL}} {{RootURL}} {{Hostname}} {{Host}} {{Scheme}}
    {{Port}} {{Path}} {{File}} + template `variables:` + helpers
    {{randstr}} {{randstr(n)}} {{rand_int(a,b)}} {{url_encode}} {{base64}}
    {{md5}} {{sha1}} {{sha256}} {{to_lower}} {{to_upper}}
  * templates that need interactsh (out-of-band correlation) or raw/flow/
    network/tcp code blocks are LOADED but skipped at run time with a reason —
    nothing silently pretends to have run.

The DSL evaluator is deliberately tiny: a whitelisted AST walk over
status_code / body / all_headers / headers / content_length with contains,
contains_any, regex, to_lower, to_upper, startswith, endswith, len, int.
No eval() of template text ever happens.

Authorised targets only — this module SENDS requests.
"""
from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import string
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx
import yaml

MAX_BODY = 2_000_000                    # cap stored response body (bytes)
DEFAULT_TIMEOUT = 10.0
SEVERITIES = ("critical", "high", "medium", "low", "info")
_VAR = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")


# --------------------------------------------------------------- data model
@dataclass
class Matcher:
    type: str                            # word|status|regex|binary|size|dsl
    words: list[str] = field(default_factory=list)
    status: list[int] = field(default_factory=list)
    regexes: list = field(default_factory=list)
    binaries: list[bytes] = field(default_factory=list)
    sizes: list[int] = field(default_factory=list)
    dsl: list[str] = field(default_factory=list)
    condition: str = "or"                # across the values inside a matcher
    part: str = "body"
    negative: bool = False
    case_insensitive: bool = False


@dataclass
class Extractor:
    type: str                            # regex|json|kval|word
    name: str = ""
    internal: bool = False
    regexes: list[str] = field(default_factory=list)
    json_paths: list[str] = field(default_factory=list)
    kvals: list[str] = field(default_factory=list)
    words: list[str] = field(default_factory=list)
    group: int = 0
    part: str = "body"


@dataclass
class NRequest:
    method: str = "GET"
    paths: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    redirects: bool = False
    matchers: list[Matcher] = field(default_factory=list)
    matchers_condition: str = "or"
    extractors: list[Extractor] = field(default_factory=list)
    stop_at_first_match: bool = False
    unsupported: str = ""                # non-empty → skipped (raw/flow/…)


@dataclass
class NTemplate:
    id: str
    name: str
    severity: str = "info"
    tags: list[str] = field(default_factory=list)
    author: str = ""
    description: str = ""
    reference: list[str] = field(default_factory=list)
    cve: str = ""
    cvss: float | None = None
    requests: list[NRequest] = field(default_factory=list)
    variables: dict[str, str] = field(default_factory=dict)
    needs_oob: bool = False
    source: str = ""                     # file path


class TemplateError(Exception):
    pass


# ----------------------------------------------------------------- loading
def _as_list(x) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _parse_matcher(m: dict) -> Matcher:
    mt = str(m.get("type", "")).lower()
    if mt not in ("word", "status", "regex", "binary", "size", "dsl"):
        raise TemplateError(f"unsupported matcher type '{mt}'")
    mch = Matcher(type=mt)
    mch.words = [str(w) for w in _as_list(m.get("words"))]
    mch.status = [int(s) for s in _as_list(m.get("status"))]
    mch.regexes = [str(r) for r in _as_list(m.get("regex"))]
    mch.sizes = [int(s) for s in _as_list(m.get("size"))]
    mch.dsl = [str(d) for d in _as_list(m.get("dsl"))]
    for hexval in _as_list(m.get("binary")):
        try:
            mch.binaries.append(bytes.fromhex(re.sub(r"\s+", "", str(hexval))))
        except ValueError as e:
            raise TemplateError(f"bad binary hex: {e}") from None
    if m.get("condition"):
        mch.condition = str(m["condition"]).lower()
    if m.get("part"):
        mch.part = str(m["part"]).lower()
    mch.negative = bool(m.get("negative", False))
    mch.case_insensitive = bool(m.get("case-insensitive",
                                       m.get("case_insensitive", False)))
    # sanity: every matcher type needs at least one value
    if not (mch.words or mch.status or mch.regexes or mch.binaries
            or mch.sizes or mch.dsl):
        raise TemplateError(f"matcher type '{mt}' has no values")
    for r in mch.regexes:
        try:
            re.compile(r)
        except re.error as e:
            raise TemplateError(f"bad regex '{r}': {e}") from None
    return mch


def _parse_extractor(e: dict) -> Extractor:
    et = str(e.get("type", "")).lower()
    if et not in ("regex", "json", "kval", "word"):
        raise TemplateError(f"unsupported extractor type '{et}'")
    ex = Extractor(type=et)
    ex.name = str(e.get("name", ""))
    ex.internal = bool(e.get("internal", False))
    ex.regexes = [str(r) for r in _as_list(e.get("regex"))]
    ex.json_paths = [str(p) for p in _as_list(e.get("json"))]
    ex.kvals = [str(k) for k in _as_list(e.get("kval"))]
    ex.words = [str(w) for w in _as_list(e.get("words"))]
    ex.group = int(e.get("group", 0) or 0)
    if e.get("part"):
        ex.part = str(e["part"]).lower()
    for r in ex.regexes:
        try:
            re.compile(r)
        except re.error as err:
            raise TemplateError(f"bad extractor regex '{r}': {err}") from None
    if et == "regex" and not ex.regexes:
        raise TemplateError("regex extractor without patterns")
    if et == "json" and not ex.json_paths:
        raise TemplateError("json extractor without paths")
    if et == "kval" and not ex.kvals:
        raise TemplateError("kval extractor without keys")
    if et == "word" and not ex.words:
        raise TemplateError("word extractor without words")
    return ex


def _parse_request(d: dict, doc: dict) -> NRequest:
    rq = NRequest()
    rq.method = str(d.get("method", "GET")).upper()
    rq.paths = [str(p) for p in _as_list(d.get("path"))]
    if not rq.paths:
        raise TemplateError("request without a path")
    rq.headers = {str(k): str(v) for k, v in (d.get("headers") or {}).items()}
    rq.body = str(d.get("body", "") or "")
    rq.redirects = bool(d.get("redirects", False))
    if d.get("max-redirects"):
        pass                          # httpx default (20) is close enough
    if "raw" in d:
        rq.unsupported = "raw request blocks (use path-form templates)"
        return rq
    mc = d.get("matchers-condition", doc.get("matchers-condition"))
    rq.matchers_condition = str(mc or "or").lower()
    for m in _as_list(d.get("matchers")):
        rq.matchers.append(_parse_matcher(m))
    for e in _as_list(d.get("extractors")):
        rq.extractors.append(_parse_extractor(e))
    rq.stop_at_first_match = bool(d.get("stop-at-first-match", False))
    return rq


def _parse_doc(doc: dict, source: str) -> NTemplate:
    if not isinstance(doc, dict):
        raise TemplateError("not a mapping")
    tid = str(doc.get("id", "")).strip()
    if not tid:
        raise TemplateError("template without id")
    info = doc.get("info") or {}
    name = str(info.get("name", "") or tid)
    sev = str(info.get("severity", "info")).lower()
    if sev not in SEVERITIES:
        raise TemplateError(f"bad severity '{sev}'")
    cls = info.get("classification") or {}
    t = NTemplate(
        id=tid, name=name, severity=sev,
        tags=[str(x) for x in (info.get("tags") or "").split(",")
              if str(x).strip()] if isinstance(info.get("tags"), str)
        else [str(x) for x in _as_list(info.get("tags"))],
        author=", ".join(str(a) for a in _as_list(info.get("author"))),
        description=str(info.get("description", "") or ""),
        reference=[str(r) for r in _as_list(info.get("reference"))],
        cve=str(cls.get("cve-id", "") or ""),
        cvss=float(cls["cvss-score"]) if cls.get("cvss-score") is not None
        else None,
        source=source,
    )
    if doc.get("variables") and isinstance(doc["variables"], dict):
        t.variables = {str(k): str(v) for k, v in doc["variables"].items()}
    kind = ("http" if "http" in doc else
            next((k for k in ("dns", "network", "code", "file", "ssl",
                              "javascript", "workflow") if k in doc), None))
    if kind != "http":
        raise TemplateError(
            f"'{kind or 'empty'}' templates are not runnable here "
            f"(only http)")
    for d in _as_list(doc.get("http")):
        if not isinstance(d, dict):
            continue
        t.requests.append(_parse_request(d, doc))
    if not t.requests:
        raise TemplateError("no http requests")
    if "interactsh" in json.dumps(doc).lower():
        t.needs_oob = True
    return t


def load_templates(root: str | Path) -> tuple[list[NTemplate], list[dict]]:
    """Load every .yaml/.yml under root (or a single file).

    Returns (templates, problems) — problems: [{file, error}] so a broken
    template is visible, never silent.
    """
    root = Path(root)
    files = ([root] if root.is_file() else
             sorted(p for p in root.rglob("*")
                    if p.suffix in (".yaml", ".yml") and p.is_file()))
    templates: list[NTemplate] = []
    problems: list[dict] = []
    for f in files:
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8",
                                                        errors="replace")))
        except Exception as e:
            problems.append({"file": str(f), "error": f"yaml: {e}"})
            continue
        if isinstance(docs, dict):
            docs = [docs]
        for doc in docs or []:
            if not isinstance(doc, dict) or not doc:
                continue
            try:
                templates.append(_parse_doc(doc, str(f)))
            except TemplateError as e:
                problems.append({"file": str(f), "error": str(e)})
    # dedupe by id (a file may hold several docs); keep the first
    seen: set[str] = set()
    out = []
    for t in templates:
        if t.id in seen:
            continue
        seen.add(t.id)
        out.append(t)
    return out, problems


def filter_templates(templates: list[NTemplate], tags: str = "",
                     severity: str = "", ids: str = "",
                     authors: str = "") -> list[NTemplate]:
    def _set(s: str) -> set[str]:
        return {x.strip().lower() for x in s.split(",") if x.strip()}
    want_tags, want_sev, want_ids, want_auth = (
        _set(tags), _set(severity), _set(ids), _set(authors))
    out = []
    for t in templates:
        if want_tags and not (want_tags & {x.lower() for x in t.tags}):
            continue
        if want_sev and t.severity not in want_sev:
            continue
        if want_ids and not any(t.id == i or (i.endswith(("*", "-"))
                                              and t.id.startswith(
                                                  i.rstrip("*")))
                                for i in want_ids):
            continue
        if want_auth and not any(a in t.author.lower() for a in want_auth):
            continue
        out.append(t)
    return out


# ----------------------------------------------------------- interpolation
def base_vars(url: str) -> dict[str, str]:
    u = urlsplit(url if "://" in url else "http://" + url)
    scheme = u.scheme or "http"
    host = u.hostname or ""
    port = u.port or (443 if scheme == "https" else 80)
    netloc = u.netloc
    return {
        "BaseURL": f"{scheme}://{netloc}",
        "RootURL": f"{scheme}://{netloc}",
        "Hostname": netloc,
        "Host": netloc,
        "Port": str(port),
        "Scheme": scheme,
        "Path": u.path or "/",
        "File": os.path.basename(u.path or ""),
        "DN": host,
    }


def _b64(s: bytes) -> str:
    return base64.b64encode(s).decode()


class _RunCtx:
    """Per-template-run state: memoised random values, extractor variables."""

    def __init__(self):
        self.memo: dict[str, str] = {}
        self.vars: dict[str, str] = {}

    def randstr(self, n: int = 8) -> str:
        key = f"randstr:{n}"
        if key not in self.memo:
            alphabet = string.ascii_letters + string.digits
            self.memo[key] = "".join(
                secrets.choice(alphabet) for _ in range(max(1, n)))
        return self.memo[key]

    def rand_int(self, a: int = 0, b: int = 9999) -> int:
        key = f"rand_int:{a}:{b}"
        if key not in self.memo:
            self.memo[key] = str(secrets.randbelow(max(1, b - a + 1)) + a)
        return int(self.memo[key])


def _render_one(expr: str, ctx: _RunCtx) -> str:
    expr = expr.strip()
    v = {**ctx.vars}
    if expr in v:
        return v[expr]
    low = expr.lower()
    if low == "randstr":                # bare {{randstr}} — no parens
        return ctx.randstr()
    if low == "interactsh-url":
        return ctx.vars.get("oob_url", "myproxy-oob.invalid/interaction")
    # helper calls: name(args) where args are literals or known variables
    m = re.fullmatch(r"([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)", expr, re.S)
    if m:
        fn, argstr = m.group(1).lower(), m.group(2).strip()
        args = [a.strip().strip("\"'") for a in _split_args(argstr)]\
            if argstr else []
        args = [v.get(a, a) if a and not re.fullmatch(r"-?\d+", a) else a
                for a in args]
        try:
            if fn == "randstr":
                return ctx.randstr(int(args[0]) if args and args[0].isdigit()
                                   else 8)
            if fn in ("rand_int", "rand_range"):
                a = int(args[0]) if len(args) > 0 else 0
                b = int(args[1]) if len(args) > 1 else 9999
                return str(ctx.rand_int(a, b))
            if fn in ("url_encode", "urlescape") and args:
                return quote(args[0], safe="")
            if fn in ("base64", "base64_encode") and args:
                return _b64(args[0].encode())
            if fn == "md5" and args:
                return hashlib.md5(args[0].encode()).hexdigest()
            if fn == "sha1" and args:
                return hashlib.sha1(args[0].encode()).hexdigest()
            if fn in ("sha256", "sha256_encode") and args:
                return hashlib.sha256(args[0].encode()).hexdigest()
            if fn == "to_lower" and args:
                return args[0].lower()
            if fn == "to_upper" and args:
                return args[0].upper()
            if fn == "trim" and args:
                return args[0].strip()
        except Exception:
            return ""
    return ""                       # unknown {{expr}} → empty, never literal


def _split_args(s: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def render(s: str, ctx: _RunCtx, rounds: int = 3) -> str:
    for _ in range(rounds):        # nested helpers: base64({{randstr}})
        new = _VAR.sub(lambda m: _render_one(m.group(1), ctx), s)
        if new == s:
            break
        s = new
    return s


def resolve_url(target: str, path: str, root: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    base = root.rstrip("/")
    return base + (path if path.startswith("/") else "/" + path)


# ------------------------------------------------------------------- dsl
_ALLOWED_FUNCS = {
    "contains": lambda hay, n: n in hay,
    "contains_any": lambda hay, *n: any(x in hay for x in n),
    "regex": lambda pat, s: re.search(pat, s) is not None,
    "to_lower": lambda s: s.lower(),
    "to_upper": lambda s: s.upper(),
    "startswith": lambda s, p: s.startswith(p),
    "endswith": lambda s, p: s.endswith(p),
    "len": lambda x: len(x),
    "int": lambda x: int(x),
    "str": lambda x: str(x),
}


def _dsl_eval(expr: str, env: dict) -> bool:
    """Evaluate a whitelisted dsl expression. Returns False on any error."""
    try:
        # nuclei dsl uses && and || — translate before python ast parsing
        src = re.sub(r"&&", " and ", expr)
        src = re.sub(r"\|\|", " or ", src)
        tree = ast.parse(src, mode="eval")
        return bool(_ev(tree.body, env))
    except Exception:
        return False


def _ev(node: ast.AST, env: dict):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        if node.id in ("true", "True"):
            return True
        if node.id in ("false", "False"):
            return False
        raise NameError(node.id)
    if isinstance(node, ast.BoolOp):
        vals = [_ev(v, env) for v in node.values]
        return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _ev(node.operand, env)
    if isinstance(node, ast.Compare):
        left = _ev(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = _ev(comp, env)
            ok = (
                (isinstance(op, ast.Eq) and left == right) or
                (isinstance(op, ast.NotEq) and left != right) or
                (isinstance(op, ast.In) and left in right) or
                (isinstance(op, ast.NotIn) and left not in right) or
                (isinstance(op, ast.Lt) and left < right) or
                (isinstance(op, ast.LtE) and left <= right) or
                (isinstance(op, ast.Gt) and left > right) or
                (isinstance(op, ast.GtE) and left >= right))
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)\
            and node.func.id in _ALLOWED_FUNCS:
        args = [_ev(a, env) for a in node.args]
        return _ALLOWED_FUNCS[node.func.id](*args)
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return _ev(node.value, env)[node.slice.value]
    if isinstance(node, ast.Attribute):
        raise ValueError("attribute access not allowed in dsl")
    raise ValueError(f"unsupported dsl construct {type(node).__name__}")


# ---------------------------------------------------------------- matching
def _part_text(part: str, headers_text: str, body: str) -> str:
    p = (part or "body").lower()
    if p in ("header", "headers"):
        return headers_text
    if p in ("all", "resp", "response"):
        return headers_text + "\n\n" + body
    return body


def match_response(m: Matcher, status: int, headers_text: str, body: str,
                   content: bytes, env: dict) -> bool:
    p = m.part.lower()
    if p.startswith("interactsh"):
        return m.negative           # oob parts cannot match locally
    text = _part_text(m.part, headers_text, body)
    if m.case_insensitive and m.type in ("word",):
        text_l, words = text.lower(), [w.lower() for w in m.words]
    else:
        text_l, words = text, m.words
    try:
        if m.type == "word":
            hits = [(w in text_l) for w in words] if words else [False]
            ok = all(hits) if m.condition == "and" else any(hits)
        elif m.type == "status":
            hits = [status == s for s in m.status]
            ok = all(hits) if m.condition == "and" else any(hits)
        elif m.type == "regex":
            hits = [re.search(r, text) is not None for r in m.regexes]
            ok = all(hits) if m.condition == "and" else any(hits)
        elif m.type == "binary":
            hits = [b in content for b in m.binaries]
            ok = all(hits) if m.condition == "and" else any(hits)
        elif m.type == "size":
            n = len(content)
            hits = [((n == s) if s >= 0 else (n != -s)) for s in m.sizes]
            ok = all(hits) if m.condition == "and" else any(hits)
        elif m.type == "dsl":
            hits = [_dsl_eval(d, env) for d in m.dsl]
            ok = all(hits) if m.condition == "and" else any(hits)
        else:
            ok = False
    except Exception:
        ok = False
    return (not ok) if m.negative else ok


def request_matched(rq: NRequest, status: int, headers_text: str, body: str,
                    content: bytes) -> tuple[bool, list[str]]:
    """Run every matcher; return (matched, matched-matcher descriptions)."""
    env = {
        "status_code": status,
        "body": body,
        "all_headers": headers_text,
        "headers": {k.lower(): v for k, v in
                    (ln.split(":", 1) for ln in headers_text.splitlines()
                     if ":" in ln)} if headers_text else {},
        "content_length": len(content),
    }
    env["headers"] = {k.strip().lower(): v.strip()
                      for k, v in env["headers"].items()}
    desc, results = [], []
    for m in rq.matchers:
        ok = match_response(m, status, headers_text, body, content, env)
        results.append(ok)
        if ok:
            desc.append(_matcher_desc(m))
    cond = rq.matchers_condition
    matched = (all(results) if cond == "and" else any(results))\
        if results else False
    return matched, (desc if matched else [])


def _matcher_desc(m: Matcher) -> str:
    if m.type == "word":
        return f"word:{'/'.join(m.words[:2])[:40]}"
    if m.type == "status":
        return f"status:{m.status}"
    if m.type == "regex":
        return f"regex:{m.regexes[0][:40]}"
    if m.type == "binary":
        return f"binary:{len(m.binaries)} sig"
    if m.type == "size":
        return f"size:{m.sizes}"
    return f"dsl:{m.dsl[0][:40] if m.dsl else '?'}"


# --------------------------------------------------------------- extractors
def _json_get(doc, path: str):
    cur = doc
    for tok in re.findall(r"\.?([A-Za-z0-9_\-]+)|\[(\d+)\]", path):
        key, idx = tok
        try:
            if idx:
                cur = cur[int(idx)]
            elif isinstance(cur, dict) and key in cur:
                cur = cur[key]
            elif isinstance(cur, list) and key.isdigit():
                cur = cur[int(key)]
            else:
                return None
        except (TypeError, ValueError, IndexError):
            return None
    return cur


def run_extractors(rq: NRequest, headers_text: str, body: str) -> tuple[
        dict[str, str], list[str]]:
    """Returns (internal_vars, visible_extracts)."""
    internal, visible = {}, []
    for ex in rq.extractors:
        text = _part_text(ex.part, headers_text, body)
        vals: list[str] = []
        try:
            if ex.type == "regex":
                for pat in ex.regexes:
                    mo = re.search(pat, text)
                    if mo:
                        vals.append(mo.group(ex.group) if ex.group
                                    and mo.groups() else (mo.group(0) if
                                                          not mo.groups()
                                                          else mo.group(1)))
                        break
            elif ex.type == "json":
                try:
                    doc = json.loads(body)
                except Exception:
                    doc = None
                if doc is not None:
                    for p in ex.json_paths:
                        v = _json_get(doc, p)
                        if v is not None:
                            vals.append(str(v))
                            break
            elif ex.type == "kval":
                headers = [ln.split(":", 1) for ln in
                           headers_text.splitlines() if ":" in ln]
                for k in ex.kvals:
                    found = False
                    for hk, hv in headers:
                        if hk.strip().lower() == k.strip().lower():
                            vals.append(hv.strip())
                            found = True
                            break
                    if not found:      # cookie style k=v in headers/body
                        mo = re.search(
                            rf"{re.escape(k)}=([^;\s\"]+)", headers_text)
                        if mo:
                            vals.append(mo.group(1))
            elif ex.type == "word":
                for w in ex.words:
                    if w in text:
                        vals.append(w)
                        break
        except Exception:
            continue
        if vals:
            name = ex.name or f"extract{len(internal) + len(visible)}"
            if ex.internal:
                internal[name] = vals[0]
            else:
                # named extractors show "name=value"; nameless show the value
                visible.append(f"{name}={vals[0][:80]}" if ex.name
                               else vals[0][:80])
    return internal, visible


# ------------------------------------------------------------------ runner
async def _send(client: httpx.AsyncClient, url: str, rq: NRequest,
                headers: dict, body: str) -> tuple[int, str, str, bytes]:
    req = client.build_request(rq.method, url,
                               headers=headers or None,
                               content=body.encode() if body else None)
    resp = await client.send(req, follow_redirects=rq.redirects)
    content = resp.content[:MAX_BODY]
    htext = "\n".join(f"{k}: {v}" for k, v in resp.headers.multi_items())
    return resp.status_code, htext, content.decode("utf-8", "replace"), content


def _cookie_hdr(jar: dict | None) -> str:
    return "; ".join(f"{k}={v}" for k, v in (jar or {}).items())


async def run_template(t: NTemplate, targets: list[str], *,
                       timeout: float = DEFAULT_TIMEOUT, oob_url="",
                       on_result=None, transport=None,
                       cookies: dict | None = None) -> tuple[list[dict], list[dict]]:
    """Run one template against targets. Returns (findings, skips)."""
    findings: list[dict] = []
    skips: list[dict] = []
    if t.needs_oob and not oob_url:
        return [], [{"template": t.id,
                     "reason": "needs interactsh/OOB correlation "
                               "(not supported headless)"}]
    limits = httpx.Timeout(timeout)
    client_kw = {"verify": False, "timeout": limits,
                 "follow_redirects": False}
    if transport is not None:          # tests inject httpx.MockTransport
        client_kw["transport"] = transport
    async with httpx.AsyncClient(**client_kw) as client:
        for target in targets:
            ctx = _RunCtx()
            ctx.vars.update(base_vars(target))
            if oob_url:
                ctx.vars["oob_url"] = oob_url
            ctx.vars.update({k: render(v, ctx)
                             for k, v in t.variables.items()})
            hit = None
            for rq in t.requests:
                if rq.unsupported:
                    skips.append({"template": t.id,
                                  "reason": rq.unsupported})
                    continue
                for raw_path in rq.paths:
                    path = render(raw_path, ctx)
                    url = resolve_url(target, path, ctx.vars["RootURL"])
                    hdrs = {render(k, ctx): render(v, ctx)
                            for k, v in rq.headers.items()}
                    if cookies:
                        ck = _cookie_hdr(cookies)
                        if ck:
                            hdrs.setdefault("Cookie", "")
                            hdrs["Cookie"] = (hdrs["Cookie"] + "; " + ck
                                              ).strip("; ")
                    body = render(rq.body, ctx)
                    try:
                        status, htext, btext, content = await _send(
                            client, url, rq, hdrs, body)
                    except Exception as e:
                        skips.append({"template": t.id,
                                      "reason": f"{url}: {type(e).__name__}"})
                        continue
                    internal, visible = run_extractors(rq, htext, btext)
                    ctx.vars.update(internal)
                    matched, desc = request_matched(
                        rq, status, htext, btext, content)
                    if matched and hit is None:
                        hit = {"url": url, "status": status,
                               "desc": desc, "extracted": visible}
                        break
                if hit and rq.stop_at_first_match:
                    break
            if hit:
                f = _finding(t, hit)
                findings.append(f)
                if on_result:
                    try:
                        on_result(f)
                    except Exception:
                        pass
    return findings, skips


def _finding(t: NTemplate, hit: dict) -> dict:
    bits = [f"[nuclei:{t.id}] matched {', '.join(hit['desc'][:3])}"]
    if hit["extracted"]:
        bits.append("extracted " + "; ".join(hit["extracted"][:3]))
    if t.cve:
        bits.append(t.cve)
    sev = {"critical": "Critical", "high": "High", "medium": "Medium",
           "low": "Low", "info": "Info"}[t.severity]
    return {
        "severity": sev,
        "title": t.name[:160] or t.id,
        "detail": ("; ".join(bits) +
                   (f" — {t.description[:200]}" if t.description else "")
                   )[:1200],
        "url": hit["url"],
        "template": t.id,
    }


async def run_nuclei(templates: list[NTemplate], targets: list[str], *,
                     concurrency: int = 6, delay: float = 0.0,
                     timeout: float = DEFAULT_TIMEOUT, oob_url="",
                     on_result=None, cancel: asyncio.Event | None = None,
                     progress: dict | None = None,
                     transport=None, cookies: dict | None = None
                     ) -> tuple[list[dict], dict]:
    """Run many templates × targets. Returns (findings, stats).

    `oob_url` may be a string or a callable `(template) -> str` — the
    callable form mints a fresh correlated payload per template so
    OOB callbacks attribute back to the exact template that fired them.
    """
    sem = asyncio.Semaphore(max(1, min(concurrency, 20)))
    findings: list[dict] = []
    stats = {"templates": len(templates), "targets": len(targets),
             "runs": 0, "hits": 0, "skipped_oob": 0, "errors": 0,
             "started": time.time()}
    done = 0

    async def one(t: NTemplate):
        nonlocal done
        if cancel is not None and cancel.is_set():
            return
        async with sem:
            if cancel is not None and cancel.is_set():
                return
            if delay:
                await asyncio.sleep(delay)
            try:
                f, skips = await run_template(
                    t, targets, timeout=timeout,
                    oob_url=(oob_url(t) if callable(oob_url) else oob_url),
                    on_result=on_result,
                    transport=transport,
                    cookies=cookies)
            except Exception:
                stats["errors"] += 1
                f, skips = [], []
            stats["runs"] += 1
            findings.extend(f)
            stats["skipped_oob"] += sum(
                1 for s in skips if "interactsh" in s.get("reason", ""))
            done += 1
            if progress is not None:
                progress.update(done=done, total=len(templates),
                                hits=len(findings))

    await asyncio.gather(*(one(t) for t in templates))
    stats["hits"] = len(findings)
    stats["seconds"] = round(time.time() - stats.pop("started"), 1)
    return findings, stats
