"""
GraphQL toolkit — introspection + configuration probes that Burp ships only
as third-party extensions (InQL et al.).

  introspect(url, headers)  — full schema dump (types, fields, args) via the
                              standard introspection query, pretty-printed.
  probes(url, headers)      — three high-signal configuration checks:
    suggestions   — "Did you mean" on a bogus field leaks the schema even
                    when introspection is disabled (Medium)
    batching      — an ARRAY of operations accepted in one request enables
                    brute-force / rate-limit bypass via aliases & batches (Medium)
    get_over_post — query accepted via GET is CSRF-prone for mutating
                    endpoints (Info)

All requests carry a unique marker so you can find them server-side.
"""
import json
import re

import httpx

from .repeater import RequestParseError, parse_raw

MARK = "mpxgql"
INTROSPECTION_Q = """
query IntrospectionQuery { __schema {
  queryType { name } mutationType { name } subscriptionType { name }
  types { kind name description
    fields { name description
      args { name defaultValue type { kind name ofType { kind name ofType { kind name } } } }
      type { kind name ofType { kind name ofType { kind name } } } } }
} }
"""


def _headers(h) -> dict:
    """Accept dict or raw header text ('Name: value' lines)."""
    if isinstance(h, dict):
        return {str(k): str(v) for k, v in h.items()}
    out = {}
    for ln in (h or "").split("\n"):
        if ":" in ln:
            k, _, v = ln.partition(":")
            out[k.strip()] = v.strip()
    return out


def parse_schema(data: dict) -> dict:
    """Compact the introspection response into {types:[...]} — pure, testable."""
    schema = (data or {}).get("data", {}).get("__schema")
    if not schema:
        return {"ok": False, "error": "introspection returned no __schema "
                "(disabled or not GraphQL)"}
    types = []
    for t in schema.get("types") or []:
        if t.get("name", "").startswith("__") or t.get("kind") in ("SCALAR",):
            continue
        fields = []
        for f in t.get("fields") or []:
            args = [f"{a['name']}: {_typename(a.get('type'))}"
                    + (f" = {a['defaultValue']}" if a.get("defaultValue") else "")
                    for a in f.get("args") or []]
            fields.append({"name": f.get("name"),
                           "type": _typename(f.get("type")),
                           "args": args})
        if fields or t.get("kind") in ("OBJECT", "INTERFACE", "UNION"):
            types.append({"kind": t.get("kind"), "name": t.get("name"),
                          "fields": fields})
    return {"ok": True,
            "query_type": (schema.get("queryType") or {}).get("name", "Query"),
            "mutation_type": (schema.get("mutationType") or {}).get("name"),
            "types": types}


def _typename(t) -> str:
    if not t:
        return "?"
    if t.get("kind") == "NON_NULL":
        return _typename(t.get("ofType")) + "!"
    if t.get("kind") == "LIST":
        return "[" + _typename(t.get("ofType")) + "]"
    return t.get("name") or "?"


def schema_text(parsed: dict) -> str:
    """Human-readable schema listing for the UI textarea."""
    if not parsed.get("ok"):
        return parsed.get("error", "no schema")
    lines = [f"# query root: {parsed.get('query_type')}"
             + (f", mutations: {parsed['mutation_type']}"
                if parsed.get("mutation_type") else "")]
    for t in parsed["types"]:
        if not t["fields"]:
            continue
        lines.append(f"\n{t['kind'].lower()} {t['name']} {{")
        for f in t["fields"]:
            args = ", ".join(f["args"]) if f["args"] else ""
            lines.append(f"  {f['name']}({args}): {f['type']}")
        lines.append("}")
    return "\n".join(lines)


async def introspect(url: str, headers=None, timeout: int = 20) -> dict:
    h = _headers(headers)
    h.setdefault("Content-Type", "application/json")
    try:
        async with httpx.AsyncClient(verify=False, timeout=timeout) as c:
            r = await c.post(url, json={"query": INTROSPECTION_Q}, headers=h)
    except httpx.HTTPError as e:
        return {"ok": False, "error": f"request failed: {e}"}
    try:
        return parse_schema(r.json())
    except ValueError:
        return {"ok": False,
                "error": f"not JSON (HTTP {r.status_code}) — is this a GraphQL endpoint?"}


async def probes(url: str, headers=None, timeout: int = 15) -> list:
    """Run the three configuration probes; return finding dicts."""
    h = _headers(headers)
    h.setdefault("Content-Type", "application/json")
    findings: list = []

    async with httpx.AsyncClient(verify=False, timeout=timeout,
                                 follow_redirects=False) as c:
        # 1 — field suggestions leak schema names
        try:
            q = {"query": "query { __" + MARK + "nonexistent { x } }"}
            r = await c.post(url, json=q, headers=h)
            txt = r.text
            if re.search(r"did you mean", txt, re.I):
                m = re.search(r"[Dd]id you mean[^\\\"]{0,120}", txt)
                findings.append({
                    "probe": "suggestions", "severity": "Medium",
                    "title": "GraphQL field suggestions enabled",
                    "detail": "The endpoint suggests valid field names on "
                              "errors ('" + (m.group(0)[:90] if m else "Did you mean")
                              + "…') — the schema is enumerable even with "
                              "introspection disabled."})
        except httpx.HTTPError:
            pass

        # 2 — operation batching accepted?
        try:
            batch = [{"query": "query { __typename }"},
                     {"query": "query { __typename }"},
                     {"query": "query { __typename }"}]
            r = await c.post(url, json=batch, headers=h)
            try:
                data = r.json()
                if isinstance(data, list) and len(data) == 3:
                    findings.append({
                        "probe": "batching", "severity": "Medium",
                        "title": "GraphQL query batching accepted",
                        "detail": "The endpoint accepted an ARRAY of 3 "
                                  "operations in one request. Batches (and "
                                  "aliases) allow brute-forcing and rate-limit "
                                  "bypass in a single round trip."})
            except ValueError:
                pass
        except httpx.HTTPError:
            pass

        # 3 — GET over POST
        try:
            r = await c.get(url, params={"query": "query { __typename }"}, headers=h)
            if r.status_code == 200 and "__typename" in r.text:
                findings.append({
                    "probe": "get_over_post", "severity": "Info",
                    "title": "GraphQL accepts GET requests",
                    "detail": "Queries execute over GET — combined with "
                              "cookies this makes operations CSRF-able and "
                              "shows up in access logs with full queries."})
        except httpx.HTTPError:
            pass

    return findings


async def run_from_raw(raw: str, scheme: str = "https") -> dict:
    """Accept a raw request template (Repeater-style) — testers already have
    GraphQL requests in history; reuse them instead of re-typing headers."""
    try:
        method, url, headers, body = parse_raw(raw, scheme)
    except RequestParseError as e:
        return {"ok": False, "error": f"bad request: {e}"}
    if body.strip():
        try:
            gql = json.loads(body).get("query", "")
        except ValueError:
            gql = ""
    else:
        gql = ""
    intro = await introspect(url, headers)
    probes_out = await probes(url, headers)
    return {"ok": intro.get("ok", False), "url": url,
            "sample_query": gql, "schema": intro,
            "probes": probes_out}
