"""
API spec import — OpenAPI 3 / Swagger 2 / Postman collections → Endpoints.

Burp's "Import OpenAPI" lives behind a license tier; Caido and Postman
lock collections to their cloud. myproxy reads the files you already have,
locally:

  * **OpenAPI 3.x** (`openapi: "3.x"`) — servers[0] + every path × method
    (`{var}` server variables resolve to their default),
  * **Swagger 2.0** (`swagger: "2.0"`) — host + basePath + schemes[0],
  * **Postman Collection v2.x** (`info.schema` mentions postman) — walked
    recursively through folders; `{{variables}}` stay literal so the row
    still reads as the template it is.

Every operation lands as a method-level row in the shared endpoints table
(the same table passive JS discovery feeds), so imported API surface and
discovered surface appear in ONE view, drive the same workflows
(copy path → Repeater/Intruder/IDOR, scan targets, search).

Nothing is sent anywhere — import is purely local parsing.
"""
from urllib.parse import urlsplit

from . import db

HTTP_METHODS = {"get", "put", "post", "delete", "options", "head",
                "patch", "trace"}


def detect(spec: dict) -> str:
    """Best-effort format sniff: openapi3 | swagger2 | postman | ''."""
    if not isinstance(spec, dict):
        return ""
    if isinstance(spec.get("openapi"), str) and\
            spec["openapi"].startswith("3"):
        return "openapi3"
    if isinstance(spec.get("swagger"), str) and\
            spec["swagger"].startswith("2"):
        return "swagger2"
    info = spec.get("info") or {}
    schema = str(info.get("schema") or "")
    if "postman" in schema.lower() or\
            ("item" in spec and "request" not in spec):
        return "postman"
    return ""


def _base_from_url(url: str) -> tuple[str, str]:
    """URL → (host, scheme) with sensible fallbacks."""
    try:
        u = urlsplit(url if "://" in url else "http://" + url)
        host = u.netloc or u.path.split("/")[0]
        return host, (u.scheme or "http").lower()
    except ValueError:
        return "", "http"


def _resolve_server(server: str, variables: dict) -> str:
    """OpenAPI server URL with {variables} → defaults."""
    for name, var in (variables or {}).items():
        default = var.get("default", "") if isinstance(var, dict) else str(var)
        server = server.replace("{" + name + "}", str(default))
    return server


def _openapi3(spec: dict, base_url: str) -> tuple[list[tuple[str, str]], list[str]]:
    pairs: list[tuple[str, str]] = []
    servers = spec.get("servers") or []
    if base_url:
        base = base_url
    elif servers:
        s0 = servers[0] or {}
        base = _resolve_server(s0.get("url", ""), s0.get("variables"))
    else:
        base = ""
    host, _ = _base_from_url(base) if base else ("", "")
    notes = []
    if not host:
        notes.append("no server URL and no --base-url — rows stored with "
                     "host '' (import again with a base URL to bind them)")
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for m in item:
            if m.lower() in HTTP_METHODS and isinstance(item[m], dict):
                pairs.append((path, m.upper()))
    return pairs, notes


def _swagger2(spec: dict, base_url: str) -> tuple[list[tuple[str, str]], list[str]]:
    pairs: list[tuple[str, str]] = []
    if base_url:
        host, _ = _base_from_url(base_url)
    else:
        host = spec.get("host") or ""
    if not host:
        return [], ["swagger spec has no host and no --base-url given"]
    base_path = spec.get("basePath") or ""
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for m in item:
            if m.lower() in HTTP_METHODS and isinstance(item[m], dict):
                pairs.append((base_path.rstrip("/") + path, m.upper()))
    return pairs, []


def _postman_url_target(url) -> tuple[str, str]:
    """Postman request.url (str | dict) → (host, path)."""
    if isinstance(url, str):
        raw = url
        try:
            u = urlsplit(raw if "://" in raw else "http://" + raw)
            return u.netloc, (u.path or "/")
        except ValueError:
            return "", raw
    if isinstance(url, dict):
        raw = url.get("raw") or ""
        if raw:
            return _postman_url_target(raw)
        host = ".".join(url.get("host") or []) if isinstance(
            url.get("host"), list) else (url.get("host") or "")
        path = "/" + "/".join(str(p) for p in url.get("path") or [])
        return host, path or "/"
    return "", "/"


def _walk_postman(items, pairs, hosts):
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if item.get("item"):
            _walk_postman(item["item"], pairs, hosts)
            continue
        req = item.get("request")
        if isinstance(req, str):                    # legacy shorthand
            host, path = _postman_url_target(req)
            if host:
                pairs.append((path or "/", "GET"))
                hosts.add(host)
            continue
        if not isinstance(req, dict):
            continue
        host, path = _postman_url_target(req.get("url"))
        method = str(req.get("method") or "GET").upper()
        if host:
            pairs.append((path or "/", method))
            hosts.add(host)


def import_spec(spec: dict, base_url: str = "") -> dict:
    """Import any supported spec into the endpoints table. Returns stats."""
    fmt = detect(spec)
    if not fmt:
        return {"error": "unrecognized spec — not OpenAPI 3, Swagger 2, "
                         "or a Postman collection"}
    notes: list[str] = []
    hosts: set[str] = set()
    pairs: list[tuple[str, str]] = []

    if fmt == "openapi3":
        pairs, notes = _openapi3(spec, base_url)
        servers = spec.get("servers") or []
        if servers:
            hosts.add(_base_from_url(_resolve_server(
                (servers[0] or {}).get("url", ""),
                (servers[0] or {}).get("variables")))[0])
        if base_url:
            hosts = {_base_from_url(base_url)[0]}
    elif fmt == "swagger2":
        pairs, notes = _swagger2(spec, base_url)
        hosts = {(spec.get("host") or _base_from_url(base_url)[0]).strip()}
    else:
        _walk_postman(spec.get("item"), pairs, hosts)

    pairs = [(p if p.startswith("/") else "/" + p, m) for p, m in pairs]
    per_host: dict[str, int] = {}
    total = 0
    host_list = sorted(h.strip("/") for h in hosts if h) or [""]
    for h in host_list:
        db.upsert_method_endpoints(h, pairs, source=fmt)
        per_host[h or "(none)"] = len(pairs)
        total += len(pairs)
    return {"format": fmt, "endpoints": total, "hosts": per_host,
            "notes": notes}
