"""
Repeater  — send a single, hand-edited request to the server and show the
response.

 additions: request-line validation (malformed input raises RequestParseError
which the API turns into a friendly 400 instead of a 500) and a
follow-redirects option.

verify=False is intentional: test targets (local labs) often use self-signed
certificates. Only point this at your own applications.
"""
import time

import httpx


class RequestParseError(ValueError):
    """Raised when a raw HTTP request cannot be parsed."""


def parse_raw(raw: str, scheme: str = "https"):
    """
    Turn a raw HTTP request string into (method, url, headers, body).

    Example input:
        POST /login HTTP/1.1
        Host: site.local
        Content-Type: application/x-www-form-urlencoded

        user=admin&pass=x
    """
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip()]
    if not lines:
        raise RequestParseError("empty request")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise RequestParseError(
            f"bad request line: {lines[0]!r} (expected 'METHOD /path HTTP/1.1')")
    method, path = parts[0], parts[1]

    headers = {}
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, _, v = ln.partition(":")
        k = k.strip()
        if not k:
            continue
        headers[k] = v.strip()

    host = headers.get("Host", "")
    if not host:
        raise RequestParseError("missing Host header")
    # httpx sets Content-Length itself from the body we pass.
    headers.pop("Content-Length", None)
    headers.pop("content-length", None)
    url = f"{scheme}://{host}{path}"
    return method, url, headers, body


async def send(raw: str, scheme: str = "https", through_proxy: str | None = None,
               follow_redirects: bool = False, timeout: int = 30,
               cookie_header: str | None = None,
               impersonate: str | None = None) -> dict:
    """
    Send one request. If `through_proxy` is set (e.g. http://127.0.0.1:8080),
    the request also lands in HTTP history. `cookie_header` overrides the
    request's Cookie header after parsing — used by the cookie-jar auto-attach.

    `impersonate` sends the request through curl_cffi with a real
    browser's TLS fingerprint (JA4/JA3 + HTTP/2 settings): "chrome", "firefox",
    "safari", "edge" or any curl_cffi target (e.g. "chrome131"). WAFs that
    fingerprint TLS stop scoring us as a pentest tool. Only affects direct
    sends — proxy-chained requests keep httpx (mitmproxy re-signs upstream
    with its own stack anyway).
    """
    try:
        method, url, headers, body = parse_raw(raw, scheme)
    except RequestParseError as e:
        return {"response": f"Parse error: {e}", "status": 0, "length": 0, "ms": 0}
    if cookie_header:
        headers["Cookie"] = cookie_header

    if impersonate:
        return await _send_impersonated(method, url, headers, body, impersonate,
                                        follow_redirects, timeout)

    client_kw = {"verify": False, "follow_redirects": follow_redirects,
                 "timeout": timeout}
    if through_proxy:
        client_kw["proxy"] = through_proxy

    try:
        async with httpx.AsyncClient(**client_kw) as c:
            t0 = time.perf_counter()
            r = await c.request(method, url, headers=headers, content=body.encode())
            ms = int((time.perf_counter() - t0) * 1000)
    except Exception as e:
        return {"response": f"Error: {e}", "status": 0, "length": 0, "ms": 0}

    # httpx reports http_version WITH the "HTTP/" prefix — don't double it
    # (field-test finding: Repeater rendered "HTTP/HTTP/1.1 200 OK")
    ver = str(r.http_version).removeprefix("HTTP/")
    head = f"HTTP/{ver} {r.status_code} {r.reason_phrase}\n"
    head += "\n".join(f"{k}: {v}" for k, v in r.headers.multi_items())
    return {
        "response": head + "\n\n" + r.text,
        "status": r.status_code,
        "length": len(r.content),
        "ms": ms,
    }


async def _send_impersonated(method: str, url: str, headers: dict, body: str,
                             impersonate: str, follow_redirects: bool,
                             timeout: int) -> dict:
    """Same contract as send() but over curl_cffi with a browser TLS stack."""
    try:
        from curl_cffi.requests import AsyncSession
    except ImportError:
        return {"response": "Error: curl_cffi is not installed — "
                            "pip install curl_cffi (TLS impersonation off)",
                "status": 0, "length": 0, "ms": 0}
    try:
        t0 = time.perf_counter()
        async with AsyncSession(impersonate=impersonate, verify=False,
                                timeout=timeout,
                                allow_redirects=follow_redirects) as s:
            r = await s.request(method, url, headers=dict(headers),
                                data=body.encode() if body else None)
        ms = int((time.perf_counter() - t0) * 1000)
    except Exception as e:
        return {"response": f"Error: {e}", "status": 0, "length": 0, "ms": 0}
    ver = str(getattr(r, 'http_version', '1.1')).removeprefix("HTTP/")
    head = f"HTTP/{ver} {r.status_code}\n"
    head += "\n".join(f"{k}: {v}" for k, v in r.headers.items())
    text = ""
    try:
        text = r.text
    except Exception:
        text = (r.content or b"").decode("utf-8", "replace")
    return {
        "response": head + "\n\n" + text,
        "status": r.status_code,
        "length": len(r.content or b""),
        "ms": ms,
        "impersonated": impersonate,
    }
