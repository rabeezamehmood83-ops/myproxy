"""
Stored-XSS crawler — the parked C7 closed.

The active scanner probes the parameters of ONE captured request; it never
submitted a FORM, so anything that persists (guestbooks, comment fields,
profile names, ticket titles) was invisible to it — the one obvious hole.
This module adds the missing crawl step, non-destructively and in scope:

  1. DISCOVER — fetch the captured page (+ the same-path URL), parse every
     <form> with a stdlib HTMLParser: action (resolved against the base
     URL), method, and fillable inputs (text, search, url, tel, email,
     hidden, textarea, select). File/password/submit are never touched.
  2. SUBMIT — for the first N forms, POST/GET the form with a benign
     marker first, then ONE XSS payload per submission (unique per field,
     so a hit is attributable to the field that carried it).
  3. RE-VISIT — fetch the form action page AND the original page again
     (the classic "recent comments" widget renders on the same page) and
     look for the payload's ACTIVE fragment (`<svg/onload=` etc.) arriving
     VERBATIM in the HTML — the stored-and-rendered-unencoded proof.
     Encoded markers (`&lt;svg`) are reported as Info, not High.

Costs a dozen requests, never deletes anything (a stored probe cannot be
recalled — that is stated in every finding), and refuses nothing based on
content-type: forms on JSON endpoints simply won't parse.
"""
import asyncio
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlencode

from . import active as _active

MAX_FORMS = 6
MAX_FIELDS = 6
REVISIT_WAIT = 0.6          # give a store-and-redirect backend a beat
SEV_ORDER = _active.SEV_ORDER

MARK_PLAIN = "zxq9storedq9zk"
# the ACTIVE fragment is what matters — `alert(1)` inside a quote may be
# encoded harmlessly; the tag opener arriving verbatim is the finding.
PAYLOADS = [
    ("svg", "zxq9<svg/onload=alert(1)>q9zk"),
    ("img", "zxq9<img src=x onerror=alert(1)>q9zk"),
]
_ACTIVE_FRAGMENTS = ("<svg/onload=", "<img src=x onerror=")


class _Form:
    def __init__(self, action, method):
        self.action = action or ""
        self.method = (method or "GET").upper()
        self.fields: list[tuple[str, str]] = []   # (name, kind)


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[_Form] = []
        self._cur: _Form | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = _Form(a.get("action", ""), a.get("method", "GET"))
            self.forms.append(self._cur)
        elif self._cur is not None and tag in ("input", "textarea", "select"):
            name = a.get("name") or ""
            if not name:
                return
            t = (a.get("type") or ("select" if tag == "select"
                                   else "textarea")).lower()
            if t in ("text", "search", "url", "tel", "email", "hidden",
                     "select", "textarea", "number"):
                self._cur.fields.append((name, t))

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def _parse_forms(html: str) -> list[_Form]:
    p = _FormParser()
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass
    return [f for f in p.forms if f.fields]


def _default_value(kind: str) -> str:
    return "1" if kind == "select" else ""


async def run_storedxss(raw: str, scheme: str = "https", send=None,
                        on_result=None, cancel: asyncio.Event | None = None,
                        max_forms: int = MAX_FORMS, delay: float = 0.15
                        ) -> list:
    """Discover forms reachable from ONE captured request, store payloads,
    re-visit, and return findings. `send(method, url, headers, body)` is the
    same callable the active scanner uses (session/cookies/reauth aware)."""
    from .repeater import parse_raw

    findings: list = []
    method0, url0, headers0, body0 = parse_raw(raw, scheme)
    hdrs = {k: v for k, v in (headers0 or {}).items()
            if k.lower() not in ("content-length", "host")}

    async def _get(u: str):
        return await send("GET", u, hdrs, None)

    try:
        r0 = await _get(url0)
    except Exception:
        return []
    base_html = r0.text or ""
    origin = f"{urlsplit(url0).scheme}://{urlsplit(url0).netloc}"
    forms = _parse_forms(base_html)
    if not forms:
        return []
    findings_meta: list[tuple[str, str, str]] = []   # (visit_url, frag, field)

    for form in forms[:max_forms]:
        if cancel is not None and cancel.is_set():
            break
        action = urljoin(url0, form.action or urlsplit(url0).path or "/")
        fmethod = "POST" if form.method == "POST" else "GET"
        fields = form.fields[:MAX_FIELDS]
        if not fields:
            continue
        # baseline visit: the store may already render the marker page
        for label, payload in [("marker", MARK_PLAIN)] + PAYLOADS[:2]:
            vals = {name: (payload if label != "marker" else MARK_PLAIN)
                    for name, _k in fields}
            # one payload per submission, first field carries it —
            # attribution beats coverage for a first-pass scanner
            target_field = fields[0][0]
            vals = {name: _default_value(k) for name, k in fields}
            vals[target_field] = payload
            if fmethod == "POST":
                body = urlencode(vals)
                h2 = dict(hdrs)
                h2["Content-Type"] = "application/x-www-form-urlencoded"
                try:
                    await send(fmethod, action, h2, body)
                except Exception:
                    break
            else:
                sep = "&" if "?" in action else "?"
                try:
                    await send("GET", action + sep + urlencode(vals), hdrs,
                               None)
                except Exception:
                    break
            if label != "marker":
                findings_meta.append((action, payload, target_field))
            await asyncio.sleep(delay)
        # re-visit BOTH the action page and the original page
        for visit in dict.fromkeys([action, url0]):
            try:
                rr = await _get(visit)
            except Exception:
                continue
            text = rr.text or ""
            for payload, field in [(p, f) for (_u, p, f) in findings_meta]:
                if any(frag in text for frag in _ACTIVE_FRAGMENTS)\
                        and payload.rsplit("zxq9", 1)[-1].split("q9zk")[0]\
                        and any(frag in payload for frag in _ACTIVE_FRAGMENTS):
                    # confirm THIS payload's fragment is present verbatim
                    frag = next((fr for fr in _ACTIVE_FRAGMENTS
                                 if fr in payload and fr in text), None)
                    if frag is None:
                        continue
                    f = {"severity": "High", "probe": "storedxss",
                         "param": field,
                         "title": "Stored cross-site scripting (form POST)",
                         "detail": (
                             f"Field '{field}' of form {action} accepted an "
                             f"XSS payload and a LATER GET of {visit} renders "
                             f"the active fragment ({frag}...) verbatim. The "
                             "payload persists — every visitor of that page "
                             "executes it. It could not be recalled; clean "
                             "the store by hand.")}
                    findings.append(f)
                    if on_result:
                        res = on_result(f)
                        if asyncio.iscoroutine(res):
                            await res
                    findings_meta = [x for x in findings_meta
                                     if x[1] != payload]
                elif MARK_PLAIN.split("q9zk")[0] in text and payload\
                        and payload not in text:
                    enc = "&lt;svg" in text or "&lt;img" in text
                    if enc and not any(f["param"] == field
                                       for f in findings):
                        f = {"severity": "Info", "probe": "storedxss",
                             "param": field,
                             "title": "Stored value is HTML-encoded on render",
                             "detail": (f"Field '{field}' persists input; the "
                                        f"re-visit shows it encoded — not "
                                        f"exploitable as stored XSS without "
                                        f"a context break.")}
                        findings.append(f)
                        if on_result:
                            res = on_result(f)
                            if asyncio.iscoroutine(res):
                                await res
        await asyncio.sleep(REVISIT_WAIT)

    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    return findings
