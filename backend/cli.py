"""
Headless myproxy — scan a URL from the terminal, no browser, no console.

    myproxy scan --url https://target.app/item?id=7 --format sarif -o mpx.sarif
    myproxy scan --url https://target.app/ --fail-at high
    myproxy serve                      # same as `python -m backend.main`

Built for CI/CD: the SARIF output drops straight into GitHub's Security tab
(actions/upload-artifact or code-scanning upload), exit code 1 means
"findings at/above --fail-at", and nothing touches the console DB.

Authorised use only — run it against systems you have permission to test.
"""
import argparse
import asyncio
import json
import os
import sys
import time
from urllib.parse import urlsplit

from .active import PROBES, FLOW_PROBES, run_scan
from . import nuclei as nuclei_engine
from . import macro as macro_engine
from .repeater import RequestParseError, parse_raw
from .sarif import build_sarif

UA = "myproxy/4.0 (+authorized-testing)"


def build_raw(url: str, headers: list[str] | None = None,
              cookie: str | None = None) -> str:
    """A raw request template from a URL — repeater.parse_raw format."""
    u = urlsplit(url if "://" in url else "https://" + url)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    lines = [f"GET {path} HTTP/1.1", f"Host: {u.netloc}",
             f"User-Agent: {UA}", "Accept: */*", "Connection: close"]
    seen_host = False
    for h in headers or []:
        if ":" in h:
            k, _, v = h.partition(":")
            if k.strip().lower() == "host":
                seen_host = True
            lines.append(f"{k.strip()}: {v.strip()}")
    if cookie:
        lines.append(f"Cookie: {cookie}")
    return "\n".join(lines) + "\n\n"


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def to_markdown(url: str, findings: list, seconds: float) -> str:
    out = [f"# myproxy scan report", "",
           f"* Target: `{url}`",
           f"* Findings: **{len(findings)}**  "
           f"* Duration: {seconds:.1f}s", ""]
    if not findings:
        out.append("No findings — either clean, or out of reach headless "
                   "(authenticated areas need the console + cookie jar).")
        return "\n".join(out)
    out.append("| Severity | Finding | Detail |")
    out.append("|---|---|---|")
    for f in findings:
        det = (f.get("detail", "") or "").replace("|", "\\|")[:220]
        tit = (f.get("title", "") or "").replace("|", "\\|")
        out.append(f"| {f.get('severity','?')} | {tit} | {det} |")
    return "\n".join(out)


async def cmd_scan(args) -> int:
    raw = build_raw(args.url, args.header, args.cookie)
    try:
        method, url, headers, body = parse_raw(raw, args.scheme)
    except RequestParseError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not scope_allows(url):
        print("error: target host is not in your allow-list "
              "(--allow host1,host2 authorises headless targets). "
              "This guard stops CI jobs from wandering off-scope.",
              file=sys.stderr)
        return 2

    async def on_result(f):
        if args.verbose:
            print(f"  [{f.get('severity','?'):>7}] {f.get('title','')}")

    # ---- login macro (headless authenticated scanning) -----------------
    jar = None
    reauth = None
    if args.login_macro:
        name, mreqs, mexpect = macro_engine.macro_from_json(
            open(args.login_macro, encoding="utf-8").read())
        print(f"macro: {name} ({len(mreqs)} request(s))")
        res = await macro_engine.run_macro(mreqs, args.scheme or "https",
                                           mexpect)
        if not res["ok"]:
            print(f"error: login macro failed — {res['reason']}",
                  file=sys.stderr)
            return 2
        jar = res["cookies"]
        print(f"macro: ok — {len(jar)} cookie(s) harvested")
        reauth = macro_engine.ReauthProvider(mreqs, args.scheme or "https",
                                             mexpect)

    t0 = time.monotonic()
    probes = [p for p in (args.probes or "").split(",") if p] or None
    findings = await run_scan(raw, args.scheme, probes,
                              max(1, min(args.concurrency, 10)),
                              max(0.0, args.delay), on_result,
                              reauth=reauth, extra_cookies=jar,
                              impersonate=(args.impersonate or "").strip() or None)

    # ---- Nuclei templates (optional) -----------------------------------
    nstats = None
    if args.nuclei_templates:
        templates, problems = nuclei_engine.load_templates(
            args.nuclei_templates)
        for p in problems:
            if args.verbose:
                print(f"  [template] {p['file']}: {p['error']}",
                      file=sys.stderr)
        sel = nuclei_engine.filter_templates(
            templates, tags=args.nuclei_tags, severity=args.nuclei_severity)
        print(f"nuclei: {len(templates)} template(s) loaded, {len(sel)} "
              f"selected, {len(problems)} skipped-bad")

        def on_n(f):
            if args.verbose:
                print(f"  [{f.get('severity', '?'):>7}] "
                      f"{f.get('title', '')}")

        nf, nstats = await nuclei_engine.run_nuclei(
            sel, [url], concurrency=max(1, min(args.concurrency, 10)),
            delay=max(0.0, args.delay), on_result=on_n,
            oob_url=os.environ.get("MYPROXY_OOB_URL", ""),
            cookies=jar)
        findings.extend(nf)

    seconds = time.monotonic() - t0

    fmt = args.format
    if fmt == "sarif":
        doc = json.dumps(build_sarif(
            [{**f, "url": url, "host": urlsplit(url).netloc}
             for f in findings]), indent=2)
    elif fmt == "json":
        doc = json.dumps({"url": url, "seconds": round(seconds, 1),
                          "findings": findings}, indent=2)
    elif fmt == "md":
        doc = to_markdown(url, findings, seconds)
    else:
        print(f"error: unknown --format {fmt}", file=sys.stderr)
        return 2

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(doc)
        print(f"wrote {args.out} ({len(findings)} findings, {seconds:.1f}s)")
    else:
        print(doc)

    if args.fail_at:
        cutoff = SEV_ORDER.get(args.fail_at.lower())
        if cutoff is not None:
            hit = [f for f in findings
                   if SEV_ORDER.get((f.get("severity") or "info").lower(), 9)
                   <= cutoff]
            if hit:
                print(f"FAIL: {len(hit)} finding(s) at/above "
                      f"{args.fail_at}", file=sys.stderr)
                return 1
    return 0


def scope_allows(url: str) -> bool:
    """Headless guard: only explicitly allowed hosts (default: private nets +
    localhost + the HOST line's own host via --allow '*')."""
    if ALLOW_ALL:
        return True
    host = urlsplit(url).netloc.split(":")[0].lower()
    if not ALLOWED:
        import ipaddress
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_private or ip.is_loopback
        except ValueError:
            return host in ("localhost",)
    return host in ALLOWED


VERDICT_ORDER = {"vulnerable": 0, "suspicious": 1, "not_vulnerable": 2,
                 "error": 3}


async def cmd_smuggle(args) -> int:
    """myproxy smuggle — raw-socket CL.TE / TE.CL / CL.CL / TE-obfuscation /
    H2.CL probes. Exit 1 = at least one VULNERABLE verdict (CI-able)."""
    from . import smuggle as smuggle_engine
    url = args.url if "://" in args.url else "http://" + args.url
    if not scope_allows(url):
        print("error: target host is not in your allow-list "
              "(--allow host1,host2 authorises headless targets).",
              file=sys.stderr)
        return 2
    probes = [p for p in (args.probes or "").split(",") if p] or None

    def on(r):
        if args.verbose:
            print(f"  [{r['verdict']:>15}] {r['probe']:20s} {r['ms']:5d}ms  "
                  f"{r['detail'][:110]}")

    print(f"smuggle: probing {url} (timeout {args.timeout}s per probe)")
    results = await smuggle_engine.run_smuggle(url, probes=probes,
                                               timeout=args.timeout,
                                               on_result=on)
    for r in results:
        mark = {"vulnerable": "!!", "suspicious": " ?"}.get(r["verdict"], "  ")
        print(f"  {mark} {r['probe']:20s} {r['verdict']:15s} {r['ms']:5d}ms  "
              f"{r['detail'][:120]}")
    worst = smuggle_engine.worst_verdict(results)
    print(f"verdict: {worst}")
    if worst == "vulnerable":
        print("FAIL: request smuggling detected — confirm manually before "
              "reporting (see the evidence in --verbose)", file=sys.stderr)
        return 1
    return 0


ALLOWED: set[str] = set()
ALLOW_ALL = False


def _load_json_or_yaml(path: str):
    """Read a .har / OpenAPI / Postman file (JSON, or YAML for specs)."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        import yaml
        return yaml.safe_load(text)
    except ImportError:
        raise SystemExit("error: file is not JSON and PyYAML is not "
                         "installed (pip install pyyaml)")


def _cmd_import_har(args) -> int:
    from . import db as _db, harimport
    try:
        har = _load_json_or_yaml(args.file)
    except OSError as e:
        print(f"error: cannot read {args.file}: {e}", file=sys.stderr)
        return 2
    _db.init()
    out = harimport.import_har(har)
    if "error" in out:
        print(f"error: {out['error']}", file=sys.stderr)
        return 2
    print(f"imported {out['imported']} flow(s) "
          f"({out['skipped']} skipped, {out['entries']} entries) "
          f"into {os.environ.get('MYPROXY_DB', 'project.db')}")
    for err in out.get("errors", []):
        print(f"  [entry] {err}", file=sys.stderr)
    return 0


def _cmd_import_spec(args) -> int:
    from . import db as _db, apispec
    try:
        spec = _load_json_or_yaml(args.file)
    except OSError as e:
        print(f"error: cannot read {args.file}: {e}", file=sys.stderr)
        return 2
    _db.init()
    out = apispec.import_spec(spec, args.base_url)
    if "error" in out:
        print(f"error: {out['error']}", file=sys.stderr)
        return 2
    print(f"format: {out['format']} — {out['endpoints']} operation(s) "
          f"imported for host(s): "
          + ", ".join(f"{h} ({n})" for h, n in out.get("hosts", {}).items()))
    for note in out.get("notes", []):
        print(f"  note: {note}")
    return 0


def main(argv=None) -> int:
    global ALLOWED, ALLOW_ALL
    ap = argparse.ArgumentParser(prog="myproxy",
                                 description="myproxy — intercepting "
                                             "proxy for authorized testing")
    sub = ap.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="run the proxy + console")
    serve.add_argument("--proxy-port", type=int, default=8080)
    serve.add_argument("--api-port", type=int, default=8000)

    scan = sub.add_parser("scan", help="headless active scan of one URL")
    scan.add_argument("--url", required=True)
    scan.add_argument("--scheme", default=None,
                      help="override scheme (default: from the URL)")
    scan.add_argument("--header", action="append", default=[],
                      metavar='"Name: value"')
    scan.add_argument("--cookie", default=None,
                      help="Cookie header value for authenticated scans")
    scan.add_argument("--login-macro", default=None,
                      metavar="FILE",
                      help="login-macro JSON (exported from the console's "
                           "Macros tab) — replayed before the scan and "
                           "replayed again automatically on 401/403")
    scan.add_argument("--format", default="sarif",
                      choices=["sarif", "json", "md"])
    # -o is documented in this file's docstring and in the README, and used
    # by the shipped GitHub workflow —  accepted only the long form.
    scan.add_argument("--out", "-o", default=None,
                      help="write report to a file")
    scan.add_argument("--probes", default="",
                      help=f"comma list; default all of "
                           f"{','.join(PROBES + FLOW_PROBES)}")
    scan.add_argument("--concurrency", type=int, default=4)
    scan.add_argument("--delay", type=float, default=0.15)
    scan.add_argument("--fail-at", default=None,
                      choices=["high", "medium", "low", "info"],
                      help="exit 1 when a finding at/above this severity "
                           "exists (CI gate)")
    scan.add_argument("--allow", default="",
                      help="comma list of hosts the scan may touch "
                           "(use * to allow anything — beware)")
    scan.add_argument("--nuclei-templates", default="",
                      help="Nuclei template dir/file (e.g. the official "
                           "nuclei-templates repo) — runs every matching "
                           "http template against the target and merges "
                           "findings into the report")
    scan.add_argument("--nuclei-tags", default="",
                      help="only run templates with any of these tags "
                           "(comma list)")
    scan.add_argument("--nuclei-severity", default="",
                      help="only run templates of these severities "
                           "(comma list, e.g. high,critical)")
    scan.add_argument("--impersonate", default="",
                      help="send probes with a real browser's TLS fingerprint "
                           "via curl_cffi (chrome/firefox/safari/edge) — for "
                           "targets that score clients by JA4/JA3")
    scan.add_argument("-v", "--verbose", action="store_true")

    smuggle = sub.add_parser(
        "smuggle", help="HTTP request smuggling probes "
                        "(CL.TE / TE.CL / CL.CL / TE-obfuscation / H2.CL)")
    smuggle.add_argument("--url", required=True)
    smuggle.add_argument("--timeout", type=float, default=6.0,
                         help="per-probe socket timeout (s)")
    smuggle.add_argument("--probes", default="",
                         help="comma list; default all: cl_te_timing,"
                              "te_cl_differential,cl_cl_dup,te_obfuscation,h2cl")
    smuggle.add_argument("--allow", default="",
                         help="comma list of hosts the probes may touch "
                              "(use * to allow anything — beware)")
    smuggle.add_argument("-v", "--verbose", action="store_true")

    ihar = sub.add_parser(
        "import-har", help="import a .har file (Chrome/Burp/ZAP/mitmproxy "
                           "export) into History — searchable, sendable "
                           "to every tool")
    ihar.add_argument("file", help="path to the .har file")

    ispec = sub.add_parser(
        "import-spec", help="import an OpenAPI 3 / Swagger 2 / Postman "
                            "collection into the Endpoints view")
    ispec.add_argument("file", help="path to the spec (.json/.yaml/.yml)")
    ispec.add_argument("--base-url", default="",
                       help="bind paths to this base URL when the spec "
                            "has no server/host (e.g. http://app.local:3000)")

    args = ap.parse_args(argv)
    if args.cmd == "serve":
        import os
        os.environ.setdefault("MYPROXY_PROXY_PORT", str(args.proxy_port))
        os.environ.setdefault("MYPROXY_API_PORT", str(args.api_port))
        from .main import run
        run()
        return 0

    if args.cmd == "import-har":
        return _cmd_import_har(args)
    if args.cmd == "import-spec":
        return _cmd_import_spec(args)

    ALLOW_ALL = "*" in [a.strip() for a in args.allow.split(",")]
    ALLOWED = {a.strip().lower() for a in args.allow.split(",") if a.strip()}
    if args.cmd == "smuggle":
        return asyncio.run(cmd_smuggle(args))

    # scan
    parts = urlsplit(args.url if "://" in args.url else "https://" + args.url)
    args.scheme = args.scheme or (parts.scheme or "https")
    return asyncio.run(cmd_scan(args))


if __name__ == "__main__":
    sys.exit(main())
