# myproxy

An intercepting proxy for **authorized** web security testing — a deliberately
better-than-Burp toolkit: all the daily-driver features, none of the license,
plus things Burp has never shipped built-in.

> ⚠️ **Use it legally.** Only point this at applications you own or have written
> permission to test. Practise on deliberately vulnerable labs (OWASP Juice Shop,
> DVWA, PortSwigger Web Security Academy). In Pakistan, testing systems without
> permission is an offence under the Prevention of Electronic Crimes Act 2016.

## Architecture

```
Browser ──► mitmproxy engine (:8080) ──► Target server
                  │  core.py hooks: scope, match&replace, intercept, save,
                  │  passive scan, discovery, WS capture, TLS passthrough
                  ▼
            project.db (SQLite + WAL + FTS5)  ◄── db.py
                  ▲
   FastAPI REST + WebSocket (:8000)  ◄── api.py
                  ▲
             the console (frontend/index.html)
```

Proxy and API share **one asyncio event loop** (`main.py`) so API handlers can
resume/kill paused flows. Either engine stopping shuts the other down.

## Core features

**Security of the tool itself**
- Host-header allowlist → DNS-rebinding defence
- Origin-header allowlist → drive-by CSRF from web pages cannot drive the API
- Same-origin only (no wildcard CORS), optional `MYPROXY_TOKEN`
- Rate limiting, CSP + nosniff headers, bounded WS queues
- No external CDN calls — fonts are local

## Pro-grade features, free

**OOB interactions (self-hosted Collaborator)** — blind SSRF, XXE and
blind SQLi never show their effects in a proxy; the target makes a SECOND
connection. myproxy runs its own listener (`:9999` by default): press
**🎯 Generate payload**, paste `http://<lan-ip>:9999/<token>` into the target, (set `MYPROXY_OOB_HOST` when the target can only reach loopback, e.g. localhost labs),
and watch the hit land live in the OOB tab — with a Host-header variant for
egress-restricted targets. No cloud service, no Pro license, no per-team
Collaborator server.

**Authorization Matrix** — the #1 most-installed Burp extension, native.
Paste 2–3 identities (name + their Cookie/Authorization header), right-click
any History request → *Auth Matrix this* → run. Every identity replays the
request; responses are diffed against the baseline (status delta, length
delta, body similarity). "BODY DIFFERS — same status" and "ACCESS GAINED" rows
are highlighted **hot** — that's your IDOR/BOLA shortlist.

**Retest mode** — the remediation round-trip Burp Pro never shipped.
Mark a baseline today → the customer ships patches → re-scan → **Retest diff**
splits findings into NEW / FIXED / UNCHANGED, each fingerprinted
`sha1(severity|title|host)` so it survives restarts and id churn.

**WebSocket fuzzing** — connect straight to a `ws://`/`wss://` endpoint
and fire candidate messages (template `{p}` placeholder, starter set built
in). Every reply is bucketed ECHO / ERROR / CLOSED / TIMEOUT / REPLY, so
reflected payloads and socket-crashing inputs surface instantly.

**Race conditions** — Turbo-Intruder-style synchronised bursts: N copies
of one request park on a gate and release in a single tick, optionally
repeated. The verdict banner reads "RACE SUSPECTED" when more requests
succeed than an idempotent endpoint would allow.

**GraphQL toolkit** — introspection into a readable schema plus the
three configuration probes that matter (field suggestions = schema leak,
batching = rate-limit bypass, GET-over-POST = CSRF). Paste a raw request from
History or just give it the URL.

**BYO-AI copilot** — any OpenAI-compatible endpoint, including a local
Ollama: set it once in Rules, then 🤖 **Explain** / 🤖 **Payloads** in History
and 🤖 **Summarize** in Issues. Your traffic goes only to YOUR endpoint —
nothing is shipped to a vendor.

**Drop-in checks** — extensibility without Jython: drop a `.py` with a
`check()` (passive) or `probe()` (active) function into `checks/` and it is
loaded — two commented examples ship in the box. Broken files are contained
and reported, never fatal; the console has a Reload button.

**headless scan + SARIF** — `myproxy scan --url https://target/ --format
sarif -o myproxy.sarif` runs the active scanner with no browser and writes
SARIF 2.1.0 that GitHub's Security tab renders natively. `--fail-at high`
gives CI a proper exit gate; a host allow-list (`--allow`) stops jobs from
wandering off-scope. The Issues tab has the same **SARIF** button.

**phone onboarding in 30 seconds** — the 📱 **Phone** button shows a QR;
scanning it opens a page that serves the CA certificate and the exact Wi-Fi
proxy settings. Mobile testing without the ceremony.

**Also:** WS frame interception (hold/edit/forward/drop, auto-release
after 5 min), cookie-jar auto-attach on Repeater/Intruder/Authz/Race, scanner
grown to 11 probes, HTTP/2 downgrade switch (`MYPROXY_HTTP2=0`).

## Try it: the OOB tab against a blind-SSRF lab

`examples/vuln_lab.py` is a deliberately vulnerable demo app (localhost-only,
banner on every page) whose `/fetch`, `/fetch-append` and `/fetch-header`
endpoints are **blind** SSRF sinks: the server makes the request, discards
everything, and answers a bare `202 {"status":"queued"}` — the only way to
see the callback is out-of-band. `examples/oob_demo.py` runs the whole
proof for you:

```bash
python examples/oob_demo.py          # against your running console
python examples/oob_demo.py --boot   # or fully self-contained on demo ports
```

It mints an OOB payload, fires four SSRF shapes and verifies each callback
lands in the OOB tab: a direct hit, a classic blind SSRF, the lab's own
path-appended variant (`/<token>/admin/health` — the token survives the
mangling) and the no-egress variant where the token travels only in the
`Host` header (`<token>.oob`). Exit code 0 = every callback landed.
Targets you have permission to test only.

## Nuclei templates — the community's checks, run by myproxy

myproxy parses and runs [Nuclei](https://github.com/projectdiscovery/nuclei)
YAML templates natively: same requests, matchers (word / status / regex /
binary / size / dsl) and extractors (regex / json / kval / word) as the
original engine — including multi-request templates where an internal
extractor feeds `{{variables}}` into the next request. Findings merge into
the same list as the built-in scanner: Issues view, reports, SARIF, CI gate.

A curated starter set ships in `nuclei-templates/`. For the full ~9,000
template community repo:

```bash
scripts/fetch_nuclei_templates.sh          # shallow-clones the official repo
myproxy scan --url http://target/ --nuclei-templates nuclei-templates-official \
             --nuclei-severity high,critical -o scan.sarif
```

In the console there is a dedicated **Nuclei** tab: target box, severity
chips (all/low+/med+/high+), tag filter, live template list with per-file
load problems (a broken template is visible, never silent), one-click run
with progress + findings, stop, and CSV export. The API mirrors Intruder's
async jobs:

| Method | Path | Purpose |
|---|---|---|
| GET  | `/api/nuclei/list` | Templates + load problems (`dir`, `tags`, `severity`, `ids`) |
| POST | `/api/nuclei/run` | `{urls, templates?, tags?, severity?, ids?, concurrency?, delay?}` → `{job}` |
| GET  | `/api/nuclei/{job}` | `{done, progress, count, findings, stats}` |
| POST | `/api/nuclei/{job}/stop` | Cancel at the next template boundary |
| GET  | `/api/nuclei/{job}/results.csv` | Findings as CSV |
| POST | `/api/smuggle/run` | `{url, timeout?, probes?}` → per-probe verdicts + worst (CL.TE / TE.CL / CL.CL / TE-obfuscation / H2.CL) |
| GET  | `/api/tlsfp` | Live JA4 client fingerprints + impersonation availability |

Honest scope: templates that need interactsh (out-of-band correlation),
or raw/flow/network/code blocks are loaded, listed, and skipped at run
time with a reason — nothing pretends to have run. The DSL evaluator is a
whitelisted AST walk (no `eval()` of template text, template-supplied
`__import__`/attribute tricks evaluate to False). Set
`MYPROXY_NUCLEI_DIR` to point the console at any template folder.
`scripts/e2e_nuclei.sh` runs the whole proof against the shipped lab.

## Login macros — authenticated scanning, auto-reauth

Record the login flow once (History → right-click → **Add to login macro**,
finish it in the **Macros** tab with an explicit success check), and myproxy
keeps every tool authenticated:

  * **Scanner** — mid-scan auto-reauth: a probe gets a 401/403 → the macro
    replays exactly ONCE (single-flight — 30 concurrent probes share one
    replay, 30 s cooldown) → every probe retries with the fresh jar.
  * **Intruder / Nuclei** — the macro replays at start; cookies are injected
    into every request (dropdown next to 🍪 jar / in the Nuclei target card).
  * **CLI** — export the JSON from the Macros tab:
    `myproxy scan --url … --login-macro lab-login.macro.json` — replayed
    before the scan AND again automatically when probes hit 401/403.

Success detection is explicit (`status` list / body `word` / `regex`) — with
no check configured, a run only counts when Set-Cookies were actually
harvested, because "the login POST returned 200" has lied to all of us.
Macros are scope-guarded (a macro touching an out-of-scope host is refused),
stored in SQLite, and every stored request keeps its exact raw form, so
What-You-Captured-Is-What-Replays.

| Method | Path | Purpose |
|---|---|---|
| GET    | `/api/macros` | List macros (name, requests, expect, scheme) |
| POST   | `/api/macros` | Save `{name, requests[], expect, scheme}` — scope-guarded |
| DELETE | `/api/macros/{id}` | Delete |
| POST   | `/api/macros/{id}/test` | Live replay → transcript + harvested jar |
| POST   | `/api/macros/from_history` | Build from captured flows `{name, ids[], expect}` |

`scripts/e2e_macro.sh` proves the whole story against the shipped lab:
scan the auth-only `/admin` **without** a macro → zero findings (the scanner
never gets past 401); the same request **with** the macro → probes 401,
macro replays mid-scan, retries with the fresh session, and the SQLi lands.

## HTTP request smuggling (CWE-444) — raw-socket probe suite

A desynced hop chain (one hop frames the body by **Content-Length**, the
next by **Transfer-Encoding: chunked**) lets one request shadow another —
cache poisoning, auth bypass, request queue theft. The **Smuggling** tab and
the `myproxy smuggle` CLI implement the Kettle (PortSwigger) methodology on
raw sockets:

| Probe | Oracle | Verdict |
|---|---|---|
| `cl_te_timing` | CL + `TE: chunked` with an incomplete chunk → a TE-framing hop stalls waiting for the terminator | delayed/absent response = desync potential |
| `te_cl_differential` | obfuscated TE + a smuggled request for a unique marker path + a normal follow-up on the same connection | response #2 IS the smuggled request's answer = **confirmed** |
| `cl_cl_dup` | two conflicting Content-Length headers | lenient acceptance = candidate |
| `te_obfuscation` | `Transfer-Encoding : chunked` (space before colon) + the timing payload | parser disagreement = desync potential |
| `h2cl` | HTTP/2 request whose declared content-length is shorter than the body sent | ALPN-gated; anomalies reported conservatively |

Honest by construction: timing stalls are labelled *potential*, only the
differential (or a stall + confirmation) claims **vulnerable**, a server that
closes the connection or rejects the leftover in-band is classified in-sync,
and suspected differentials are retested once before reporting. Detection
only — unique marker paths everywhere, nothing is ever poisoned.

`examples/smuggle_lab.py` ships two genuinely vulnerable labs in one process
(`:5056` CL.TE, `:5057` TE.CL, same topology as the PortSwigger labs) and
logs every request **both hops** see — `GET /_log` shows the smoking gun:

```bash
python examples/smuggle_lab.py &            # labs on :5056 / :5057
myproxy smuggle --url http://127.0.0.1:5056 -v   # exit 1 = vulnerable
curl -s http://127.0.0.1:5057/_log | python -m json.tool
```

API: `POST /api/smuggle/run` `{url, timeout?, probes?}` → per-probe verdicts
+ worst verdict; results stream live over the WebSocket. CLI gate: exit 1 on
any vulnerable verdict, so CI can fail on desyncs.

## JA4 client fingerprints + TLS impersonation (curl_cffi)

Every TLS ClientHello that passes the proxy is fingerprinted with **JA4**
(FoxIO spec, implemented in `backend/tlsfp.py` — no new dependencies):

  * **History** stamps each flow with the JA4 of the client that made it —
    browsers, curl, Burp, scanners and scripts each have a distinct,
    stable fingerprint, so "who is talking" is one glance away.
  * `GET /api/tlsfp` lists the live fingerprints (counts, sample SNI,
    human-readable breakdown: TLS version, SNI presence, ALPN).
  * **Repeater / Scanner / CLI** can flip the story the other way: pick
    *TLS: Chrome / Firefox / Safari / Edge* (or `--impersonate chrome`) and
    the request goes out through **curl_cffi** with a real browser's TLS
    fingerprint + HTTP/2 settings. WAFs that score clients by JA3/JA4 stop
    flagging the tooling — the probes are otherwise identical.

```bash
myproxy scan --url https://target/ --impersonate chrome -o scan.json
```

## GitHub Actions CI — `myproxy scan --format sarif`

`.github/workflows/myproxy-sarif.yml` ships ready-to-use: on every push/PR
plus a weekly cron it installs this repo as a CLI (`pip install -e .`),
boots the demo lab, scans it with `myproxy scan --format sarif -o
myproxy-N.sarif --fail-at high --allow ...`, uploads the SARIF as an
artifact AND to GitHub code scanning (`github/codeql-action/upload-sarif@v3`)
so every finding appears in the **Security** tab, and finally fails the job
when findings at/above the gate exist. Scan your own app instead via the
workflow's `targets` / `allow` / `fail_at` inputs (optional `TARGET_COOKIE`
secret for authenticated scans).

Prove it locally before you push — the sim runs the exact same commands:

```bash
scripts/ci_local_sim.sh                  # exit 1 = the gate would fail CI
FAIL_AT=none scripts/ci_local_sim.sh     # green path
```

The sim validates every SARIF file against the official SARIF 2.1.0 schema
(jsonschema, offline fallback to structural checks) and prints the alerts
exactly as code scanning would show them.

## Workflow layer

The scanner finds things; the workflow layer makes every finding and every captured byte
work harder. Five features, one loop:

### HAR import — traffic from any tool becomes myproxy traffic
Chrome DevTools, Firefox, Burp, ZAP, Caido, mitmproxy all export **HAR**.
History toolbar → **Import HAR** (or `myproxy import-har file.har`): every
entry becomes a first-class history row — full-text searchable (FTS5),
right-clickable into Repeater/Intruder/IDOR, timestamps and durations
preserved, tagged `har-import`.

### API spec import — OpenAPI 3 / Swagger 2 / Postman → Endpoints
Paste a spec (JSON or YAML) or drop the file in the **Endpoints** tab (or
`myproxy import-spec file.yaml --base-url http://app.local:3000`). Every
operation lands as a **method-level** row in the same table passive JS
discovery feeds — `{var}` server variables resolve to defaults, Postman
folders are walked recursively, `{{variables}}` stay literal. Click an
operation → Repeater prefilled with the real method.

### IDOR auto-probe — broken object-level authorization, automated
Right-click any request → **Send to IDOR**. myproxy finds every
identifier-shaped parameter (query, JSON/form body, path segments —
`id`, `uuid`, `order`, `invoice`…), then mines **History for other real
values** of the same param — the ids the app actually issued — and swaps
them all in (±1/±2/0/99999 for numerics, nil/max UUIDs, plus every
harvested value). Each response is diffed against the baseline:
`DATA DIFFERS`, `ACCESS GAINED`, `ENFORCED`, `IDENTICAL` — hot verdicts
land in Issues (→ SARIF + webhooks) automatically. Optionally replay every
value **as each Auth-Matrix identity** too.

### OOB correlation — every callback knows where it came from
OOB payloads are now minted **with an origin**: which request row, which
parameter, which Nuclei template. A callback lands in the OOB tab with a
*fired by* column naming its origin, and when the payload was planted on a
captured request the callback **becomes a High issue on that request by
itself** — blind SSRF proof flows into the report, SARIF and webhooks with
zero clicks. Nuclei runs needing interactsh now mint one correlated payload
per template instead of skipping.

### Webhooks — findings ping your team the moment they land
Issues tab → **Webhooks**: point it at a Slack or Discord incoming webhook
(or any generic endpoint — n8n, Zapier, your SIEM), pick a severity floor.
Every finding that enters the Issues table — passive scan, active scan,
Nuclei, IDOR probes, OOB callbacks — fires one event bus and pushes a
formatted message (fire-and-forget daemon thread; a dead webhook can never
slow a scan). **Send test** verifies the wiring in one click.

The loop, end to end (`scripts/e2e_workflow.sh`, 12 assertions):

```text
import a colleague's HAR → their user ids enrich IDOR harvest →
the IDOR probe finds /api/profile leaks another user's data →
the OOB payload planted on /fetch calls back and files its own issue →
both findings hit Slack before you finish reading the Issues tab
```

## Scanner and usability

**Active Scanner** — pick ONE captured request and probe its parameters with non-destructive checks (reflected XSS, SQL errors, path traversal, SSTI, open redirect, CRLF/header injection, reflection recon). Findings stream live over the WebSocket and merge into the shared Issues list and both reports. Scope-gated, request-capped, Stop button.

**Sitemap** — Burp's Target tab, but it grows from traffic you already generated: every host → path as a clickable tree with method/status/hit counts. No crawler, no extra requests.

**Cookies view** — every Set-Cookie ever seen, with Secure / HttpOnly / SameSite flags at a glance (missing flags raise passive issues automatically too).

**Vertical upgrades**
- Intercept can now **edit held RESPONSES** — status, headers and body the browser will receive
- Repeater has **named tabs persisted across restarts** (Burp loses them), response **Pretty** and sandboxed **Preview** rendering, Ctrl+Enter to send
- Intruder gained **payload processing** (upper/lower/MD5/SHA1/SHA256/Base64/URL-encode + prefix/suffix), **regex grep**, **built-in wordlists** loaded straight into a payload set, and **CSV export** of results
- History: **column sorting**, **checkbox multi-select** with bulk delete, **HAR/CSV export** (selected or whole session), **one-click response-body download**, **right-click context menu** with Send-to-Repeater/Intruder/Scanner/Comparer, copy URL/cURL, add host to scope
- Issues: severity filter, findings are clickable → jump straight to the flow, **HTML report** (self-contained, escaped, served with a `sandbox` CSP) alongside the Markdown report
- Decoder: Base64url, ROT13, binary, gzip, SHA-512, Unix↔date conversions
- Export everything: **HAR 1.2** (opens in Chrome DevTools/Charles/Burp) and flat CSV

**Ease of use (the Burp learning curve, removed)**
- **Command palette** — Ctrl+K jumps anywhere, arms intercept, exports, reports
- **First-run onboarding** — the 60-second setup, step by step
- **Help modal** — press `?` for shortcuts and the daily loop
- Every empty view tells you exactly what to do next

**Pro features**
- Intruder: **Sniper / Battering ram / Pitchfork / Cluster bomb**, streaming
  results over the WebSocket, a **Stop** button, and automatic **anomaly
  flagging** (baseline = most common status+length)
- **Full-text search** over bodies (SQLite FTS5) — instant, with a UI toggle
- **JWT tab**: decode (human-time exp/iat, expired badge), HS256 verify,
  re-sign with edited claims, and the classic **alg:none** attack
- **Secret/PII scanner**: AWS/Google/Slack keys, private key blocks, JWTs,
  Luhn-validated card numbers, credentials in responses, stack traces, SQL
  errors, internal IPs, emails
- **Passive endpoint discovery** from JS/JSON responses (LinkFinder-style, zero extra requests)
- **Match & Replace rules** (session handling lite) + **intercept URL filter**
- **TLS passthrough** per host (SNI regex) for certificate-pinned apps
- **WebSocket frame logging** with direction tags, live
- **Export** any request as cURL / Python httpx / raw
- **Markdown report** generation, one click
- **Stats dashboard**: totals, avg/p95 latency, status/host/method/mime
  breakdowns, requests-per-minute sparkline, slowest endpoints
- Notes + colour highlights per request, dedupe filter, pagination,
  pretty-printed responses, keyboard shortcuts (Ctrl+1-9, Ctrl+K)

## Sealed ledger

Two integrity features:

* **Sealed traffic store** — request/response bodies, headers and the full
  URLs (query strings included) are AES-256-GCM encrypted in the database
  under a 0600 key file (`.traffickey`) next to the DB. A copy of the
  database without the key reads as visible sentinels — a backup, a
  cloud-synced folder or a zip that left the machine carries no sessions
  and no raw wire. Reads unseal transparently (the row factory is the one
  decrypt choke point), the FTS index stays contentless and
  credential-redacted, so search works exactly as before. Older
  plaintext rows keep reading fine — migration happens at write time,
  never a destructive rewrite.
* **Interaction completeness ledger** — every captured interaction is
  hashed at capture time (one cheap INSERT; bodies enter only as their
  sha256) and every 64th interaction's Merkle root is Ed25519-signed into
  the Evidence Vault. Exports flush the pending window first and ship the
  digests; the shipped verifier recomputes each root and REFUSES any copy
  whose traffic records were removed — deleting history is now
  *provable*, so tail truncation of the traffic store
  is detectable.

## Agent firewall (TELOS)

myproxy's unique ground: everything an LLM AGENT sends or receives passes
this proxy, and every primitive needed to police it already existed here.
This release wires them together:

- **MCP-aware enforcement** — tool calls (MCP, Anthropic, OpenAI shapes)
  are parsed on the wire, checked against a per-agent capability manifest,
  denied at the proxy with a JSON-RPC error, and every decision becomes a
  signed `agent_action` receipt. Console: Agent firewall ▸ MCP.
- **Semantic injection detector** — char-trigram anchor similarity next
  to the regex shapes. Measured on a labelled corpus: regex recall 0.289
  → 0.622 combined, zero added false positives at 0.62
  (`scripts/semantic_bench.py`).
- **Streaming firewall** — SSE/NDJSON flow in real time AND get scanned
  incrementally: a sliding reassembly window catches drip-fragmented
  exfil (split secrets, split directives) across chunks and events.
  `MYPROXY_STREAM_SCAN=off|monitor|enforce`.
- **Stored-XSS crawler**, **time-based blind SQLi**,
  **active SSRF with OOB correlation** — three scanner upgrades, all in
  the probe catalogue.
- **Contract templates** — `read_only_scraper` / `api_tester`, one click
  to a signed TELOS contract.
- **Harm-meter dashboard** — per-agent harm history, charted.
- **Retention** — `MYPROXY_MAX_HISTORY` / `MYPROXY_MAX_DB_MB`, hourly
  prune, signed evidence.
- **Dependency audit + SBOM in CI**, **QUIC/HTTP-3 posture switch** with
  OS-firewall recipes (`scripts/quic_block.sh`), **latency bench**
  (`scripts/latency_bench.py`, +5.3 ms p50 measured on loopback).

Prove it: start the stack, then `python scripts/agent_check.py`
(23/0 live assertions). Full battery in `tests/test_agent_firewall.py`.

## Files

| File | Job |
|---|---|
| `backend/main.py`     | Starts proxy + API together, logging, pre-flight port check |
| `backend/core.py`     | mitmproxy addon: scope, M&R, intercept (HTTP + WS frames), save, scan, discover, WS capture, TLS passthrough |
| `backend/db.py`       | SQLite (WAL, migrations, FTS5, settings, ws_messages, endpoints, sitemap, cookies) |
| `backend/api.py`      | REST + WebSocket API + security middleware |
| `backend/scope.py`    | Include/exclude host regex rules (validated, persisted, quick-add) |
| `backend/scanner.py`  | Passive scanner + secrets/PII detection |
| `backend/active.py`   | Active scanner: 11 non-destructive probes (7 per-param + 4 whole-request), streaming findings |
| `backend/discover.py` | API endpoint extraction from JS/JSON |
| `backend/jwtutil.py`  | JWT decode/verify/re-sign/alg-none (stdlib) |
| `backend/exporter.py` | cURL / Python / raw / **HAR 1.2** / CSV builders |
| `backend/report.py`   | Markdown + HTML report builders |
| `backend/repeater.py` | Raw HTTP parse + resend (validated, follow-redirects) |
| `backend/intruder.py` | 4 attack modes, payload processing, streaming, cancellation, anomaly stats |
| `backend/oob.py`        | Self-hosted OOB listener (Collaborator replacement) |
| `backend/authmatrix.py` | Authorization Matrix: multi-identity replay + diff verdicts |
| `backend/retest.py`     | Baseline fingerprinting + NEW/FIXED/UNCHANGED diff |
| `backend/graphqlx.py`   | GraphQL introspection + configuration probes |
| `backend/race.py`       | Synchronised-burst race condition attacks |
| `backend/wsfuzz.py`     | Direct WebSocket fuzzer (wsproto, echo/close/error buckets) |
| `backend/aiclient.py`   | BYO-AI copilot (OpenAI-compatible endpoints) |
| `backend/checks.py`     | Drop-in checks loader (`checks/*.py`) |
| `backend/sarif.py`      | SARIF 2.1.0 exporter (GitHub Security tab) |
| `backend/cli.py`        | `myproxy serve` / `myproxy scan` headless CLI |
| `checks/`             | Your drop-in checks (2 commented examples included) |
| `examples/vuln_lab.py`  | Deliberately vulnerable demo app: CI scan target + blind-SSRF sinks (localhost-only) |
| `examples/oob_demo.py`  | OOB proof: fires 4 SSRF shapes at the listener, verifies every callback |
| `.github/workflows/`  | `myproxy-sarif.yml` — scan + Security-tab upload + `--fail-at` gate |
| `scripts/ci_local_sim.sh` | Runs the exact CI commands locally + SARIF 2.1.0 schema validation |
| `backend/decoder.py`  | 21 chainable encode/decode/hash/convert ops |
| `backend/comparer.py` | Line diff |
| `wordlists/`          | Payload lists for the fuzzer |
| `tests/`              | pytest suite |

## Run

```bash
pip install -r requirements.txt
python -m backend.main          # proxy :8080, API/UI :8000, OOB :9999
# or the CLI:  myproxy serve   /   myproxy scan --url https://target/ --format sarif
```

Then point a **separate Firefox test profile** (`firefox -P`) at proxy
`127.0.0.1:8080`, and for HTTPS visit `http://mitm.it` to install the CA
certificate. mitmproxy generates and manages the CA for you.

Binds to `127.0.0.1` only — never `0.0.0.0`. Environment overrides:
`MYPROXY_DB`, `MYPROXY_LOG`, `MYPROXY_PROXY_PORT`, `MYPROXY_API_PORT`,
`MYPROXY_TOKEN` (require a shared token on /api/*), `MYPROXY_RL_LIMIT`,
`MYPROXY_RL_WINDOW`, `MYPROXY_TRUSTED_HOSTS`, `MYPROXY_HTTP2` (=0 to disable
HTTP/2 to upstreams), `MYPROXY_OOB` (=0 to disable the OOB listener),
`MYPROXY_OOB_PORT` (default 9999), `MYPROXY_CHECKS_DIR`.

## API reference

| Method | Path | Purpose |
|---|---|---|
| GET    | `/api/history` | List flows (`q`, `body`, `band`, `highlight`, `dedupe`, `sort`, `direction`, `limit`, `offset`) |
| GET    | `/api/history/{id}` | Full request + response |
| PATCH  | `/api/history/{id}` | Set notes / highlight colour |
| DELETE | `/api/history/{id}` | Delete one flow |
| POST   | `/api/history/delete` | Bulk delete `{ids: [...]}` |
| GET    | `/api/history/{id}/export` | `?format=curl\|python\|raw` |
| GET    | `/api/history/{id}/response_body` | Download decoded response body |
| GET    | `/api/history.har` | Export session (or `?ids=1,2`) as HAR 1.2 |
| GET    | `/api/history.csv` | Export session (or `?ids=`) as CSV |
| POST   | `/api/clear` | Wipe the project |
| GET/POST | `/api/scope` | Read / set include+exclude regex rules |
| POST   | `/api/scope/add-host` | One-click scope add (`{host, exclude}`) |
| GET    | `/api/settings` | Intercept config, M&R rules, TLS passthrough, scope |
| POST   | `/api/intercept/toggle?on=true` | Arm/disarm (`&responses=true`) |
| GET    | `/api/intercept/queue` | Held flows (requests *and* editable responses) |
| POST   | `/api/intercept/{id}/forward` | Forward edited flow (req + resp fields) |
| POST   | `/api/intercept/{id}/drop` | Kill a held flow |
| POST   | `/api/intercept/drop-all` | Kill every held flow |
| POST   | `/api/wsintercept/toggle` | Arm WS frame intercept `{on, dirs:[c2s,s2c]}` |
| GET    | `/api/wsintercept/queue` | Held WebSocket frames |
| POST   | `/api/wsintercept/{hid}/forward` | Forward held frame (optional `{text}` edit) |
| POST   | `/api/wsintercept/{hid}/drop` | Discard a held frame |
| POST   | `/api/wsintercept/drop-all` | Drop every held frame |
| POST   | `/api/rules/mnr` | Match & replace rules |
| POST   | `/api/rules/intercept` | Intercept URL regex |
| POST   | `/api/rules/tls` | TLS passthrough SNI regexes |
| POST   | `/api/repeater/send` | Resend raw request (`follow_redirects`, `timeout`, `use_jar`) |
| GET/POST | `/api/repeater/tabs` | Saved Repeater tabs (survive restarts) |
| POST   | `/api/decoder`, `/api/decoder/smart` | Decode chains / smart guess |
| POST   | `/api/jwt/decode\|verify\|resign\|none` | JWT toolkit |
| POST   | `/api/comparer` | Line diff |
| POST   | `/api/intruder/start` | Start attack (`processor`, `prefix`, `suffix`, `grep`, `use_jar`) |
| GET    | `/api/intruder/{id}` | Attack status + results |
| GET    | `/api/intruder/{id}/results.csv` | Attack results as CSV |
| POST   | `/api/intruder/{id}/stop` | Cancel attack |
| GET    | `/api/wordlists`, `/api/wordlists/{name}` | Built-in payload lists |
| GET    | `/api/scan/probes` | Active-scan probe catalogue (11 probes, param + flow) |
| POST   | `/api/scan/start` | Active-scan one flow (`history_id`, `probes`) |
| GET    | `/api/scan/{id}` | Scan status + findings |
| POST   | `/api/scan/{id}/stop` | Cancel scan |
| GET    | `/api/sitemap` | Host→path tree from captured traffic |
| GET    | `/api/oob/status` | OOB listener status + recent interactions |
| POST   | `/api/oob/start\|stop\|token` | Control listener / mint a payload token (`{origin, history_id}` correlates) |
| GET    | `/api/oob/hits` | Recorded OOB interactions (with origin attribution) |
| POST   | `/api/har/import` | Import a HAR document → History rows |
| POST   | `/api/spec/import` | Import OpenAPI 3 / Swagger 2 / Postman (`{spec_text, base_url}`) → Endpoints |
| POST   | `/api/idor/analyze` | Find identifier-shaped params in a raw request |
| POST   | `/api/idor/run` | IDOR auto-probe (`{raw, param, location, harvest, identities, history_id}`) |
| GET/POST | `/api/hooks/config` | Webhook config (`{url, kind: slack\|discord\|generic, min_severity, enabled}`) |
| POST   | `/api/hooks/test` | Push a test message to the configured webhook |
| POST   | `/api/authz/run` | Authorization Matrix (`{raw, scheme, identities[], use_jar}`) |
| GET/POST | `/api/retest/baseline\|mark\|diff\|clear` | Retest round-trip |
| POST   | `/api/graphql/run` | GraphQL introspect + probes (`{url,headers}` or `{raw}`) |
| GET/POST | `/api/ai/config` | BYO-AI copilot settings (key returned masked) |
| POST   | `/api/ai/explain\|payloads\|summarize` | Copilot actions (`{history_id}`) |
| GET    | `/api/qr/onboard.png` | Phone-onboarding QR (CA + proxy settings) |
| GET    | `/api/qr/cert` · `/onboard` | CA download · the phone's setup page |
| POST   | `/api/race/start` → GET `/api/race/{id}` → POST `.../stop` | Race bursts + verdict |
| POST   | `/api/wsfuzz/start` → GET `/api/wsfuzz/{id}` → POST `.../stop` | WS fuzzing + buckets |
| GET    | `/api/report.sarif` | Findings as SARIF 2.1.0 |
| GET/POST | `/api/checks`, `/api/checks/reload` | Drop-in checks list / reload |
| GET    | `/api/cookies` | Aggregated cookies with flags |
| GET    | `/api/issues` | Passive+active findings (`?severity=`) |
| GET    | `/api/report.md`, `/api/report.html` | Download reports |
| GET    | `/api/endpoints` | Discovered API endpoints |
| GET    | `/api/wsmsg` | Captured WebSocket frames |
| GET    | `/api/stats` | Dashboard metrics |
| WS     | `/ws` | Live push: history, intercepted, ws frames, intruder/scan/race/wsfuzz findings, oob hits |

## Test

```bash
pip install -r requirements-dev.txt   # or: pip install -e ".[dev]"
python -m pytest -q
```

Field-proven: `scripts/field_drive.sh` runs a 16-phase operator journey
(browse → scope → scan → Repeater → JWT chain → macro → Intruder → IDOR →
OOB → race → nuclei → exports) against `examples/target_app.py` ("Acme
Shop", a realistic vulnerable storefront) and asserts the whole workflow —
26/26 green. `scripts/field_ui_drive.py` clicks the console in a real
browser and counts the clicks (11 for the full first-contact workflow).

For a full manual test, run OWASP Juice Shop locally and browse it through the
proxy: `docker run --rm -p 3000:3000 bkimminich/juice-shop`

## The console (frontend)

Single-file web console at **http://127.0.0.1:8000/** — plain HTML/CSS/JS,
no build step, no CDN calls, served behind a CSP.

Tabs: **History** (FTS search, sort, multi-select, context menu, HAR/CSV export + **HAR import**, 🤖 Explain/Payloads) · **Intercept** (request *and* response editors, drop-all) ·
**WebSocket** (log + *frame interception*: hold, edit, forward, drop) ·
**Repeater** (persisted tabs, Pretty/Preview, 🍪 cookie jar) · **Intruder** (4
modes, payload processing, wordlists, 🍪 jar, CSV) · **Scanner** (11 probes) ·
**Decoder** · **JWT** · **Comparer** · **OOB** (self-hosted Collaborator,
per-payload origin correlation) · **Auth Matrix** · **IDOR** (identifier
harvest + auto-probe) · **GraphQL** · **Race** · **WS Fuzz** ·
**Sitemap** (traffic-grown target tree) · **Endpoints** (passive discovery +
OpenAPI/Swagger/Postman import) · **Cookies** (flags at a glance) ·
**Issues** (passive + active, MD/HTML/SARIF reports, Retest strip, **Webhooks**,
🤖 Summarize) · **Stats** · **Rules** (M&R, TLS, AI copilot, drop-in checks) ·
**Scope** — plus the 📱 phone-QR button, the Ctrl+K command palette, `?` help
and first-run onboarding.

## Bundled assets & credits

`nuclei-templates/` ships a handful of community Nuclei templates (env-file
exposure, spring actuator, Apache CVE-2021-41773, server-header and
git-config disclosure, plus two lab-specific templates) used as *test
inputs* for the scanner's e2e battery — third-party content, not product
code; see the upstream projectdiscovery/nuclei-templates repository for
their source and licenses. `wordlists/common.txt` is a compact fuzz list.
`examples/` (including the fake ACME invoice PDFs) contains lab fixtures
only — nothing there is captured from real targets.
