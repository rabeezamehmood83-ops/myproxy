# Running myproxy in VS Code

Everything — backend and frontend — is in this one `myproxy` folder.

## 1. Open the folder

In VS Code: **File → Open Folder…** and pick this `myproxy` folder.
When prompted, install the recommended **Python** extension.

## 2. Install Python

You need **Python 3.11+**. Check in the VS Code terminal
(**Terminal → New Terminal**):

```
python --version
```

## 3. Run it

Pick whichever is easiest:

### Option A — the F5 button (debugger)
Press **F5** (or Run → Start Debugging) and choose
**"Run myproxy (proxy + console)"**.

> First time only, install the dependencies once in the terminal:
> ```
> pip install -r requirements.txt
> ```

### Option B — the run script
In the VS Code terminal:

- **Windows:** `run.bat` (proxy 8080, console 8000), or `run.bat 8098 8008` to choose the ports.
  If a port is already taken, it tells you which program has it and stops.
- **macOS / Linux:** `bash run.sh`

These create a `.venv`, install dependencies, and start the app.

### Option C — plain commands
```
pip install -r requirements.txt
python -m backend.main
```

If a port is taken you now get a clear error — either stop the other
instance or: `MYPROXY_PROXY_PORT=8081 MYPROXY_API_PORT=8001 python -m backend.main`

## 4. Open the console

Once it says the proxy and console are up, open:

**http://127.0.0.1:8000**

## 5. Send traffic through it

In a **separate Firefox test profile** (`firefox -P`), set the network proxy to
`127.0.0.1:8080` (tick "Also use for HTTPS"). For HTTPS sites, visit
`http://mitm.it` with the proxy on and install the certificate. Then browse an
**in-scope** site you are allowed to test — requests stream into the console live.

The console walks you through this itself on first launch (onboarding overlay),
and pressing `?` in the console always shows shortcuts + the daily loop.

## 6. Try the workflow in 60 seconds

1. Browse the target — **History** fills up; **Sitemap** builds a host→path tree;
   **Cookies** maps every Set-Cookie with its flags (and feeds the 🍪 jar).
2. **Right-click any history row** → Send to Repeater / Intruder / Scanner /
   Comparer / **Auth Matrix** / **Race** / **GraphQL**, copy as cURL, or add the
   host to scope.
3. Select rows with the checkboxes for bulk delete / HAR / CSV export.
4. In **Repeater** or **Intruder**, tick **🍪 cookie jar** — the newest session
   cookies are attached automatically, no copy-paste.
5. In **Scanner**, pick a flow, keep the probe chips you want (7 per-parameter
   probes + 4 whole-request checks), **Start scan** — findings stream in and
   land in **Issues**.
6. On the **WebSocket** tab, flip **Intercept frames** to hold messages in
   flight — edit the text and Forward, or Drop it before the app sees it.
7. **PRO** rail group:
   - **OOB** — 🎯 Generate payload → plant it in the target → hits appear live
     (blind SSRF/XXE without Burp Collaborator).
   - **Auth Matrix** — add 2–3 identities (name + cookie), run, read the HOT rows.
   - **GraphQL** — paste the endpoint URL, introspect + 3 probes.
   - **Race** — paste a state-changing request, fire a synchronised burst.
   - **WS Fuzz** — paste a ws:// URL, use the starter payload set.
8. In **Issues**: **SARIF** downloads a GitHub-Security-tab file; **Retest →
   📌 Mark baseline** records today's findings for the next round; **🤖
   Summarize** asks your own AI endpoint (set it once in **Rules**).
9. Press **Ctrl+K** anytime for the command palette (jump, arm intercept,
   export, reports) and **📱 Phone** to onboard your phone via QR.

### Headless / CI

```
python -m backend.cli scan --url https://target/ --format sarif -o myproxy.sarif
python -m backend.cli scan --url https://target/ --fail-at high --allow target
```

Exit code 1 = findings at/above the threshold — a ready-made CI gate.

## 7. Run the tests

```
pip install -r requirements-dev.txt
python -m pytest -q
```

or use the **Testing** panel (flask icon) in the VS Code sidebar.

## Folder map

```
myproxy/
├─ .vscode/           VS Code run config + settings
├─ backend/           proxy engine, API, tools (see README)
├─ checks/            drop-in scan checks (2 commented examples)
├─ frontend/
│   └─ index.html     the console UI (served at :8000)
├─ wordlists/         payload lists for the fuzzer
├─ tests/             pytest suite (106 tests)
├─ requirements.txt / requirements-dev.txt
├─ run.bat / run.sh   one-click launchers
└─ README.md          full documentation
```

> **Authorized testing only.** Point this at systems you own or have written
> permission to test (OWASP Juice Shop, DVWA, PortSwigger labs are free legal targets).

## Sharing a session for review (redacted)

While myproxy is running, from the `myproxy` folder:

- **Windows:** `.venv\Scripts\python scripts\export_review.py`
- **macOS / Linux:** `.venv/bin/python scripts/export_review.py`

It writes `myproxy-review-<date>.zip` in the `myproxy` folder: every History row with
headers, issues, endpoints, cookies (names only), JA4 fingerprints, stats, scope/rules and
the last 1,500 log lines. Cookie, Authorization, API-key and token headers, sensitive
query/form/JSON values, JWTs, e-mail addresses and long opaque strings are replaced with
`‹redacted›` **before** anything is written. Bodies are left out unless you add `--bodies`.
Leave whole sites out with `--skip-host claude.ai` (repeatable). Nothing is uploaded; open
the zip and look before you share it.


## Agent firewall environment variables

| Variable | Default | Meaning |
|---|---|---|
| `MYPROXY_STREAM_SCAN` | `monitor` | Incremental scanning of SSE/NDJSON streams: `off`, `monitor` (evidence only), `enforce` (terminal `event: myproxy-blocked` frame + later chunks dropped) |
| `MYPROXY_MAX_HISTORY` | unset | Keep at most N history rows (boot + hourly prune; vault/docket/grants never pruned) |
| `MYPROXY_MAX_DB_MB` | unset | When the DB file exceeds this, drop the oldest 20 % of history and checkpoint the WAL |
| `MYPROXY_QUIC` | `strip` | `strip` removes alt-svc/alt-used in BOTH directions; `off` disables stripping (foot-gun, recorded) |
| `MYPROXY_QUIC_BLINDSPOT` | unset | Set to `acknowledge` to silence the boot warning about UDP/443 bypass (scripts/quic_block.sh closes it at the OS layer) |
| `MYPROXY_OOB_PORT` | `9999` | Out-of-band listener port (used by the SSRF probe's callbacks) |

MCP enforcement is configured at runtime, not env: console ▸ Agent
agent ▸ capability manifest, or `POST /api/mcp/manifest`
(`{"mode":"monitor|enforce","agents":{"*":{"default":"deny","tools":{
"fetch_url":{"allow":true,"hosts":["*.lab.local"],"arg_deny":["cmd"],
"max_args_bytes":4096,"rate_min":60}}}}}`). Without a manifest the
module is fully disabled.
