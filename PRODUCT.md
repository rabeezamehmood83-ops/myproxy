# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
Students learning web security testing, using myproxy as a free alternative to Burp Suite. They run it locally against deliberately vulnerable practice labs (OWASP Juice Shop, DVWA, PortSwigger Web Security Academy), often while following a course or write-up, and are still learning what each tool (Repeater, Intruder, Scanner, Decoder) is for.

## Product Purpose
myproxy is an intercepting proxy for authorized web security testing: capture browser traffic, inspect and edit it, replay and fuzz requests, and collect findings into a report. Success means a student can go from "proxy set up" to understanding and exploiting a lab vulnerability without paying for a licence or installing extensions.

## Positioning
Free and local, with daily-driver Burp features plus things Burp does not ship built-in: body full-text search, persistent Repeater tabs, cookie-jar auto-attach, intruder anomaly flagging, live stats, passive endpoint discovery, sitemap from captured traffic.

## Operating Context
Runs on the student's own machine: mitmproxy engine on 127.0.0.1:8080, FastAPI console on :8000, browser configured to use the proxy with the mitm CA installed. Sessions can be long; the console sits beside the target browser.

## Capabilities and Constraints
- Single self-contained `frontend/index.html` served by the backend.
- CSP: `default-src 'self'`; inline styles/scripts allowed; no external fonts, scripts or CDNs (offline and privacy safe). Use system font stacks only.
- All element IDs and class names used by the inline JavaScript must keep working.
- Tools: History, Intercept, WebSocket, Repeater, Intruder, Scanner, Decoder, JWT, Comparer, Sitemap, Endpoints, Cookies, Issues, Stats, Rules, Scope, plus the Evidence Era tools: Evidence Vault, Docket, Precision Scoreboard, Missions, Session Grants (agent firewall), Time Travel, plus the Sealed Ledger: encrypted-at-rest traffic (AES-256-GCM, key file 0600) and the interaction completeness ledger (per-interaction digests, Merkle-anchored into the signed vault every 64 interactions).

## Brand Commitments
Name: myproxy (lowercase). The "authorized testing only" notice must stay visible.

## Evidence on Hand
No testimonials, user counts or benchmarks exist; do not invent them.

## Product Principles
- Teach while you use: short plain explanations at the top of each tool stay.
- Legal and ethical use is part of the product, not a footnote.
- Dense traffic data must stay scannable; method, status and severity are read at a glance.
- Works fully offline.

## Accessibility & Inclusion
Keyboard driven (Ctrl+K palette, shortcuts). Keep visible focus, readable contrast for long sessions, and respect reduced motion.

## The Evidence Doctrine

Generation became free. Verification didn't. AI writes more code in a day than a
reviewer can read in a year, and security findings still die in issue trackers —
found, forgotten, re-found twenty years later. myproxy is the answer on this
tool's side of the wall: every finding is born into evidence, lives on a docket,
and ships as a test that fails while the bug is alive.

**Truth first.** Evidence is born where claims meet reality — the wire. Every
finding carries a signed, hash-chained interaction record; every confirmation,
every verification verdict, every grant decision lands in the append-only
Evidence Vault (Ed25519-signed, verifiable offline by anyone, forever).

**Instant.** Confirm, verify, export — each one click. The verification bundle
contains pytest tests, a zero-dependency verifier, a CI watchdog and the signed
evidence; drop it in a repo and the build turns red the day a bug returns.

**Teaches.** The Precision Scoreboard measures which detectors earn their noise
on YOUR targets; Missions turn an engagement into a checklist that fills itself
in from what really happened.

Rules the product lives by:
- Traffic is disposable, evidence is permanent. Clearing history never touches the vault.
- Credentials never travel. Exports and verifications carry no sessions; MPX_SESSION stays with its owner.
- Safe by construction. Every automated replay is locked to the finding's host and the current scope; anything else is refused before a socket opens.
- Sealed at rest. The raw wire is encrypted in the database; a copy of the DB without its key shows sentinels, never sessions.
- The notebook is complete. Every interaction is hashed at capture and Merkle-anchored into the vault — deleting traffic is provable.
- Borrow without holding. A session grant injects cookies at proxy time — the borrower never sees them; TTL, rate, byte budget and use count bound it; revoke kills it mid-flight.
