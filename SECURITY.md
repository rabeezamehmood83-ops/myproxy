# Security Policy

## Scope

myproxy is an intercepting proxy and agent-perimeter platform for
**authorized** web security testing. This policy covers the product code
(`backend/`, `checks/`, `frontend/`), its packaging, and its documentation.
The operator is responsible for authorization of every target they point
the proxy at — that is a condition of using the tool, not a feature.

## Supported version

Only the latest release is supported. Older release zips are forensic archives, not supported builds.

## Reporting a vulnerability

Do **not** open a public issue for an exploitable finding. Use the
repository's private security advisory feature, or contact the maintainers
directly. Include: affected version, reproduction steps (a battery-style
test vector is ideal — see the doctrine below), and impact assessment.

Response targets: acknowledgment within 72 hours; a correction ships together
with the test that attacks it, and is re-attacked on the field, not
only in the lab.

## Hardening summary (claims, and where they are tested)

| Claim | Where |
| --- | --- |
| Proxy, API and OOB listener bind 127.0.0.1 only | `backend/main.py` (`PROXY_HOST`/`API_HOST`), OOB override is explicit |
| Shared API token required on every `/api/` route, timing-safe compare | `backend/api.py` middleware (`hmac.compare_digest`) |
| Rate limiting + request-body caps + security headers | `backend/api.py` middleware (`RL_BUCKETS`, `MAX_BODY`) |
| Keys are CSPRNG-generated (`secrets`), written 0600 at creation | `backend/seal.py`, `backend/vault.py`, `backend/grants.py`, `backend/ledger.py` |
| Key files self-heal to 0600 on every boot (stale key files) | `backend/main.py:harden_key_perms` (tests: `tests/test_release_hygiene.py`) |
| Evidence chain is Ed25519-signed, append-only, checkpoint cosigned | `backend/vault.py`, `backend/ledger.py` |
| CORS is same-origin only (no `Access-Control-Allow-Origin: *`) | `backend/api.py` header block |

## What we do NOT promise

- Protection against a local root attacker — the threat model ends at the
  OS boundary; anyone who can read the process memory can read the keys.
- Tamper-proofing against an attacker who can modify the DB **and** every
  key file offline — the checkpoint cosigning model documents exactly this
  residual (see `docs/ROADMAP.md`).
- Any guarantee about targets outside the operator's authorization.
