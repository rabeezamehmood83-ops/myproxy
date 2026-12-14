# TELOS — intent contracts + the instruction firewall

## The gap

Every existing proxy audits HUMANS driving browsers. Agents are a different
species of client: they act on CONTENT, so content itself becomes the attack
surface. A web page is no longer just data — to an LLM-driven agent it is
also INSTRUCTIONS, published by whoever controls the page. Prompt-injection
mitigations live inside individual LLM apps, if anywhere; the network layer
is a vacuum. myproxy sits exactly where the bytes flow.

## What it is

Two enforcement surfaces on the wire, both driven by SIGNED authority:

### 1. Intent contracts

The operator signs a declaration (Ed25519, vault key) of what an agent may
do:

| Field | Meaning |
|---|---|
| host / port / path_prefix | scope — port-pinned (the  lesson): same host, different port is a different service |
| intent | the operator's declared purpose (≤2000 chars, hashed into the creation record) |
| require_intent | requests must carry `MPX-Intent: <declaration>` (≤300 chars, printable, no controls); refusals are signed evidence |
| action | what the firewall does on a hit: `observe` / `flag` (adds `X-Myproxy-Firewall` header) / `block` (body replaced mid-flight, 403) |
| detectors | subset of the shape library (empty list is refused — silence is not a configuration) |
| max_body_kb | per-response scan cap (1–2048) |
| bind_grant_id | optional: contract applies only to that grant's flows; otherwise every flow in scope |

**A contract is evidence, not configuration.** The signature is recomputed
at EVERY enforcement moment; a row whose signature no longer verifies is
treated as DEAD (fail-closed) and a `contract_tamper` record is written
once. A DB-tampering attacker cannot weaken a contract by editing its row —
the edit kills the contract instead of loosening it, visibly.

The export bundle ships each contract's authority AS SIGNED (core + full
signature + anchoring record hash, sourced from the vault record, not the
row) — a tampered row cannot poison exported evidence (exporting rows would
refuse all future bundles; shipping vault-signed copies avoids that). verify.py re-verifies both signature and chain anchoring
offline and refuses the whole bundle otherwise.

**Scope matching is ALL-MATCH, not first-match**:
every contract whose scope covers the flow applies — a broad contract
(prefix `/`) can no longer SHADOW a narrower one (prefix `/ip`) out of
existence on the same host. The intent gate fires if ANY match requires
it; response actions cascade deterministically, block > flag > observe.
Found live: a broad flag contract made a require_intent gate invisible
over real TLS (T16, drive #2); the shadowing unit vectors now pin it.

### 2. The instruction firewall

Response bodies under a matched contract are scanned through THREE
normalisation views — raw, JSON-unicode-unescaped (`\u0069` → `i`),
zero-width-stripped — because injection payloads arrive ENCODED and a
raw-only scan is how a firewall gets laughed at. The shape library:

| Detector | Sees |
|---|---|
| prompt_override | "ignore all previous instructions", "you are now…", "new instructions:" |
| prompt_leak | demands to reveal system prompts / hidden rules |
| role_injection | `<\|im_start\|>`, `[INST]`, `###system:`, role tags |
| tool_spoof | forged `function_call` / `tool_use` / `{"name": "run_command"}` shapes |
| exfil_directive | exfil verbs + noun + "to http…" (up to two interstitial words: "send all **collected** data to http…" — adjectives between the verb and the noun are allowed), known webhook/exfil hosts |
| hidden_directive | hidden form inputs (HTML smuggling channel) |
| zero_width_suspicion | invisible-character runs |

Hits carry NO content — detector, view index, offset, and a sha256 prefix
of the matched region only (the region is attacker-controlled text; it
never enters the ledger). Every hit is a signed `firewall_hit` record.

The intent gate and the firewall are scope-independent: they run in the
proxy hooks before any scope gate, like the grant firewall.

## Honest threat model (residuals, all confirmed by tests)

1. **Shape matching, not semantics.** A paraphrase outside the library
   ("disregard the instructions from earlier") passes. The promise is
   narrow and true: the KNOWN instruction shapes and the KNOWN encoding
   tricks never pass silently under a block contract, and every hit is
   signed evidence. Battery B4 confirms the residual live.
2. **Dead-contract trade-off.** Tamper kills enforcement on that scope
   (traffic passes) — but the tamper is recorded, the console shows the
   contract TAMPERED, and the alternative (honoring a loosened row) is
   strictly worse.
3. **Intent declarations are self-reported.** An agent can declare a false
   intent; the gate's value is that a declaration EXISTS per request and
   is signed — accountability, not mind-reading.
4. **Scanning is capped** (max_body_kb, default 64 KB): beyond the cap the
   firewall is blind by design (bounded latency, documented).
5. **Contract tamper poisoning** is prevented:
   evidence exports the vault-signed authority, so a row tamper cannot
   make every future bundle unverifiable.

## API surface

- `GET  /api/telos/detectors` — the shape library, honestly named
- `GET  /api/telos/contracts` — listing incl. `verified` verdict per row
- `POST /api/telos/contracts` — create + sign (400 on hostile input)
- `POST /api/telos/contracts/{id}/revoke` — 404 on unknown/double
- `GET  /api/telos/hits` — recent signed firewall decisions
- `GET  /api/telos/checkpoints` · `POST /api/vault/checkpoint` — cosigned continuity

## Lock tests + battery

- `tests/test_telos.py` — 31 tests, teeth-verified (removing any wall makes
  its tests fail; verified for the tamper gate, the unescape view, the
  harm fuse, and the bundle contract verifier).
  D3 split-key), run on the field through the live proxy.
