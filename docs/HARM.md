# Harm metering — the economic layer

## The gap

Every existing proxy prices BANDWIDTH. None prices DANGER. A 2 KB response
containing one AWS access key is categorically more harmful to an agent's
owner than a 2 MB page of cat pictures — yet byte budgets treat them
identically, and the agent firewall's exfil fuse counts bytes only. An
agent with a 2 KB budget can still exfiltrate a live credential; an agent
with a 2 GB budget pulling nothing sensitive is treated like a thief.

## What it is

Every grant gets a SECOND, orthogonal fuse measured in HARM UNITS. Each
response a grant pulls through the proxy accrues:

```
units = size units (1 per 16 KB, floor 1)
      + content-class weights (first hit full weight, repeats discounted)
```

| Class | Weight | Sees |
|---|---|---|
| private_key_block | 80 | PEM private-key headers |
| aws_access_key | 60 | `AKIA` + 16 uppercase |
| bearer_token | 40 | `Bearer <20+ chars>` |
| api_key_field | 35 | `api_key/secret/access_token: <16+ chars>` |
| jwt | 30 | three-segment `eyJ…` shapes |
| auth_cookie | 30 | Set-Cookie/Cookie carrying session/auth/token names |
| password_field | 25 | password fields with values |
| credit_card_like | 20 | Luhn-shape prefixes (4/5[1-5]/3[47]) |
| internal_path | 10 | /etc/passwd, /home/<user>/, C:\Users |
| email_pii | 5 | email addresses |

- Scoring is capped at 512 KB per body (bounded latency, like every scan).
- Classes are SHAPES, not verdicts — what we claim to see, we see; what we
  cannot see we do not price.
- `harm_budget: 0` disables metering for a grant (legacy behaviour).

## Streaming enforcement

The fuse trips MID-FLIGHT, same shape as the byte fuse: `spend()` runs
at response time with the REAL body, the grant's `harm_out` accumulates, and
a response that pushes the grant past `harm_budget` is REPLACED with a 403
harm-meter body before the client receives it. The trip is a signed vault
record (`harm_fuse_tripped`) carrying the class histogram and a body-hash
prefix — never the content. The byte fuse and the harm fuse are
independent: 400 KB of clean bytes passes a harm budget that 44 bytes of
key material trips (battery D1a/D1b, live).

## Console

Grant cards show `harm out / budget u` when metering is enabled; the issue
form has a harm-budget field. `/api/grants` exposes both counters.

## Honest threat model (residuals)

1. **Per-response scoring.** A key split across two responses scores ~0 —
   cross-response harm correlation is a roadmap item (battery D3 confirms
   the residual live).
2. **Encoding blindness.** Classes match plaintext shapes; a base64 blob
   wrapping a key scores only its size. The same honest scope as the
   instruction firewall: shapes we see, we price; shapes we don't, we say
   so.
3. **False positives are priced errors.** A page merely QUOTING a key
   example is charged the class weight. The budget is the operator's risk
   dial, not a classifier verdict.
4. **Harm ≠ liability.** Units are an operator-consistent ordering of
   danger, not an audit-standard measure. The value is comparability over
   time and across agents on YOUR targets.

## Lock tests + battery

- `tests/test_telos.py`: scoring, accrual + signed trip record, spend()
  integration, NaN refusal, list shape.
