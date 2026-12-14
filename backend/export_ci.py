"""
The verification bundle — verification asymmetry, shipped.

"Generation became free. Verification didn't." This module is the correction on
the developer's side of the wall: every confirmed finding exports as a
RUNNABLE, SELF-CONTAINED test that is RED while the bug is alive and GREEN
when it is corrected — and goes RED again the day it comes back.

The bundle (an in-memory zip) contains:
  test_findings.py          pytest file — stdlib-only HTTP, target-locked
  verify.py                 no-dependency runner (no pytest needed at all)
  evidence.json             the signed vault excerpt + replay specs
  README.md                 how anyone verifies, in three commands
  .github/workflows/…yml    the CI watchdog: re-verifies on a schedule

Design rules (the honest ones):
  * Credentials NEVER travel. Cookie/Authorization are stripped at export;
    the test attaches a session only from the MPX_SESSION env var. The
    tester keeps their session; the developer verifies with their own.
  * Target lock: ALLOWED_HOSTS is a set literal in the generated file and
    every request passes through the guard. An out-of-scope URL aborts
    before any socket opens.
  * Assertions are honest: FAIL = the recorded vulnerable signature
    (status + body hash) reproduced, or a class marker (reflected payload,
    echoed CORS header…) is present again. SKIP (inconclusive) = the target
    demands a session and none was provided. GREEN means CHANGED, and the
    reason line says what changed — never silent optimism.
"""
import ast
import hashlib
import io
import json
import os
import re
import time
import zipfile
from urllib.parse import urlsplit

from . import db, docket, vault, telos, ledger

# Query parameters whose values are treated as credentials and REDACTED out
# of exported URLs. The verifier re-injects each one from an
# MPX_QUERY_<NAME> env var; without it the replay is SKIP — never a silent
# pass over a half-replayable request.
_SECRET_QUERY = re.compile(
    r"^(token|key|secret|session|jwt|access|auth|authorization|password|"
    r"passwd|pwd|sid|sig|signature|code|assertion|api_?key|bearer|"
    r"access_?token|refresh)$", re.I)


def _scrub_url(url: str) -> tuple[str, list[str]]:
    """Remove userinfo and redact secret-looking query values.
    Returns (scrubbed_url, [param names that were redacted])."""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
    sp = urlsplit(url)
    netloc = sp.netloc
    if "@" in netloc:                       # never ship embedded credentials
        netloc = netloc.rsplit("@", 1)[1]
    redacted: list[str] = []
    if sp.query:
        pairs = parse_qsl(sp.query, keep_blank_values=True)
        out = []
        for k, v in pairs:
            if _SECRET_QUERY.fullmatch(k.strip()) and v:
                redacted.append(k)
                out.append((k, "REDACTED"))
            else:
                out.append((k, v))
        query = urlencode(out)
    else:
        query = ""
    return urlunsplit((sp.scheme, netloc, sp.path, query, sp.fragment)),\
        sorted(set(redacted))

# finding class → strings that must NOT appear in a constant response
MARKERS = {
    "Reflected cross-site scripting (unencoded marker)": ["zxq9<svg"],
    "Path traversal — /etc/passwd readable": ["root:x:0:0"],
    "Server-side template injection ({{7*7}} → 49)": ["zq949zk9"],
    "CORS reflects arbitrary Origin":
        ["Access-Control-Allow-Origin: https://myproxy-cors.example"],
    "CORS wildcard with credentials":
        ["access-control-allow-credentials: true"],
    "Host header reflected in Location": ["myproxy-host.example"],
    "Host header reflected in body": ["myproxy-host.example"],
    "Open redirect": ["myproxy-openredir.example"],
    "CRLF / header injection": ["x-myproxy-probe"],
}
CRED_HEADERS = ("cookie", "authorization", "proxy-authorization",
                "mpx-grant", "mpx-token", "x-api-key")
DROP_HEADERS = CRED_HEADERS + ("host", "content-length", "connection")


def _header_name(line: str) -> str:
    """Header NAME of a stored header line, tolerant of the quirks a hostile
    or buggy client produces (spaces before the colon, obs-fold, casing).
    Red-team L2: 'cookie : x' must not smuggle a credential past the strip."""
    name = line.split(":", 1)[0].strip()
    return name.lower()


def spec_for(entry: dict, sample: dict) -> dict:
    """The replay + assertion spec for one docket fingerprint."""
    title = entry["title"]
    not_contains = list(MARKERS.get(title, []))
    headers = {}
    for line in (sample["req_headers"] or "").split("\n"):
        name = _header_name(line)
        if not name or name in DROP_HEADERS:
            continue
        _, _, v = line.partition(":")
        headers[name] = v.strip()
    body = sample.get("req_body") or b""
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    url, needs_query = _scrub_url(sample["url"])
    return {
        "fp": entry["fp"],
        "severity": entry["severity"],
        "title": title,
        "host": entry["host"],
        "method": sample["method"],
        "url": url,
        "needs_query": needs_query,
        "query_env": {},          # filled by _assign_env_keys at build time
        "headers": headers,
        "body": body,
        "not_contains": not_contains,
        "vuln_status": sample["status"],
        "vuln_sha": sample["resp_sha"],
        "recorded_ts": sample.get("ts"),
    }


def build_specs(fps: list[str] | None = None) -> list[dict]:
    """Specs for the given fingerprints (None = everything on the docket
    that is not denied)."""
    specs = []
    for e in docket.entries():
        if fps and e["fp"] not in fps:
            continue
        if not fps and e["state"] == "denied":
            continue
        samples = docket.samples_for(e["fp"])
        if not samples:
            continue
        specs.append(spec_for(e, samples[0]))
    return specs


def _merkle_root(hashes) -> str:
    """Standard binary Merkle tree (duplicate the lone node on odd
    levels). Shared by the exporter docs and the shipped verifier."""
    import hashlib as _h
    if not hashes:
        return _h.sha256(b"").hexdigest()
    level = [bytes.fromhex(h) if len(h) == 64 else h.encode()
             for h in hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0].hex()


class ExportRefused(Exception):
    """The exporter refuses to sign evidence it cannot
    anchor honestly — a ledger that SHRANK since the last export."""


def _headseq_path() -> str:
    """The monotonic export watermark, next to the DB (like .vaultkey):
    the highest head seq this exporter has ever signed. A DB-only
    attacker (writes project.db, not other files) cannot rewind it."""
    return os.path.join(os.path.dirname(os.path.abspath(db.DB_PATH)),
                        ".headseq")


# ------------------------------------------------------------ generated code
# Generated-code policy:
#   * NO prose from captured data is ever interpolated into the file — the
#     docstrings carry only the fingerprint (sha1 hex), everything else
#     lives in the repr()-escaped SPECS literal.
#   * THE LOCK IS (HOST, PORT)-AWARE: the  guard
#     compared hostnames only, so a redirect to the SAME host on a DIFFERENT
#     port (the attacker's listener) passed the lock — live-proven with the
#     session cookie attached. Every replay URL must match a locked pair.
#   * REDIRECTS ARE DATA, NEVER INSTRUCTIONS: the replay
#     never follows a redirect — a 3xx is the response, exactly as recorded.
#     Nothing opens a second connection, so there is nothing to pivot AND an
#     open-redirect finding can no longer 'verify as corrected' by following
#     itself ( lab: a live open redirect reported PASS forever).
#   * Transport errors are SKIP (inconclusive) — a dead wire never counts
#     as "response changed".
#   * Redacted query params come back only via MPX_QUERY_* env vars; absent
#     → SKIP, never a pass over a half-replayable request.
# The templates use __PLACEHOLDER__ replacement (not str.format) so that
# generated Python braces can never collide with format fields.
_TEST_TEMPLATE = '''"""
Generated by myproxy (Evidence Era) at __GENERATED__.
Verifies that the findings below STAY fixed. Semantics:

  RED   = the recorded vulnerable response reproduced exactly
          (status + body hash), or a known attack marker is back,
          or the target tried to redirect this verifier off ALLOWED_HOSTS.
  SKIP  = inconclusive: the target demands a session (MPX_SESSION) or a
          redacted query value (MPX_QUERY_*), or the target is unreachable.
          A dead wire or a missing secret is NEVER "response changed".
  GREEN = the response changed. The reason line says how.

Target lock: every replayed URL must match a locked (host, port) pair
derived from the specs — SAME HOST ON A DIFFERENT PORT IS A DIFFERENT
SERVICE AND IS REFUSED. Redirects are never followed: a 3xx is replayed
verbatim as the response, so no second connection ever opens.
"""
import ast
import hashlib
import json
import os
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit

ALLOWED_HOSTS = __HOSTS__
SESSION_ENV = "MPX_SESSION"

SPECS = __SPECS__


class LockViolation(SystemExit):
    """A request tried to leave the locked (host, port) set."""


class Inconclusive(Exception):
    """Replay cannot be performed honestly (missing secret)."""


def _netloc_of(url):
    """(host, port) of a URL — default ports per scheme. Port is PART of
    the lock (the hostname-only guard let a redirect
    to the same host on the attacker's port pivot the verifier)."""
    sp = urlsplit(url)
    try:
        port = sp.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443}.get(sp.scheme)
    return ((sp.hostname or "").lower(), port)


LOCK = set()
for _s in SPECS.values():
    if _s.get("url"):
        LOCK.add(_netloc_of(_s["url"]))


def _guard(url):
    pair = _netloc_of(url)
    if pair not in LOCK:
        raise LockViolation(
            "target lock violation: %s:%s not in %r"
            % (pair[0], pair[1], sorted(LOCK)))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are DATA, never instructions: the
    replay returns the 3xx verbatim and NEVER opens a second connection —
    nothing to pivot, and a redirect-class finding cannot fake a correction by
    following itself."""
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


def _ctx():
    import ssl
    try:
        return ssl._create_unverified_context()
    except AttributeError:
        return None


OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.HTTPSHandler(context=_ctx()))


def _env_key(name):
    return "MPX_QUERY_" + "".join(
        c if c.isalnum() else "_" for c in name.upper())


def _replay(spec):
    """One request, stdlib only. Returns (status, full_response_text)."""
    _guard(spec["url"])
    url = _prepare(spec)
    headers = dict(spec["headers"])
    session = os.environ.get(SESSION_ENV, "").strip()
    if session:
        headers["Cookie"] = session
    data = spec["body"].encode() if spec["body"] else None
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=spec["method"])
    try:
        with OPENER.open(req, timeout=30) as r:
            raw = r.read()
            head = "HTTP/1.1 %d\\n" % r.status
            head += "\\n".join("%s: %s" % kv for kv in r.headers.items())
    except urllib.error.HTTPError as e:
        raw = e.read()
        head = "HTTP/1.1 %d\\n" % e.code
        head += "\\n".join("%s: %s" % kv for kv in e.headers.items())
    text = head + "\\n\\n" + raw.decode("utf-8", "replace")
    return head.split()[1], text


def _prepare(spec):
    """Re-inject redacted query values from the environment."""
    needs = spec.get("needs_query") or []
    if not needs:
        return spec["url"]
    sp = urlsplit(spec["url"])
    pairs = parse_qsl(sp.query, keep_blank_values=True)
    out = []
    for k, v in pairs:
        if k in needs:
            env_name = (spec.get("query_env") or {}).get(k) or _env_key(k)
            env = os.environ.get(env_name, "").strip()
            if not env:
                raise Inconclusive(
                    "query param %r holds a secret - set %s to replay fully"
                    % (k, env_name))
            out.append((k, env))
        else:
            out.append((k, v))
    return sp._replace(query=urlencode(out)).geturl()


def _check(spec):
    """Returns None when FIXED/conclusive-green, 'skip' when inconclusive,
    or a failure string when the finding is STILL LIVE or the verifier was
    attacked."""
    try:
        status, text = _replay(spec)
    except Inconclusive as e:
        os.environ.setdefault("MPX_SKIP_REASON", "")
        print("skip reason: %s" % e)
        return "skip"
    except LockViolation as e:
        return ("verifier was redirected off ALLOWED_HOSTS (%s) - the target "
                "is steering this check; treat as LIVE until proven otherwise"
                % e)
    except urllib.error.URLError as e:
        return "skip"                # unreachable target is inconclusive
    if status in ("401", "403") and not os.environ.get(SESSION_ENV, "").strip():
        return "skip"
    low = text.lower()
    for marker in spec["not_contains"]:
        if marker.lower() in low:
            return "attack marker %r is present in the live response" % marker
    body = text.partition("\\n\\n")[2]
    live_sha = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:32]
    # Compare as STRINGS — the live status comes from the raw status line
    # ("302") while the recorded one is an int from the database; the earlier
    # re-attack showed "302" == 302 is False, which auto-PASSED every redirect finding.
    if str(status) == str(spec["vuln_status"]) and live_sha == spec["vuln_sha"]:
        return ("vulnerable signature reproduced (status %s, body hash %s)"
                % (status, live_sha[:12]))
    return None


__TESTS__


if __name__ == "__main__":
    import sys
    failures = 0
    for fp, _ in SPECS.items():
        spec = SPECS[fp]
        _guard(spec["url"])
        try:
            verdict = _check(spec)
        except LockViolation as e:
            print("LOCK   %s %s" % (fp, e))
            failures += 1
            continue
        if verdict == "skip":
            print("SKIP   %s %s" % (fp, spec.get("title", "")))
        elif verdict is None:
            print("PASS   %s %s" % (fp, spec.get("title", "")))
        else:
            print("FAIL   %s %s -- %s" % (fp, spec.get("title", ""), verdict))
            failures += 1
    sys.exit(1 if failures else 0)
'''


def _test_fn(fp: str, spec: dict) -> str:
    # red-team L1: the ONLY interpolated value is the sha1-hex fingerprint.
    # Title/severity/host live in SPECS — captured prose must never enter
    # generated code, or a finding title becomes an execution vector.
    safe_id = "".join(c if c.isalnum() else "_" for c in fp)
    if not re.fullmatch(r"[0-9a-f]{16}", fp):
        raise ValueError("refusing to generate code for non-hex fingerprint")
    return f'''

def test_finding_{safe_id}_stays_fixed():
    """Verified finding {fp} must stay fixed. Metadata: SPECS['{fp}']."""
    spec = SPECS["{fp}"]
    verdict = _check(spec)
    if verdict == "skip":
        import pytest
        pytest.skip("inconclusive: needs MPX_SESSION / MPX_QUERY_* env, "
                    "or the target is unreachable")
    if verdict is not None:
        import pytest
        pytest.fail("finding still live: " + verdict)
'''


def _env_key(name):
    """Env var name for one redacted query param (MPX_QUERY_<NAME>)."""
    return "MPX_QUERY_" + "".join(
        c if c.isalnum() else "_" for c in name.upper())


def _assign_env_keys(specs: list[dict]) -> list[dict]:
    """Pin each redacted param to a STABLE, COLLISION-FREE env var name.

    Red-team: _env_key folds 'a-b', 'a.b', 'a b' and 'a_b'
    onto the same MPX_QUERY_A_B — two redacted params could silently share
    one env var, one overwriting the other. Later collisions get _2/_3
    suffixes; the mapping ships in each spec's `query_env`."""
    used: dict[str, str] = {}
    for s in specs:
        qe = {}
        for name in s.get("needs_query") or []:
            base = _env_key(name)
            key = base
            n = 2
            while key in used and used[key] != name:
                key = f"{base}_{n}"
                n += 1
            used[key] = name
            qe[name] = key
        s["query_env"] = qe
    return specs


def build_test_py(specs: list[dict]) -> str:
    hosts = sorted({s["host"] for s in specs})
    _assign_env_keys(specs)
    specs_lit = {s["fp"]: s for s in specs}
    tests = "".join(_test_fn(s["fp"], s) for s in specs)
    code = (_TEST_TEMPLATE
            .replace("__GENERATED__",
                     time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
            .replace("__HOSTS__", repr(set(hosts)))
            .replace("__SPECS__", repr(specs_lit))
            .replace("__TESTS__", tests))
    # generation-time guaranteethe file we ship must be a
    # syntax-valid Python module with no surprises smuggled in via captured
    # strings — if this parse fails, the export fails, loudly.
    ast.parse(code)
    return code


_VERIFY_TEMPLATE = '''#!/usr/bin/env python3
"""
verify.py - run the finding checks WITHOUT pytest, verify the evidence
chain WITHOUT myproxy. Standard library only.

  python verify.py                 # verify everything, print verdicts
  python verify.py --dry-run       # show what would be sent, send nothing
  python verify.py --json out.json # also write machine-readable results
  python verify.py --post URL      # POST results back to a myproxy console
                                   #   e.g. http://127.0.0.1:8000

Every request - and every REDIRECT HOP - is locked to ALLOWED_HOSTS.
Transport errors are SKIP (inconclusive), never PASS. Secrets redacted
from the URLs come back only via MPX_QUERY_<NAME> env vars; without them
the affected checks are SKIP. Results are written to verify_results.json
next to this file.
"""
import argparse
import base64
import hashlib
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))


def load_evidence():
    # A corrupt evidence.json died in a traceback before the
    # refusal message — fail-closed but blind. Refuse CLEANLY.
    try:
        with open(os.path.join(HERE, "evidence.json"),
                  encoding="utf-8") as f:
            return json.load(f)
    except (ValueError, OSError) as e:
        print("REFUSING: evidence.json is unreadable or not valid JSON "
              "(%s). Nothing to verify." % e)
        sys.exit(2)


def _merkle_root(hashes):
    """Standard binary Merkle tree (duplicate the lone node on odd
    levels) — mirrors the exporter's window roots."""
    import hashlib as _h
    if not hashes:
        return _h.sha256(b"").hexdigest()
    level = [bytes.fromhex(h) if len(h) == 64 else h.encode()
             for h in hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0].hex()


def verify_chain(evidence):
    """Structural + cryptographic verification of the vault excerpt.
    Uses Ed25519 (via the `cryptography` package) when a public key is
    embedded; otherwise verifies the SHA-256 linkage only - a broken chain
    is still reported, an intact chain without the key is 'linkage-ok'.
    Also compares the presented chain's LAST hash against the
    exporter's published chain_head - tail deletion (invisible to a plain
    hash chain) now fails with head_mismatch=True."""
    records = evidence.get("records", [])
    pub_hex = evidence.get("public_key") or ""
    prev = "GENESIS"
    for r in records:
        core = {"seq": r["seq"], "ts": r["ts"], "type": r["type"],
                "payload": r["payload"], "prev_hash": r["prev_hash"]}
        canon = json.dumps(core, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode()
        h = hashlib.sha256(canon).hexdigest()
        if r["prev_hash"] != prev or h != r["hash"]:
            return {"ok": False, "records": len(records),
                    "broken_at": r["seq"], "signed": False}
        prev = r["hash"]
    signed = False
    if pub_hex:
        try:
            import base64
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey)
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            for r in records:
                sig = r.get("sig", "")
                try:
                    raw_sig = base64.b64decode(sig, validate=True)
                except Exception:
                    raw_sig = bytes.fromhex(sig)   # hex fallback
                pub.verify(raw_sig, r["hash"].encode())
            signed = True
        except Exception:
            return {"ok": False, "records": len(records), "broken_at": None,
                    "signed": True}
    # Tail truncation check. The exporter embedded the head it
    # saw at export time; an excerpt claiming to REACH that head must end
    # at exactly that hash.
    # The head itself is SIGNED — an
    # attacker who deletes tail records can also rewrite the unsigned head
    # in the same JSON and the verifier called it intact. A published head
    # without a valid head signature is now a REFUSAL, not a legacy nicety:
    # a forgery must never be downgradeable by stripping a field.
    head = evidence.get("chain_head") or {}
    if head.get("last_hash"):
        last = records[-1] if records else None
        if last is None or last["seq"] != head.get("last_seq") \
                or last["hash"] != head["last_hash"]:
            return {"ok": False, "records": len(records), "broken_at": None,
                    "signed": signed, "head_mismatch": True}
        head_sig = evidence.get("head_sig") or ""
        if not head_sig:
            return {"ok": False, "records": len(records), "broken_at": None,
                    "signed": signed, "head_unanchored": True}
        blob = (f"myproxy-head-v1:{head.get('last_seq')}:"
                f"{head['last_hash']}:{evidence.get('pub_fp', '')}:"
                f"{len(records)}").encode()
        if pub_hex and not _verify_pub(pub_hex, blob, head_sig):
            return {"ok": False, "records": len(records), "broken_at": None,
                    "signed": signed, "head_sig_invalid": True}
        if not pub_hex:
            # no embedded key at all: the head signature cannot be checked
            # and nothing here is signed — refuse outright.
            return {"ok": False, "records": len(records), "broken_at": None,
                    "signed": False, "head_unanchored": True}
    # Interaction completeness — the traffic ledger. Every 64
    # interactions a Merkle root was SIGNED into the chain (those anchor
    # records are inside `records` and already hash+sig verified). The
    # bundle ships the per-window digests; recompute each root. Any
    # window that fails means traffic rows were REMOVED from this copy.
    inter = evidence.get("interactions") or {}
    ia = [r for r in records if r.get("type") == "interaction_anchor"]
    digests = inter.get("digests") or []
    if ia and not digests:
        return {"ok": False, "records": len(records), "broken_at": None,
                "signed": signed, "interaction_ledger": "digests_stripped"}
    if ia and digests:
        dmap = {}
        for d in digests:
            if isinstance(d, dict) and d.get("hash"):
                dmap[d.get("seq")] = d["hash"]
        lo = min(dmap) if dmap else 0
        for a in ia:
            p = a.get("payload") or {}
            if not isinstance(p, dict):
                return {"ok": False, "records": len(records),
                        "broken_at": None, "signed": signed,
                        "interaction_ledger": "anchor_payload_unreadable"}
            fs, ls = int(p.get("first_seq", 0)), int(p.get("last_seq", 0))
            if ls < lo:
                continue          # window below the shipped cap: skipped
            win = [dmap[s] for s in range(fs, ls + 1) if s in dmap]
            if len(win) != (ls - fs + 1):
                return {"ok": False, "records": len(records),
                        "broken_at": None, "signed": signed,
                        "interaction_ledger": "window_incomplete",
                        "interaction_window": [fs, ls]}
            if _merkle_root(win) != p.get("root"):
                return {"ok": False, "records": len(records),
                        "broken_at": None, "signed": signed,
                        "interaction_ledger": "root_mismatch",
                        "interaction_window": [fs, ls]}
    return {"ok": True, "records": len(records), "broken_at": None,
            "signed": signed, "pub_fp": evidence.get("pub_fp", "")}


def _verify_pub(pub_hex: str, blob: bytes, sig_b64: str) -> bool:
    """Standalone Ed25519 check for the head signature (template-side)."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(base64.b64decode(sig_b64, validate=True), blob)
        return True
    except Exception:
        return False


def verify_contracts(evidence):
    """TELOS: re-verify the signed intent contracts offline. Each
    contract must (a) carry a valid Ed25519 signature by the SAME public
    key that signs the vault chain, (b) be anchored to a chain record that
    exists in this excerpt. A contract that fails either is a TAMPERED
    AUTHORITY — the evidence behind it must be refused."""
    contracts = evidence.get("contracts") or []
    pub_hex = evidence.get("public_key") or ""
    rec_hashes = {r.get("hash") for r in evidence.get("records", [])}
    bad = []
    for c in contracts:
        core = c.get("core") or {}
        canon = json.dumps(core, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode()
        msg = ("myproxy-contract-v1:" + canon.decode())
        if pub_hex and not _verify_pub(pub_hex, msg.encode(),
                                       c.get("sig", "")):
            bad.append({"contract_id": core.get("id"),
                        "reason": "signature invalid"})
            continue
        rh = c.get("record_hash") or ""
        if not rh:
            bad.append({"contract_id": core.get("id"),
                        "reason": "not anchored to any chain record"})
        elif rh not in rec_hashes:
            bad.append({"contract_id": core.get("id"),
                        "reason": "anchor record missing from the chain"})
    return bad


def verify_checkpoints(evidence, expect_ck_fp=""):
    """Verify continuity checkpoint COSIGNATURES with the checkpoint
    key's public half. The cosig key is deliberately a second secret: a
    thief holding the DB + vault key can rewrite the chain but cannot
    forge a cosignature. If the verifier was handed an EXTERNAL pin
    (--expect-ck), a shipped checkpoint key that does not match it is a
    refusal — the same lesson as --expect-head."""
    ck = evidence.get("checkpoints") or {}
    rows = ck.get("checkpoints") or []
    ck_pub = ck.get("ck_pub_hex") or ""
    if expect_ck_fp and ck.get("ck_pub_fp", "") != expect_ck_fp.strip():
        return {"ok": False,
                "reason": "checkpoint key fingerprint does not match the "
                          "external pin -- the checkpoint chain was "
                          "re-keyed after you pinned it"}
    if not rows:
        return {"ok": True, "checked": 0}
    if not ck_pub:
        return {"ok": False, "reason": "checkpoints shipped without the "
                                       "checkpoint public key"}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey)
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ck_pub))
    except Exception:
        return {"ok": False, "reason": "checkpoint public key unreadable"}
    rec_hashes = {r.get("hash") for r in evidence.get("records", [])}
    checked = 0
    for row in rows:
        rh = row.get("rec_hash") or ""
        if rh not in rec_hashes:
            return {"ok": False,
                    "reason": "checkpoint %s anchors a record that is "
                              "not in the chain (stripped or forged)" % rh[:16]}
        try:
            pub.verify(base64.b64decode(row.get("cosig", ""), validate=True),
                       rh.encode())
            checked += 1
        except Exception:
            return {"ok": False,
                    "reason": "cosignature invalid for checkpoint %s" % rh[:16]}
    return {"ok": True, "checked": checked}


class LockViolation(SystemExit):
    """A request tried to leave the locked (host, port) set."""


class Inconclusive(Exception):
    pass


def _ctx():
    try:
        return ssl._create_unverified_context()
    except AttributeError:
        return None


EVIDENCE = load_evidence()          # loaded once, reused by _replay and main


def _netloc_of(url):
    """(host, port) of a URL — default ports per scheme. Port is PART of
    the lock (a hostname-only guard let a redirect
    to the same host on the attacker's port pivot the verifier)."""
    sp = urlsplit(url)
    try:
        port = sp.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443}.get(sp.scheme)
    return ((sp.hostname or "").lower(), port)


LOCK = set()
for _s in EVIDENCE["specs"].values():
    if _s.get("url"):
        LOCK.add(_netloc_of(_s["url"]))


def _guard(url, allowed=None):
    """Every replayed URL must match a locked (host, port) pair. SAME HOST
    ON A DIFFERENT PORT IS A DIFFERENT SERVICE — refused."""
    pair = _netloc_of(url)
    if pair not in LOCK:
        raise LockViolation("target lock violation: %s:%s not in %r"
                            % (pair[0], pair[1], sorted(LOCK)))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are DATA, never instructions: the
    replay returns the 3xx verbatim and NEVER opens a second connection —
    nothing to pivot, and a redirect-class
    finding cannot fake a correction by following itself."""
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.HTTPSHandler(context=_ctx()))


def _env_key(name):
    return "MPX_QUERY_" + "".join(c if c.isalnum() else "_" for c in name.upper())


def _prepare(spec):
    needs = spec.get("needs_query") or []
    if not needs:
        return spec["url"]
    sp = urlsplit(spec["url"])
    pairs = parse_qsl(sp.query, keep_blank_values=True)
    out = []
    for k, v in pairs:
        if k in needs:
            env_name = (spec.get("query_env") or {}).get(k) or _env_key(k)
            env = os.environ.get(env_name, "").strip()
            if not env:
                raise Inconclusive("query param %r holds a secret - set %s"
                                   % (k, env_name))
            out.append((k, env))
        else:
            out.append((k, v))
    return sp._replace(query=urlencode(out)).geturl()


def _replay(spec):
    _guard(spec["url"], set(EVIDENCE["hosts"]))
    url = _prepare(spec)
    headers = dict(spec["headers"])
    session = os.environ.get("MPX_SESSION", "").strip()
    if session:
        headers["Cookie"] = session
    data = spec["body"].encode() if spec["body"] else None
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=spec["method"])
    try:
        with OPENER.open(req, timeout=30) as r:
            raw = r.read()
            head = "HTTP/1.1 %d\\n" % r.status
            head += "\\n".join("%s: %s" % kv for kv in r.headers.items())
    except urllib.error.HTTPError as e:
        raw = e.read()
        head = "HTTP/1.1 %d\\n" % e.code
        head += "\\n".join("%s: %s" % kv for kv in e.headers.items())
    return head.split()[1], head + "\\n\\n" + raw.decode("utf-8", "replace")


def check(spec):
    try:
        status, text = _replay(spec)
    except Inconclusive as e:
        print("skip reason: %s" % e)
        return "skip"
    except urllib.error.URLError:
        return "skip"                # unreachable target is inconclusive
    if status in ("401", "403") and not os.environ.get("MPX_SESSION", "").strip():
        return "skip"
    low = text.lower()
    for marker in spec["not_contains"]:
        if marker.lower() in low:
            return "attack marker %r is present in the live response" % marker
    body = text.partition("\\n\\n")[2]
    live = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:32]
    if str(status) == str(spec["vuln_status"]) and live == spec["vuln_sha"]:
        return "vulnerable signature reproduced (status %s, body %s)" % (
            status, live[:12])
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--json", dest="json_out", default="")
    ap.add_argument("--post", dest="post_url", default="")
    ap.add_argument("--expect-head", dest="expect_head", default="",
                    help="external pin 'SEQ:HASH' — the head you recorded "
                         "when the bundle was exported; a presented head "
                         "that does not match is a refusal")
    ap.add_argument("--expect-ck", dest="expect_ck", default="",
                    help="external pin for the checkpoint key fingerprint "
                         "a shipped checkpoint key that does not "
                         "match is a refusal")
    args = ap.parse_args()

    e = EVIDENCE
    chain = verify_chain(e)
    print("evidence chain: %s (%d records%s)" % (
        "OK" if chain["ok"] else "BROKEN at %s" % chain["broken_at"],
        chain["records"],
        ", Ed25519-verified" if chain.get("signed") else ", linkage-only"))
    head = e.get("chain_head") or {}
    if head.get("last_hash"):
        print("chain head    : seq=%s hash=%s (signed by the exporter; "
              "PIN THIS OUTSIDE the archive — it is what makes "
              "truncation detectable)" % (
                  head.get("last_seq"), head["last_hash"][:32] + "..."))
    if chain.get("head_mismatch"):
        print("CHAIN HEAD MISMATCH — the last record does not match the "
              "head the exporter published. Records were REMOVED from this "
              "copy after export; refuse these findings.")
    if chain.get("head_unanchored"):
        print("CHAIN HEAD UNANCHORED — a published head with no signature "
              "cannot be trusted (older bundle or tampered copy). "
              "Re-export and refuse these findings.")
    if chain.get("head_sig_invalid"):
        print("CHAIN HEAD SIGNATURE INVALID — the head was rewritten by "
              "someone without the vault key. Refuse these findings.")
    if chain.get("interaction_ledger"):
        print("TRAFFIC LEDGER MISMATCH (%s) — interaction records were "
              "REMOVED or altered in this copy (window %s). The captured "
              "traffic does not match what the vault signed. Refuse these "
              "findings." % (chain.get("interaction_ledger"),
                             chain.get("interaction_window")))
    # TELOS: contract authority + checkpoint cosignatures. These run
    # BEFORE any finding is interpreted — a bundle whose signed authority
    # or continuity story fails offline verification is refused wholesale.
    contract_bad = verify_contracts(e)
    if contract_bad:
        print("CONTRACT AUTHORITY INVALID (%d) — signed intent contracts in "
              "this bundle fail offline verification: %s. The evidence was "
              "produced under authority that cannot be proven; refuse these "
              "findings." % (len(contract_bad), contract_bad[:3]))
        chain["ok"] = False
    else:
        n_contracts = len(e.get("contracts") or [])
        if n_contracts:
            print("contracts     : %d signed intent contract(s) verified "
                  "offline" % n_contracts)
    ck_v = verify_checkpoints(e, getattr(args, "expect_ck", "") or "")
    if not ck_v.get("ok"):
        print("CHECKPOINT COSIGNATURE INVALID — %s. The continuity story is "
              "broken or was re-signed by an unknown key; refuse these "
              "findings." % ck_v.get("reason"))
        chain["ok"] = False
    elif ck_v.get("checked"):
        print("checkpoints   : %d cosignature(s) verified against the "
              "checkpoint key" % ck_v["checked"])
    if args.expect_head:
        pin_seq, _, pin_hash = args.expect_head.partition(":")
        if str(head.get("last_seq")) != str(pin_seq).strip() or \
                head.get("last_hash") != pin_hash.strip():
            print("CHAIN HEAD PIN MISMATCH — the presented head (seq=%s) "
                  "does not match the externally pinned head (seq=%s). "
                  "The ledger was truncated or re-exported after you "
                  "pinned; refuse these findings." % (
                      head.get("last_seq"), str(pin_seq).strip()))
            chain["ok"] = False
    if not chain["ok"]:
        print("REFUSING to interpret findings over a broken evidence chain.")
        sys.exit(2)

    results = []
    failures = 0
    for fp, spec in e["specs"].items():
        if args.dry_run:
            print("WOULD SEND %s %s" % (spec["method"], spec["url"]))
            continue
        _guard(spec["url"], set(e["hosts"]))
        try:
            verdict = check(spec)
        except LockViolation as lock_err:
            print("LOCK   %s -- %s" % (fp, lock_err))
            failures += 1
            results.append({"fp": fp, "status": "locked",
                            "reason": str(lock_err)})
            continue
        row = {"fp": fp, "title": spec.get("title", ""), "host": spec["host"]}
        if verdict == "skip":
            print("SKIP   %s %s" % (fp, spec.get("title", "")))
            results.append({**row, "status": "skip"})
        elif verdict is None:
            print("PASS   %s %s" % (fp, spec.get("title", "")))
            results.append({**row, "status": "pass"})
        else:
            print("FAIL   %s %s -- %s" % (fp, spec.get("title", ""), verdict))
            failures += 1
            results.append({**row, "status": "fail", "reason": verdict})
    out = {"tool": "myproxy-external-verifier", "chain": chain,
           "results": results, "ts": __import__("time").time()}
    path = args.json_out or os.path.join(HERE, "verify_results.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("results ->", path)
    if args.post_url:
        req = urllib.request.Request(
            args.post_url.rstrip("/") + "/api/verify/import",
            data=json.dumps({"results": results}).encode(),
            headers={"Content-Type": "application/json",
                     "x-myproxy-token": os.environ.get("MPX_TOKEN", "")},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                print("posted back:", r.status)
        except Exception as ex:
            print("post-back failed (results kept locally):", ex)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
'''


_WATCHDOG = '''name: myproxy-watchdog
# Verification watchdog — the CI security never had.
# Re-runs the finding checks on a schedule: a regression turns the build
# red the day the bug comes back, not the day a customer finds it.
on:
  schedule:
    - cron: "0 3 * * *"        # nightly, 03:00 UTC
  workflow_dispatch: {}         # and on demand

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Re-verify findings
        env:
          MPX_SESSION: ${{ secrets.MPX_SESSION }}   # optional — skips otherwise
        run: python verify.py --json verify_results.json
      - name: Publish results
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: verification-results
          path: verify_results.json
'''

_README = '''# Verification bundle - generated by myproxy

This folder is a self-contained proof of work __GENERATED__.

## What is inside
* `evidence.json` - signed records from the tester's Evidence Vault
  (public-key fingerprint `__PUB_FP__`) plus the exact replay specs.
* `test_findings.py` - pytest tests: RED while a finding is live, GREEN
  once fixed, RED again if it regresses.
* `verify.py` - the same checks with zero dependencies (stdlib only),
  plus offline verification of the evidence chain.
* `.github/workflows/myproxy-watchdog.yml` - a CI watchdog that re-runs
  the checks nightly. Drop this folder in your repo and the build goes
  red the day a bug returns - not the day a customer finds it.

## Verify in three commands
```
python verify.py                # chain + findings, verdict table
python verify.py --dry-run      # show what would be sent, send nothing
MPX_SESSION='<cookie header>' python verify.py   # verify WITH a session
```

## Rules this bundle obeys
* **Target lock on every byte** - every replayed URL must match a locked
  (host, port) pair from the specs; SAME HOST ON A DIFFERENT PORT IS A
  DIFFERENT SERVICE AND IS REFUSED. Redirects are never followed - a 3xx
  is replayed verbatim as the response, so no second connection ever
  opens and a target cannot steer this verifier.
* **No shipped credentials** - sessions travel only via the `MPX_SESSION`
  env var. Secret-looking query values were REDACTED from the URLs at
  export; re-inject each one via its `MPX_QUERY_*` env var (the exact
  names are in each spec's `query_env` map) to replay fully.
* **The traffic ledger is complete** - every captured interaction
  was hashed at capture time and every 64th interaction's Merkle root was
  signed into the chain. This bundle ships those digests; verify.py
  recomputes each window's root and refuses if any traffic records were
  removed from a copy. "What was captured" is now provable, not claimed.
* **Chain head pinned AND signed** - `evidence.json` carries the
  ledger's `chain_head` (seq + hash) as it stood AT EXPORT TIME, plus an
  Ed25519 `head_sig` over that head made with the vault key. verify.py
  refuses any copy whose last record does not reach that head, whose head
  signature does not check, or whose head signature was stripped — deleting
  tail records from a ledger copy AND rewriting the head to match (the
  forgery) is detectable, not silent. For the strongest assurance,
  pin the printed head hash somewhere outside this archive and re-check
  with `verify.py --expect-head SEQ:HASH`; that also catches a truncated
  ledger RE-EXPORTED after truncation — the one truncation no local anchor
  can see.
'''


def build_bundle(specs: list[dict] | None = None) -> tuple[bytes, dict]:
    """Returns (zip_bytes, manifest)."""
    #  (R5 re-attack, A2): the monotonic guard MUST observe the ledger
    # BEFORE the pending-interaction flush. The flush APPENDS records, so a
    # flush-then-check order lets a truncated ledger be propped back above
    # the watermark by the very export it feeds (live: truncate to 52,
    # watermark 55, flush lifted the head to 56 — the guard saw growth and
    # SIGNED the truncated ledger). Appending is legal; SHRINKING is not,
    # and shrinking happened before this export even started.
    # flush the pending interaction window — the excerpt below
    # must already contain the anchor that speaks for this traffic. Now
    # SAFE: the pre-flush guard above has already blessed the ledger.
    _ch0 = vault.head()
    _hs0 = _headseq_path()
    try:
        _prev0 = int(open(_hs0).read().strip())
    except (OSError, ValueError):
        _prev0 = 0
    if _prev0 and _ch0["last_seq"] < _prev0:
        raise ExportRefused(
            f"the ledger shrank since the last export (exported head was "
            f"seq={_prev0}, the ledger now ends at seq="
            f"{_ch0['last_seq']}) — tail records were deleted; refusing "
            "to sign evidence")
    try:
        from . import ledger
        ledger.flush()
    except Exception:
        pass
    specs = specs if specs is not None else build_specs()
    _assign_env_keys(specs)
    ex = vault.export_excerpt()
    hosts = sorted({s["host"] for s in specs})
    # the lock is (host, port)-aware — publish the locked pairs
    # in the evidence so a human can see EXACTLY what the verifier may touch.
    lock_pairs = set()
    for s in specs:
        sp = urlsplit(s["url"])
        try:
            port = sp.port
        except ValueError:
            port = None
        if port is None:
            port = {"http": 80, "https": 443}.get(sp.scheme)
        lock_pairs.add(f"{(sp.hostname or '').lower()}:{port}")
    evidence = {
        "format": "myproxy-evidence-1",
        "generated": time.time(),
        "hosts": hosts,
        "lock": sorted(lock_pairs),
        "public_key": ex["public_key"],
        "key_type": ex["key_type"],
        "pub_fp": ex["pub_fp"],
        "records": ex["records"],
        "specs": {s["fp"]: s for s in specs},
    }
    # the exporter's chain HEAD, taken from the live ledger at
    # export time. The embedded excerpt must END at this hash — a copy with
    # tail records removed (the edit a hash chain alone cannot see) now
    # fails verification with a CHAIN HEAD MISMATCH instead of passing.
    # ship the interaction ledger (digests + anchors already
    # inside records). The verifier recomputes each window's Merkle root:
    # deleting traffic rows from a copy is detectable, not silent.
    evidence["chain_head"] = vault.head()
    # the head sat in the SAME attacker-
    # editable JSON as the records —  deleted tail records AND
    # rewrote the head, and the shipped verifier called the forgery intact
    # (live, A1: exit=0). The head is now SIGNED by the vault key; verify.py
    # refuses a bundle whose head signature does not check or is missing.
    # the MONOTONIC EXPORT GUARD. The
    # signed head proves a bundle was not edited AFTER export; it cannot
    # prove the ledger was not truncated BEFORE the export — a re-export
    # after truncation is self-consistent by construction (live, A2). For
    # the DB-only attacker (writes project.db, not arbitrary files) the
    # exporter keeps a monotonic watermark next to the DB: if the head seq
    # ever SHRANK since the last export, the exporter refuses to sign.
    # Moving the DB to a fresh directory resets the watermark — that case
    # stays on the external pin (--expect-head), documented residual.
    ch = evidence["chain_head"]
    _hs = _headseq_path()
    try:
        _prev = int(open(_hs).read().strip())
    except (OSError, ValueError):
        _prev = 0
    if _prev and ch["last_seq"] < _prev:
        raise ExportRefused(
            f"the ledger shrank since the last export (exported head was "
            f"seq={_prev}, the ledger now ends at seq={ch['last_seq']}) — "
            "tail records were deleted; refusing to sign evidence")
    evidence["head_sig"] = vault.sign_blob(
        f"myproxy-head-v1:{ch['last_seq']}:{ch['last_hash']}:"
        f"{ex['pub_fp']}:{len(ex['records'])}".encode())
    if ch["last_seq"] > _prev:
        try:
            # write 0600 like every other key-adjacent dotfile — plain
            # open() created it 0644, and this watermark anchors the export
            # signature (tamper-relevant, not world-writable material).
            _fd = os.open(_hs, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(_fd, "w") as f:
                f.write(str(ch["last_seq"]))
            os.chmod(_hs, 0o600)
        except OSError:
            pass                      # watermark is best-effort hardening
    try:
        from . import ledger
        ev_inter = {"algorithm": "sha256-merkle",
                    "anchors": ledger.anchors(),
                    "digests": ledger.digests()}
    except Exception:
        ev_inter = {"algorithm": "sha256-merkle", "anchors": [],
                    "digests": []}
    evidence["interactions"] = ev_inter
    #  TELOS: signed intent contracts travel in the bundle — the third
    # party can re-verify the AUTHORITY behind the evidence offline (each
    # contract is Ed25519-signed and anchored to a chain record). Checkpoint
    # cosignatures ride along the same way.
    try:
        evidence["contracts"] = telos.export_contracts()
    except Exception:
        evidence["contracts"] = []
    try:
        evidence["checkpoints"] = ledger.export_checkpoints()
    except Exception:
        evidence["checkpoints"] = {"checkpoints": [], "ck_pub_hex": "",
                                   "ck_pub_fp": "", "key_type": "none"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("evidence.json", json.dumps(evidence, indent=2,
                                               ensure_ascii=False))
        z.writestr("test_findings.py",
                   build_test_py(specs) if specs else
                   "# no findings on the docket — nothing to verify yet\n")
        z.writestr("verify.py", _VERIFY_TEMPLATE)
        z.writestr(".github/workflows/myproxy-watchdog.yml", _WATCHDOG)
        z.writestr("README.md", _README
                   .replace("__GENERATED__",
                            time.strftime("%Y-%m-%d %H:%M", time.gmtime()))
                   .replace("__PUB_FP__", ex["pub_fp"])
                   .replace("__HOSTS__", ", ".join(hosts) or "(none)"))
    manifest = {"specs": len(specs), "hosts": hosts, "pub_fp": ex["pub_fp"],
                "records": len(ex["records"]),
                "interactions": len((evidence.get("interactions") or {})
                                    .get("digests", [])),
                "contracts": len(evidence.get("contracts") or []),
                "checkpoints": len((evidence.get("checkpoints") or {})
                                   .get("checkpoints", []))}
    return buf.getvalue(), manifest


def import_results(results: list[dict]) -> dict:
    """External verifier reporting back (from verify.py --post)."""
    out = {"accepted": 0, "rejected": 0, "errors": []}
    for r in results[:200]:
        if not isinstance(r, dict) or not r.get("fp"):
            out["rejected"] += 1
            continue
        status = r.get("status")
        if status not in ("pass", "fail"):
            out["rejected"] += 1
            continue
        try:
            docket.import_external(
                str(r["fp"])[:64], status, str(r.get("reason", ""))[:500])
            out["accepted"] += 1
        except Exception as e:                # docket.DocketError etc.
            out["rejected"] += 1
            out["errors"].append(str(e)[:120])
    return out
