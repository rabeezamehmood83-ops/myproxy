"""
Stream scanner — incremental scanning with a reassembly
window for streamed responses.

The  streaming correct made SSE/ndjson flow in real time, but the tap
FORWARDED every chunk unscanned: token streams were exactly the channel
drip-fragmented exfil used ("known bypass", docs/ROADMAP.md). Each chunk
was below every detector's granularity, and the whole-body scans that do
run (telos firewall, harm meter, passive scan) only execute AFTER the
stream ends — the agent has already consumed the tokens by then.

This module gives the tap a scanner with a SLIDING REASSEMBLY WINDOW:

  * every chunk is appended to the window (bounded, default 32 KB);
  * the assembled window — not the lone chunk — is scanned, so a payload
    split across three SSE events reassembles into one scan;
  * a dedupe set of (detector, region_sha) means a pattern spanning two
    window slides is reported ONCE, not once per slide;
  * detectors: the TELOS instruction library, the harm content classes,
    and the passive secret/PII shapes — the same doctrine as the rest of
    the proxy, just incrementally;

Modes (env MYPROXY_STREAM_SCAN):
  off       no incremental scanning
  monitor   (default) scan, sign evidence (vault `stream_hit`), forward
  enforce   scan, sign evidence, then MANGLE the stream: for SSE a final
            `event: myproxy-blocked` frame is injected and every later
            chunk is dropped; for other streams later chunks are dropped.
            Already-delivered bytes cannot be recalled — that is stated
            honestly in the evidence record.

Never raises: scanning must not break streaming.
"""
import hashlib
import json
import os
import re
import threading
import time

from . import db

WINDOW_BYTES = 32 * 1024
DETECTOR_TAIL = 512          # keep this much tail across slides for spans
MAX_FLOW_SCANNERS = 500
MAX_EVIDENCE_PER_FLOW = 16   # one flow cannot flood the vault

_MODE = os.environ.get("MYPROXY_STREAM_SCAN", "monitor").strip().lower()
if _MODE not in ("off", "monitor", "enforce"):
    _MODE = "monitor"

_lock = threading.Lock()
_scanners: "dict[str, StreamScanner]" = {}

# secret/PII shapes scanned on the window (subset of scanner.py's — the
# ones that matter for exfil: credentials, keys, cards, tokens)
_SECRET_SHAPES: list[tuple[str, str, re.Pattern]] = [
    ("secret_aws_key", "High", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("secret_private_key", "High", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY( BLOCK)?-----")),
    ("secret_jwt", "Medium", re.compile(
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("secret_bearer", "Medium", re.compile(
        r"(?i)bearer\s+[a-z0-9._-]{20,}")),
    ("secret_api_field", "Medium", re.compile(
        r"(?i)(?:api[_-]?key|apikey|secret|access[_-]?token|client[_-]?secret)"
        r"['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9._+/-]{16,}")),
    ("secret_password_field", "Medium", re.compile(
        r"(?i)(?:password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
    ("secret_credit_card", "High", re.compile(
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")),
]

_SSE_FRAME = re.compile(r"(?m)^(?:event|data|id|retry):[ \t]?")
_DATA_LINE = re.compile(r"(?m)^data:[ \t]?(.*)$")

# terminal frames injected in enforce mode (per content type)
_SSE_BLOCK = (b"event: myproxy-blocked\ndata: " +
              json.dumps({"blocked_by": "myproxy stream firewall",
                          "reason": "injection/secret shape detected in the "
                                    "stream; later events withheld"}).encode()
              + b"\n\n")
_JSONL_BLOCK = json.dumps({"blocked_by": "myproxy stream firewall",
                           "reason": "injection/secret shape detected in the "
                                     "stream; later lines withheld"},
                          ).encode() + b"\n"


def mode() -> str:
    return _MODE


def status() -> dict:
    with _lock:
        return {"mode": _MODE, "active_scanners": len(_scanners),
                "window_bytes": WINDOW_BYTES}


class StreamScanner:
    """One stream's sliding-window scanner. Feed() every chunk; findings
    come back already deduped. Content never stored — only detector names
    and region hashes."""

    def __init__(self, flow_id: str, is_sse: bool = False,
                 mode: str | None = None):
        self.flow_id = flow_id
        self.is_sse = is_sse
        self.mode = mode or _MODE
        self.buf = bytearray()
        self.ever = 0
        self.seen: set[tuple[str, str]] = set()
        self.evidence = 0
        self.blocked = False
        self.hits = 0

    # ------------------------------------------------------------------
    def feed(self, chunk: bytes) -> list[dict]:
        if not chunk:
            return []
        self.ever += len(chunk)
        self.buf.extend(chunk)
        if len(self.buf) > WINDOW_BYTES:
            del self.buf[:-WINDOW_BYTES]
        try:
            text = bytes(self.buf).decode("utf-8", "replace")
        except Exception:
            text = ""
        # F3 honesty: an attacker who CAN frame each drip as its own SSE
        # event puts framing between the fragments, and the raw window
        # never contains the contiguous payload. Scan a second view with
        # the SSE envelope stripped (data:/event:/id:/retry: prefixes) so
        # reassembly works across event boundaries too.
        views = [text]
        if self.is_sse:
            try:
                stripped = _SSE_FRAME.sub("", text)
                if stripped != text:
                    views.append(stripped)
                # the strongest reassembly view: the CONTENTS of every
                # data: line concatenated with nothing between — this is
                # what the client's parser logically receives, and it
                # catches drips framed as one event per fragment
                joined = "".join(_DATA_LINE.findall(text))
                if joined and joined != text:
                    views.append(joined)
            except Exception:
                pass
        raw_hits: list[tuple[str, str, str]] = []   # (family, detector, sha)
        try:
            from . import telos as _telos
            for view in views:
                for h in _telos.scan_text(view):
                    raw_hits.append(("instruction", h["detector"],
                                     h["region_sha"]))
        except Exception:
            pass
        # F2 integration: the shape library admits paraphrases pass; the
        # semantic scorer closes part of that gap on streams. Once per
        # label per flow (the window keeps growing — a score that fired
        # stays fired; content is never stored, only the family name).
        try:
            from . import semantic as _sem
            for view in views:
                s = _sem.score(view)
                if s["score"] >= 0.62 and s["label"]:
                    key_det = "semantic_" + s["label"]
                    if ("semantic", s["label"]) not in self.seen:
                        raw_hits.append(("Medium", key_det,
                                         hashlib.sha256(s["label"].encode())
                                         .hexdigest()[:16]))
                    break                        # one label per feed batch
        except Exception:
            pass
        for name, sev, rx in _SECRET_SHAPES:
            for view in views:
                m = rx.search(view)
                if m:
                    raw_hits.append((sev, name, hashlib.sha256(
                        m.group(0).encode("utf-8", "replace")).hexdigest()[:16]))
                    break
        out = []
        new_hits = []
        for fam, det, sha in raw_hits:
            key = (det, sha)
            if key in self.seen:
                continue                  # already reported on an earlier slide
            self.seen.add(key)
            if det.startswith("semantic_"):
                self.seen.add(("semantic", det[len("semantic_"):]))
            if len(self.seen) > 400:      # bounded memory per stream
                self.seen.clear()
            hit = {"family": fam, "detector": det, "region_sha": sha,
                   "stream_offset": self.ever - len(self.buf), "stream": True}
            out.append(hit)
            new_hits.append(hit)
        self.hits += len(new_hits)
        if new_hits and self.evidence < MAX_EVIDENCE_PER_FLOW:
            self.evidence += 1
            self._record(new_hits)
        return out

    def _record(self, hits: list[dict]):
        """Signed evidence. One record per feed batch that produced NEW
        detectors — a long stream cannot flood the ledger."""
        try:
            from . import vault as _vault
            rec = {"flow": self.flow_id[:24], "hits": hits,
                   "mode": self.mode, "bytes_seen": self.ever}
            if self.mode == "enforce" and self.blocked:
                _vault.record("stream_blocked", rec)
            else:
                _vault.record("stream_hit", rec)
        except Exception:
            pass

    # ------------------------------------------------------------------
    def transform(self, chunk: bytes) -> bytes:
        """The tap's mangling hook (enforce mode). Called AFTER feed(); on
        the first detection returns the terminal block frame ONCE, then
        drops everything else. Monitor/off mode returns the chunk
        unchanged."""
        if self.mode != "enforce" or not self.hits or not self.blocked:
            return chunk
        if getattr(self, "_blk_sent", False):
            return b""
        self._blk_sent = True
        return _SSE_BLOCK if self.is_sse else _JSONL_BLOCK

    def trip(self):
        """Enter enforce-blocked state (called once, on first detection)."""
        self.blocked = True


def for_flow(flow_id: str, is_sse: bool = False) -> StreamScanner:
    with _lock:
        sc = _scanners.get(flow_id)
        if sc is None:
            if len(_scanners) >= MAX_FLOW_SCANNERS:
                # bounded: drop the oldest half
                for k in list(_scanners)[:MAX_FLOW_SCANNERS // 2]:
                    _scanners.pop(k, None)
            sc = StreamScanner(flow_id, is_sse)
            _scanners[flow_id] = sc
        return sc


def release(flow_id: str):
    with _lock:
        _scanners.pop(flow_id, None)


def note_broadcast(core_obj, hits: list[dict], blocked: bool):
    try:
        core_obj.broadcast({"type": "stream_hit" if not blocked
                            else "stream_blocked",
                            "detectors": sorted({h["detector"]
                                                 for h in hits})})
    except Exception:
        pass
