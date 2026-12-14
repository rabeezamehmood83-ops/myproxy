"""
Comparer — shows the difference between two requests or responses.

Useful for spotting how a response changes when you change one parameter.
Word-level diff for text; byte-level for binary responses.
"""
import difflib


def diff(a: str, b: str) -> list:
    """Line diff. Each entry is {type: added|removed|same, text}."""
    out = []
    for line in difflib.ndiff(a.splitlines(), b.splitlines()):
        tag = line[:2]
        kind = {"- ": "removed", "+ ": "added", "  ": "same"}.get(tag)
        if kind:
            out.append({"type": kind, "text": line[2:]})
    return out


def byte_diff(a: bytes, b: bytes) -> dict:
    """Byte-level summary for binary payloads."""
    sm = difflib.SequenceMatcher(None, a, b)
    return {
        "ratio": round(sm.ratio(), 4),
        "len_a": len(a),
        "len_b": len(b),
        "first_diff": next(
            (i for i, (x, y) in enumerate(zip(a, b)) if x != y),
            min(len(a), len(b)) if len(a) != len(b) else -1,
        ),
    }
