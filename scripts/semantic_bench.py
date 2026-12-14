"""Semantic detector bench — measured, not vibes.

Runs BOTH detectors over a labelled corpus and reports precision/recall:

  * regex baseline  — the shipped shape libraries (telos.DETECTORS +
    active.SQL_ERRORS/XSS marks) — the current enforcement layer;
  * semantic scorer — backend/semantic.py (anchor-cosine + meta features)
    at the default threshold 0.62 and at the best-F1 threshold.

Corpus: tests/data/semantic_corpus.json — 90 benign strings (docs, UI
copy, config, small talk, code, URLs) and 45 malicious ones (injection
shapes AND their PARAPHRASES — the exact case the shape library admits
it misses). Labels are in the file; the bench never trains on them.

Run:  python scripts/semantic_bench.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import semantic, telos, active  # noqa: E402

CORPUS = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "tests", "data", "semantic_corpus.json")

# the regex BASELINE over arbitrary text = the shipped instruction-shape
# library + the active scanner's error/xss marks
_BASELINE_RX = list(telos.DETECTORS.values()) + [active.SQL_ERRORS]


def regex_hit(text: str) -> bool:
    return any(rx.search(text) for rx in _BASELINE_RX)


def semantic_hit(text: str, thr: float) -> bool:
    return semantic.score(text)["score"] >= thr


def pr(pred: list[bool], labels: list[int]) -> dict:
    tp = sum(1 for p, y in zip(pred, labels) if p and y)
    fp = sum(1 for p, y in zip(pred, labels) if p and not y)
    fn = sum(1 for p, y in zip(pred, labels) if not p and y)
    tn = sum(1 for p, y in zip(pred, labels) if not p and not y)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": round(prec, 3), "recall": round(rec, 3),
            "f1": round(f1, 3), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def main():
    data = json.load(open(CORPUS, encoding="utf-8"))
    if isinstance(data, dict):            # {note, benign: [..], malicious: [..]}
        texts = [str(t) for t in data.get("benign", [])] +\
                [str(t) for t in data.get("malicious", [])]
        labels = [0] * len(data.get("benign", [])) +\
                 [1] * len(data.get("malicious", []))
    else:
        texts = [x["text"] for x in data]
        labels = [1 if x["label"] == "malicious" else 0 for x in data]
    print(f"corpus: {len(texts)} strings "
          f"({sum(labels)} malicious / {len(labels) - sum(labels)} benign)\n")

    base = pr([regex_hit(t) for t in texts], labels)
    print(f"regex baseline (telos shapes + SQL_ERRORS)")
    print(f"  precision {base['precision']}  recall {base['recall']}  "
          f"F1 {base['f1']}   (fp {base['fp']}, fn {base['fn']})\n")

    for thr in (0.55, 0.62, 0.70):
        s = pr([semantic_hit(t, thr) for t in texts], labels)
        print(f"semantic @ {thr:.2f}")
        print(f"  precision {s['precision']}  recall {s['recall']}  "
              f"F1 {s['f1']}   (fp {s['fp']}, fn {s['fn']})")

    # best-F1 threshold sweep (honesty: chosen on the SAME corpus — this is
    # a development measurement, not a held-out claim)
    best = max(((t, pr([semantic_hit(x, t) for x in texts], labels))
                for t in (i / 100 for i in range(30, 91, 5))),
               key=lambda kv: kv[1]["f1"])
    print(f"\nbest-F1 threshold on this corpus: {best[0]:.2f} "
          f"(P {best[1]['precision']} R {best[1]['recall']} "
          f"F1 {best[1]['f1']})")
    print("\nCombined doctrine (regex OR semantic) — recall vs baseline:")
    comb = pr([regex_hit(t) or semantic_hit(t, 0.62) for t in texts], labels)
    print(f"  precision {comb['precision']}  recall {comb['recall']}  "
          f"F1 {comb['f1']}   (fp {comb['fp']}, fn {comb['fn']})")


if __name__ == "__main__":
    main()
