"""
Evaluate the detector on the labelled sample set (data/sample_urls.csv).

    python3 evaluate.py            -> printed report
    python3 evaluate.py --json     -> machine-readable metrics

"Positive" = phishing. A URL classified "Suspicious" counts as a positive
prediction; "Potentially Safe" counts as negative.
"""

import csv
import json
import os
import sys
from collections import Counter

from detector import analyze

BASE = os.path.dirname(os.path.abspath(__file__))


def run():
    with open(os.path.join(BASE, "data", "sample_urls.csv"), newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    tp = fp = tn = fn = 0
    rule_hits = Counter()
    errors = []
    scores = {"legitimate": [], "phishing": []}
    for row in rows:
        rep = analyze(row["url"])
        predicted_phish = rep["verdict"] == "Suspicious"
        actual_phish = row["label"] == "phishing"
        scores[row["label"]].append(rep["score"])
        for c in rep["checks"]:
            if c["flagged"] and actual_phish:
                rule_hits[c["name"]] += 1
        if predicted_phish and actual_phish:
            tp += 1
        elif predicted_phish and not actual_phish:
            fp += 1
            errors.append(("false positive", row["url"], rep["score"]))
        elif not predicted_phish and actual_phish:
            fn += 1
            errors.append(("false negative", row["url"], rep["score"]))
        else:
            tn += 1

    total = len(rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "total": total,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": (tp + tn) / total,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "avg_score_legitimate": sum(scores["legitimate"]) / max(len(scores["legitimate"]), 1),
        "avg_score_phishing": sum(scores["phishing"]) / max(len(scores["phishing"]), 1),
        "rule_hits_on_phishing": rule_hits.most_common(),
        "errors": errors,
    }


if __name__ == "__main__":
    m = run()
    if "--json" in sys.argv:
        print(json.dumps(m, indent=2))
        sys.exit(0)
    print("Samples evaluated : {}".format(m["total"]))
    print("Accuracy          : {:.1%}".format(m["accuracy"]))
    print("Precision         : {:.1%}".format(m["precision"]))
    print("Recall            : {:.1%}".format(m["recall"]))
    print("F1 score          : {:.1%}".format(m["f1"]))
    print("Confusion matrix  : TP={tp} FP={fp} TN={tn} FN={fn}".format(**m))
    print("Avg score legit   : {:.1f}".format(m["avg_score_legitimate"]))
    print("Avg score phish   : {:.1f}".format(m["avg_score_phishing"]))
    print("\nMisclassified:")
    for kind, url, score in m["errors"]:
        print("  {:<15} score {:>3}  {}".format(kind, score, url))
