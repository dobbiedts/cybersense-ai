"""
CyberSense AI - watchlist threshold tuning.

For every request the API does NOT block, the watchlist logs it for review when
max(RF score, DL score) > watch threshold. This measures, per threshold:
  - how many missed attacks the watchlist would capture (the benefit)
  - how many harmless requests it would add to the review queue (the cost)

Runs INSIDE an API container, next to evaluate.py.

Usage:
    python /tmp/watchlist_tune.py --attack sqli --data /tmp/sqli.csv
    python /tmp/watchlist_tune.py --attack xss  --data /tmp/xss.csv
"""
import argparse
import json
import sys

import numpy as np

sys.path.insert(0, "/app")
sys.path.insert(0, "/tmp")

from evaluate import load_dataset, load_predictors, split_test_indices

DETECTION_THRESHOLD = 0.5
WATCH_THRESHOLDS = [0.45, 0.4, 0.35, 0.3, 0.25, 0.2, 0.15, 0.1, 0.05]


def tune(name, y, ml_score, dl_score):
    blocked = (ml_score > DETECTION_THRESHOLD) | (dl_score > DETECTION_THRESHOLD)
    peak = np.maximum(ml_score, dl_score)

    missed_attacks = (~blocked) & (y == 1)
    passed_benign = (~blocked) & (y == 0)
    n_missed, n_benign = int(missed_attacks.sum()), int(passed_benign.sum())

    print(f"\n=== {name} ===")
    print(f"Not blocked: {n_missed} attacks (missed) and {n_benign} harmless requests")
    print(f"{'Watch t':>8}{'Attacks caught':>16}{'% of missed':>13}"
          f"{'Harmless queued':>17}{'Per 10k harmless':>18}{'Queue precision':>17}")
    print("-" * 89)

    rows = {}
    for t in WATCH_THRESHOLDS:
        watched = peak > t
        caught = int((watched & missed_attacks).sum())
        noise = int((watched & passed_benign).sum())
        pct_missed = caught / n_missed if n_missed else 0.0
        per_10k = 10000 * noise / n_benign if n_benign else 0.0
        precision = caught / (caught + noise) if caught + noise else 0.0
        rows[t] = {"attacks_caught": caught, "pct_of_missed": round(pct_missed, 4),
                   "harmless_queued": noise, "per_10k_harmless": round(per_10k, 1),
                   "queue_precision": round(precision, 4)}
        print(f"{t:>8}{caught:>16}{pct_missed:>12.0%}{noise:>17}{per_10k:>18.1f}{precision:>16.0%}")

    return {"missed_attacks": n_missed, "harmless_not_blocked": n_benign, "thresholds": rows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", choices=["sqli", "xss"], required=True)
    parser.add_argument("--data", required=True)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    texts, y = load_dataset(args.data)
    ml_predict, dl_scores = load_predictors(args.attack)
    ml_score = ml_predict(texts)
    dl_score = dl_scores(texts)

    results = {"attack": args.attack,
               "full_dataset": tune("FULL DATASET", y, ml_score, dl_score)}
    hold = split_test_indices(len(y), args.test_size, args.seed)
    results["test_split"] = tune(f"TEST SPLIT (test_size={args.test_size}, random_state={args.seed})",
                                 y[hold], ml_score[hold], dl_score[hold])

    out = f"/tmp/watchlist_{args.attack}.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved results to {out}")


if __name__ == "__main__":
    main()