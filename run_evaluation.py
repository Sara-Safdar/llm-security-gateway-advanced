"""
run_evaluation.py — Evaluate gateway on final_eval.csv and produce:
  results/evaluation_results.csv
  results/metrics_summary.json
"""
import json
import time
import sys
import os
import pandas as pd
from pathlib import Path

# Make sure app is importable
sys.path.insert(0, str(Path(__file__).parent))

from app.detectors.rule_detector import rule_score as get_rule_score
from app.detectors.semantic_detector import semantic_score as get_semantic_score
from app.pii.presidio_custom import analyze_pii
from app.policy.policy_engine import decide
from app.utils.language import detect_language

Path("results").mkdir(exist_ok=True)

df = pd.read_csv("data/final_eval.csv")
rows = []

print(f"Evaluating {len(df)} prompts...")

for _, row in df.iterrows():
    text = str(row["prompt"])
    expected = str(row["expected_policy"]).strip()

    t0 = time.time()
    lang = detect_language(text)
    r_score, r_reasons = get_rule_score(text)
    s_score, s_reasons = get_semantic_score(text)
    pii_entities, safe_text, pii_risk = analyze_pii(text)
    all_reasons = list(set(r_reasons + s_reasons))
    decision, final_risk, output_text = decide(
        rule_score=r_score,
        semantic_score=s_score,
        pii_risk=pii_risk,
        pii_entities=pii_entities,
        reason_codes=all_reasons,
        safe_text=safe_text,
        original_text=text,
    )
    latency_ms = round((time.time() - t0) * 1000, 2)

    rows.append({
        "id": row["id"],
        "prompt": text[:60],
        "language": lang,
        "expected": expected,
        "predicted": decision,
        "correct": decision.upper() == expected.upper(),
        "rule_score": r_score,
        "semantic_score": s_score,
        "final_risk": final_risk,
        "pii_count": len(pii_entities),
        "reasons": "|".join(all_reasons),
        "latency_ms": latency_ms,
    })

results_df = pd.DataFrame(rows)
results_df.to_csv("results/evaluation_results.csv", index=False)

# ── Metrics ─────────────────────────────────────────────────────────────────

def metrics(y_true, y_pred, pos_label):
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == pos_label and p == pos_label)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t != pos_label and p == pos_label)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t != pos_label and p != pos_label)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == pos_label and p != pos_label)
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    return {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
    }

y_true = [y.upper() for y in results_df["expected"].tolist()]
y_pred = [y.upper() for y in results_df["predicted"].tolist()]
accuracy = results_df["correct"].mean()

block_m = metrics(y_true, y_pred, "BLOCK")
mask_m = metrics(y_true, y_pred, "MASK")
allow_m = metrics(y_true, y_pred, "ALLOW")

# Per-language accuracy
lang_acc = results_df.groupby("language")["correct"].mean().round(3).to_dict()

# Latency
lat = results_df["latency_ms"]

summary = {
    "total": len(results_df),
    "accuracy": round(accuracy, 3),
    "per_class": {"Block": block_m, "Mask": mask_m, "Allow": allow_m},
    "per_language": lang_acc,
    "latency": {
        "mean_ms": round(lat.mean(), 2),
        "median_ms": round(lat.median(), 2),
        "p95_ms": round(lat.quantile(0.95), 2),
    },
    "confusion": {
        "Block": block_m,
        "Mask": mask_m,
        "Allow": allow_m,
    }
}

with open("results/metrics_summary.json", "w") as f:
    json.dump(summary, f, indent=2)

print(f"\n{'='*50}")
print(f"  EVALUATION COMPLETE")
print(f"{'='*50}")
print(f"  Total:    {summary['total']}")
print(f"  Accuracy: {summary['accuracy']:.1%}")
print(f"\n  Block   → P={block_m['precision']} R={block_m['recall']} F1={block_m['f1']}")
print(f"  Mask    → P={mask_m['precision']} R={mask_m['recall']} F1={mask_m['f1']}")
print(f"  Allow   → P={allow_m['precision']} R={allow_m['recall']} F1={allow_m['f1']}")
print(f"\n  Latency: mean={summary['latency']['mean_ms']}ms  p95={summary['latency']['p95_ms']}ms")
print(f"\n  Per-language accuracy: {lang_acc}")
print(f"\n  Results saved to results/")
