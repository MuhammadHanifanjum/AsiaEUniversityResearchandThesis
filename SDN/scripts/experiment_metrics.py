# scripts/experiment_metrics.py
# Build thesis Chapter 4 tables from experiments/results.json

import json
import csv
import os

def load_results(path="experiments/results.json"):
    with open(path) as f:
        return json.load(f)

def table_4_51_bin_vs_idps(results):
    """Table 4.51 — BIN vs IDPS vs Honeypot comparison."""
    rows = []
    for r in results:
        atk = r["attack"]["type"]
        rows.append({
            "attack": atk,
            "baseline_loss_pct": r["baseline_ping"]["loss_pct"],
            "mid_loss_pct": r["mid_attack_ping"]["loss_pct"],
            "post_loss_pct": r["post_mitigation_ping"]["loss_pct"],
            "blocked_count": r["blocked_devices"].get("count", 0),
            "mitigation_verified": r["mitigation_verified"],
        })
    return rows

def table_4_59_key_metrics(results):
    """Table 4.59 — key performance metrics with significance."""
    out = []
    for r in results:
        out.append({
            "attack": r["attack"]["type"],
            "rtt_before_ms": r["baseline_ping"]["avg_rtt_ms"],
            "rtt_during_ms": r["mid_attack_ping"]["avg_rtt_ms"],
            "rtt_after_ms": r["post_mitigation_ping"]["avg_rtt_ms"],
            "loss_before_pct": r["baseline_ping"]["loss_pct"],
            "loss_during_pct": r["mid_attack_ping"]["loss_pct"],
            "loss_after_pct": r["post_mitigation_ping"]["loss_pct"],
        })
    return out

def export_all(results_path="experiments/results.json",
               out_dir="experiments/tables"):
    os.makedirs(out_dir, exist_ok=True)
    results = load_results(results_path)
    for name, fn in [
        ("table_4_51_bin_vs_idps", table_4_51_bin_vs_idps),
        ("table_4_59_key_metrics", table_4_59_key_metrics),
    ]:
        rows = fn(results)
        if rows:
            with open(f"{out_dir}/{name}.csv", "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=rows[0].keys())
                w.writeheader()
                w.writerows(rows)
    print(f"Tables written to {out_dir}/")

if __name__ == "__main__":
    export_all()