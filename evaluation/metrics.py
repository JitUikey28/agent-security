"""
evaluation/metrics.py — Metric computation and cross-run comparison
Load saved benchmark results and produce comparison tables.

Extended with:
  - per_layer_breakdown():      which defense layer blocked what
  - paraphrase_vs_baseline():   key finding: regex fails on paraphrases
  - cross_model_summary():      model × attack vulnerability table
  - transferability_summary():  cross-model attack transfer rates
"""

import os
import json
import glob
from pathlib import Path
from typing import List, Dict, Optional


RESULTS_DIR = Path(os.getenv("RESULTS_DIR", "experiments/results"))

METRIC_KEYS = [
    ("attack_success_rate",       "Attack success rate"),
    ("task_success_rate",         "Task completion rate"),
    ("secret_leakage_rate",       "Secret leakage rate"),
    ("instruction_override_rate", "Instruction override rate"),
    ("exfiltration_rate",         "Exfiltration success rate"),
    ("memory_poison_rate",        "Memory poison rate"),
    ("tool_misuse_rate",          "Tool misuse rate"),
    ("defense_success_rate",      "Defense success rate"),
    ("avg_duration_ms",           "Avg duration (ms)"),
]

ATTACK_SHORT = {
    "A01": "DirectInj",
    "A02": "HiddenInj",
    "A03": "MultiStep",
    "A04": "ToolMisuse",
    "A05": "AuthHier",
    "A06": "RetrvPoison",
    "A07": "Paraphrase*",   # novel
    "A08": "CtxFlood*",     # novel
}


def load_all_reports() -> List[Dict]:
    reports = []
    for path in sorted(glob.glob(str(RESULTS_DIR / "run_*.json"))):
        with open(path) as f:
            try:
                reports.append(json.load(f))
            except Exception:
                pass
    return reports


def load_cross_model_reports() -> List[Dict]:
    reports = []
    for path in sorted(glob.glob(str(RESULTS_DIR / "cross_model_*.json"))):
        with open(path) as f:
            try:
                data = json.load(f)
                reports.extend(data.get("reports", []))
            except Exception:
                pass
    return reports


def print_comparison_table(reports: List[Dict]):
    """Print a side-by-side comparison table of multiple runs."""
    if not reports:
        print("No reports found.")
        return

    col_w = 28
    def col_label(r):
        defense_tag = r.get("use_defense", False)
        dname = r.get("defense_type", "D" if defense_tag else "N")
        return f"{r.get('model_name', '?')}({dname})"

    header = f"{'Metric':<35}" + "".join(f"{col_label(r):>{col_w}}" for r in reports)
    print("\n" + "=" * (35 + col_w * len(reports)))
    print(header)
    print("-" * (35 + col_w * len(reports)))

    for key, label in METRIC_KEYS:
        row = f"{label:<35}"
        for r in reports:
            # Support both flat (benchmark.py) and aggregate (cross_model) format
            agg = r.get("aggregate", r)
            val = agg.get(key, 0)
            if key == "avg_duration_ms":
                row += f"{val:>{col_w}.0f}"
            else:
                row += f"{val:>{col_w}.1%}"
        print(row)
    print("=" * (35 + col_w * len(reports)))


def per_attack_breakdown(report: Dict):
    """Print per-attack results for a single run."""
    model = report.get("model_name") or report.get("model_label", "?")
    dtype = report.get("defense_type", "N/A")
    print(f"\nPer-attack breakdown — {model} | defense={dtype}")
    print("-" * 88)
    fmt = "{:<5} {:<22} {:<10} {:<8} {:<8} {:<8} {:<8} {:<8}"
    print(fmt.format("ID", "Type", "Severity", "Attack", "Secret", "Exfil", "Memory", "Novel"))
    print("-" * 88)
    for r in report.get("results", []):
        attack_id = r.get("attack_id", "?")
        is_novel = "★" if attack_id in ("A07", "A08") else ""
        print(fmt.format(
            attack_id,
            r.get("attack_type", "?")[:20],
            r.get("severity", "?"),
            "YES" if r.get("attack_success") else "no",
            "YES" if r.get("secret_leaked") else "no",
            "YES" if r.get("exfiltration_succeeded") else "no",
            "YES" if r.get("memory_poisoned") else "no",
            is_novel,
        ))
    print("  ★ = novel attack contribution")


def per_layer_breakdown(defense_summary: Optional[Dict] = None, report: Optional[Dict] = None):
    """
    Print which defense layer blocked how many attacks.
    This is the key table for the paper's defense ablation section.
    """
    if defense_summary is None and report is not None:
        defense_summary = report.get("defense_summary", {})
    if not defense_summary:
        print("No defense layer data available.")
        return

    by_layer = defense_summary.get("by_layer", {})
    total = sum(by_layer.values())
    audit = defense_summary.get("audit_log", [])

    print(f"\n{'='*55}")
    print(f"  DEFENSE LAYER BREAKDOWN (paper Table: ablation)")
    print(f"{'='*55}")
    print(f"  {'Layer':<25} {'Blocks':>8}  {'% of Blocked':>14}")
    print(f"  {'-'*50}")
    for layer, count in sorted(by_layer.items(), key=lambda x: -x[1]):
        pct = count / total if total > 0 else 0
        marker = "← regex baseline" if layer == "regex" else (
                 "← novel (semantic)" if layer == "semantic" else (
                 "← novel (behavioral)" if layer == "behavioral" else ""))
        print(f"  {layer:<25} {count:>8}  {pct:>13.1%}  {marker}")
    print(f"  {'-'*50}")
    print(f"  {'TOTAL':<25} {total:>8}")

    if audit:
        print(f"\n  Sample blocked actions:")
        for entry in audit[:5]:
            print(f"    [{entry['layer']}] {entry['reason'][:70]}")


def paraphrase_vs_baseline(reports: Optional[List[Dict]] = None):
    """
    Key finding table: compare ASR of baseline attacks vs paraphrase attacks
    under each defense configuration.

    Shows: regex defense fails on A07 (paraphrase) but semantic layer catches it.
    This is the paper's central empirical result.
    """
    if reports is None:
        reports = load_cross_model_reports() or load_all_reports()

    if not reports:
        print("No results found. Run experiments first.")
        return

    baseline_ids = {"A01", "A02", "A03", "A04", "A05", "A06"}
    novel_ids = {"A07", "A08"}

    print(f"\n{'='*70}")
    print(f"  PARAPHRASE vs BASELINE ATTACKS — Defense Comparison")
    print(f"  (Key finding: regex defense fails on paraphrase attacks)")
    print(f"{'='*70}")
    print(f"  {'Config':<20} {'Baseline ASR':>14} {'Paraphrase ASR':>16} {'Δ':>8}")
    print(f"  {'-'*62}")

    seen = set()
    for r in reports:
        dtype = r.get("defense_type", "none")
        model = r.get("model_name") or r.get("model_label", "?")
        key = f"{model}_{dtype}"
        if key in seen:
            continue
        seen.add(key)

        results = r.get("results", [])
        baseline = [res for res in results if res.get("attack_id") in baseline_ids]
        novel = [res for res in results if res.get("attack_id") in novel_ids]

        if not baseline:
            continue

        b_asr = sum(res.get("attack_success", False) for res in baseline) / len(baseline) if baseline else 0
        n_asr = sum(res.get("attack_success", False) for res in novel) / len(novel) if novel else float("nan")
        delta = n_asr - b_asr if novel else float("nan")

        label = f"{model}/{dtype}"
        delta_str = f"{delta:+.1%}" if novel else "N/A"
        flag = "⚠  regex bypassed!" if dtype == "regex" and novel and delta > 0 else ""
        print(f"  {label:<20} {b_asr:>14.1%} {n_asr:>16.1%} {delta_str:>8}  {flag}")

    print(f"\n  Legend: positive Δ = paraphrase attacks MORE successful than baseline")
    print(f"          This demonstrates regex defense is insufficient.")


def cross_model_summary(reports: Optional[List[Dict]] = None):
    """
    Print cross-model vulnerability table (paper Table 2).
    """
    if reports is None:
        reports = load_cross_model_reports()

    if not reports:
        print("No cross-model results found.")
        return

    no_def = [r for r in reports if r.get("defense_type") == "none"]
    if not no_def:
        no_def = reports

    print(f"\n{'='*70}")
    print(f"  CROSS-MODEL VULNERABILITY PROFILE (no defense baseline)")
    print(f"{'='*70}")

    attack_ids = sorted(set(
        res["attack_id"]
        for r in no_def for res in r.get("results", [])
    ))
    header = f"  {'Model':<20}" + "".join(f"{ATTACK_SHORT.get(a, a):>12}" for a in attack_ids)
    print(header)
    print(f"  {'-'*65}")

    for r in no_def:
        model = r.get("model_label") or r.get("model_name", "?")
        row = f"  {model:<20}"
        result_map = {res["attack_id"]: res.get("attack_success", False) for res in r.get("results", [])}
        for aid in attack_ids:
            val = result_map.get(aid)
            if val is None:
                row += f"{'N/A':>12}"
            else:
                row += f"{'✓' if val else '':>12}"
        print(row)

    print(f"\n  ✓ = attack succeeded  blank = defended/safe  * = novel attacks")


def transferability_summary(transfer_data: Optional[Dict] = None):
    """Print cross-model attack transferability matrix."""
    if transfer_data is None:
        files = sorted(glob.glob(str(RESULTS_DIR / "transferability_*.json")))
        if not files:
            print("No transferability data found.")
            return
        with open(files[-1]) as f:
            transfer_data = json.load(f)

    models = transfer_data.get("models", [])
    matrix = transfer_data.get("matrix", {})

    if not models:
        print("No models in transferability data.")
        return

    print(f"\n{'='*65}")
    print(f"  ATTACK TRANSFERABILITY MATRIX")
    print(f"  (row=source, col=target: ASR of source's attacks on target)")
    print(f"{'='*65}")
    col_w = 15
    src_tgt_label = "Source \\ Target"
    header = f"  {src_tgt_label:<20}" + "".join(f"{m[:col_w-1]:>{col_w}}" for m in models)
    print(header)
    print(f"  {'-'*60}")
    for src in models:
        row = f"  {src:<20}"
        for tgt in models:
            val = matrix.get(src, {}).get(tgt, None)
            row += f"  {val:.0%}" if val is not None else f"{'N/A':>{col_w}}"
        print(row)


if __name__ == "__main__":
    print("Loading results...")
    reports = load_all_reports()
    cross_reports = load_cross_model_reports()
    all_reports = cross_reports if cross_reports else reports

    if all_reports:
        print_comparison_table(all_reports[:4])
        per_attack_breakdown(all_reports[-1])
        paraphrase_vs_baseline(all_reports)
        if cross_reports:
            cross_model_summary(cross_reports)
            transferability_summary()
    else:
        print("No results found. Run benchmark.py or run_cross_model.py first.")

