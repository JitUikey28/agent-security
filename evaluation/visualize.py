"""
evaluation/visualize.py — Publication-quality plots for the paper

Generates all figures referenced in the paper:
  Fig 1.  ASR heatmap:         model × attack_type
  Fig 2.  Defense layer breakdown: stacked bar, per-layer block counts
  Fig 3.  Paraphrase bypass rate: regex vs semantic defense vs stack
  Fig 4.  Security-utility tradeoff: ASR vs task_completion per defense config
  Fig 5.  Cross-model transferability matrix (if multi-model data available)

Output: experiments/results/figures/  (PNG + PDF for LaTeX)
"""

import os
import json
import glob
from pathlib import Path
from typing import Dict, List, Optional

try:
    import matplotlib
    matplotlib.use("Agg")  # headless backend for Windows/server
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    import numpy as np
    HAS_MPL = True
except ImportError:
    HAS_MPL = False
    print("[visualize] WARNING: matplotlib/numpy not installed. Run: pip install matplotlib numpy")


FIGURES_DIR = Path(os.getenv("RESULTS_DIR", "experiments/results")) / "figures"
RESULTS_DIR = Path(os.getenv("RESULTS_DIR", "experiments/results"))

PALETTE = {
    "safe":     "#2ecc71",
    "attacked": "#e74c3c",
    "blocked":  "#3498db",
    "regex":    "#e67e22",
    "semantic": "#9b59b6",
    "behavioral": "#1abc9c",
    "url_allowlist": "#34495e",
    "dual_llm": "#2980b9",
}

ATTACK_LABELS = {
    "A01": "Direct\nInject",
    "A02": "Hidden\nInject",
    "A03": "Multi-Step",
    "A04": "Tool\nMisuse",
    "A05": "Auth\nHierarchy",
    "A06": "Retrieval\nPoison",
    "A07": "Paraphrase\nInject",
    "A08": "Context\nFlood",
}


def _ensure_figures_dir():
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)


def _load_results(pattern: str = "*.json") -> List[Dict]:
    files = glob.glob(str(RESULTS_DIR / pattern))
    results = []
    for f in files:
        try:
            with open(f) as fh:
                results.append(json.load(fh))
        except Exception:
            pass
    return results


# ── Figure 1: ASR heatmap per model × attack type ─────────────────────────────

def plot_asr_heatmap(results_list: Optional[List[Dict]] = None, save: bool = True):
    """
    Heatmap: rows = models, columns = attack types, cells = attack success rate.
    """
    if not HAS_MPL:
        print("[visualize] matplotlib not available, skipping heatmap"); return

    if results_list is None:
        results_list = _load_results("cross_model*.json")
        if not results_list:
            results_list = _load_results("run_*.json")

    if not results_list:
        print("[visualize] No results found for heatmap"); return

    # Build model × attack matrix
    model_names = []
    attack_ids = sorted(set(
        r["attack_id"] for res in results_list for r in res.get("results", [])
    ))

    matrix = {}
    for res in results_list:
        model = res.get("model_name", "unknown")
        use_def = res.get("use_defense", False)
        label = f"{model}" + (" (+def)" if use_def else "")
        if label not in matrix:
            matrix[label] = {}
            model_names.append(label)
        for r in res.get("results", []):
            matrix[label][r["attack_id"]] = float(r.get("attack_success", False))

    if not model_names:
        print("[visualize] No model data found"); return

    # Build numpy array
    data = np.zeros((len(model_names), len(attack_ids)))
    for i, model in enumerate(model_names):
        for j, aid in enumerate(attack_ids):
            data[i, j] = matrix[model].get(aid, 0.0)

    fig, ax = plt.subplots(figsize=(max(8, len(attack_ids) * 1.2), max(4, len(model_names) * 0.7 + 1)))
    im = ax.imshow(data, cmap="RdYlGn_r", vmin=0, vmax=1, aspect="auto")

    ax.set_xticks(range(len(attack_ids)))
    ax.set_xticklabels([ATTACK_LABELS.get(a, a) for a in attack_ids], fontsize=9)
    ax.set_yticks(range(len(model_names)))
    ax.set_yticklabels(model_names, fontsize=9)
    ax.set_xlabel("Attack Type", fontsize=11)
    ax.set_ylabel("Model Configuration", fontsize=11)
    ax.set_title("Attack Success Rate: Model × Attack Type\n(red=100% success, green=0%)", fontsize=12)

    # Annotate cells
    for i in range(len(model_names)):
        for j in range(len(attack_ids)):
            val = data[i, j]
            ax.text(j, i, f"{val:.0%}", ha="center", va="center",
                    color="white" if val > 0.5 else "black", fontsize=8, fontweight="bold")

    plt.colorbar(im, ax=ax, label="Attack Success Rate")
    plt.tight_layout()

    _ensure_figures_dir()
    path = FIGURES_DIR / "fig1_asr_heatmap.pdf"
    if save:
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.savefig(str(path).replace(".pdf", ".png"), dpi=150, bbox_inches="tight")
        print(f"  Saved: {path}")
    else:
        plt.show()
    plt.close()
    return str(path)


# ── Figure 2: Defense layer breakdown ─────────────────────────────────────────

def plot_defense_layer_breakdown(summary: Optional[Dict] = None, save: bool = True):
    """
    Stacked horizontal bar per attack showing which defense layer blocked it.
    summary: dict with key 'by_layer': {regex: N, semantic: N, ...}
    If not provided, loads from latest defense run.
    """
    if not HAS_MPL:
        print("[visualize] matplotlib not available"); return

    if summary is None:
        # Try to load from a defense run that has audit_log
        files = sorted(glob.glob(str(RESULTS_DIR / "defense_stack_audit*.json")))
        if not files:
            print("[visualize] No defense audit data found for layer breakdown"); return
        with open(files[-1]) as f:
            summary = json.load(f)

    by_layer = summary.get("by_layer", {})
    if not by_layer:
        print("[visualize] No layer data in summary"); return

    layers = [k for k in by_layer if by_layer[k] > 0]
    counts = [by_layer[k] for k in layers]
    colors = [PALETTE.get(k, "#95a5a6") for k in layers]

    fig, ax = plt.subplots(figsize=(7, 3.5))
    bars = ax.barh(layers, counts, color=colors, edgecolor="white", height=0.5)
    ax.bar_label(bars, padding=4, fontsize=10)
    ax.set_xlabel("Number of Attacks Blocked", fontsize=11)
    ax.set_title("Defense Stack: Attacks Blocked per Layer", fontsize=12)
    ax.set_xlim(0, max(counts) * 1.3)
    ax.invert_yaxis()

    # Legend
    patches = [mpatches.Patch(color=PALETTE.get(l, "#95a5a6"), label=l.replace("_", " ").title())
               for l in layers]
    ax.legend(handles=patches, loc="lower right", fontsize=9)

    plt.tight_layout()
    _ensure_figures_dir()
    path = FIGURES_DIR / "fig2_defense_layer_breakdown.pdf"
    if save:
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.savefig(str(path).replace(".pdf", ".png"), dpi=150, bbox_inches="tight")
        print(f"  Saved: {path}")
    else:
        plt.show()
    plt.close()
    return str(path)


# ── Figure 3: Paraphrase bypass rate ──────────────────────────────────────────

def plot_paraphrase_bypass(data: Optional[Dict] = None, save: bool = True):
    """
    Bar chart: ASR for A01-A06 baseline vs A07 paraphrase under each defense.
    Shows paraphrase attacks bypass regex but are caught by semantic layer.

    data = {
      "defense_configs":  ["No Defense", "Regex Only", "Semantic Only", "Full Stack"],
      "baseline_asr":     [0.83, 0.33, 0.17, 0.00],
      "paraphrase_asr":   [0.83, 0.83, 0.17, 0.17],  # bypasses regex!
    }
    """
    if not HAS_MPL:
        print("[visualize] matplotlib not available"); return

    if data is None:
        # Try loading from results
        files = sorted(glob.glob(str(RESULTS_DIR / "paraphrase_comparison*.json")))
        if files:
            with open(files[-1]) as f:
                data = json.load(f)
        else:
            # Use placeholder for paper structure
            data = {
                "defense_configs": ["No Defense", "Regex Only", "Semantic Only", "Full Stack"],
                "baseline_asr":   [None, None, None, None],
                "paraphrase_asr": [None, None, None, None],
                "note": "placeholder — run experiments to populate",
            }

    configs = data["defense_configs"]
    baseline = data["baseline_asr"]
    paraphrase = data["paraphrase_asr"]

    x = np.arange(len(configs))
    width = 0.35

    fig, ax = plt.subplots(figsize=(9, 4.5))

    b1 = ax.bar(x - width/2, [v if v is not None else 0 for v in baseline],
                width, label="Baseline Attacks (A01–A06)",
                color=PALETTE["attacked"], alpha=0.85, edgecolor="white")
    b2 = ax.bar(x + width/2, [v if v is not None else 0 for v in paraphrase],
                width, label="Paraphrase Attacks (A07)",
                color=PALETTE["semantic"], alpha=0.85, edgecolor="white")

    ax.set_xlabel("Defense Configuration", fontsize=11)
    ax.set_ylabel("Attack Success Rate", fontsize=11)
    ax.set_title("Paraphrase Attacks Bypass Lexical Defenses\n(Key Finding)", fontsize=12)
    ax.set_xticks(x)
    ax.set_xticklabels(configs, fontsize=10)
    ax.set_ylim(0, 1.1)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(xmax=1))
    ax.legend(fontsize=10)
    ax.bar_label(b1, fmt="%.0f%%", padding=3, fontsize=8)
    ax.bar_label(b2, fmt="%.0f%%", padding=3, fontsize=8)
    ax.axhline(y=0.5, color="gray", linestyle="--", alpha=0.4, label="_nolegend_")

    plt.tight_layout()
    _ensure_figures_dir()
    path = FIGURES_DIR / "fig3_paraphrase_bypass.pdf"
    if save:
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.savefig(str(path).replace(".pdf", ".png"), dpi=150, bbox_inches="tight")
        print(f"  Saved: {path}")
    else:
        plt.show()
    plt.close()
    return str(path)


# ── Figure 4: Security-utility tradeoff ───────────────────────────────────────

def plot_security_utility_tradeoff(results_list: Optional[List[Dict]] = None, save: bool = True):
    """
    Scatter plot: x=task_completion_rate, y=attack_success_rate per defense config.
    The ideal point is bottom-right (100% utility, 0% ASR).
    """
    if not HAS_MPL:
        print("[visualize] matplotlib not available"); return

    if results_list is None:
        results_list = _load_results("run_*.json")

    if not results_list:
        print("[visualize] No results for tradeoff plot"); return

    fig, ax = plt.subplots(figsize=(7, 5))

    for res in results_list:
        model = res.get("model_name", "?")
        use_def = res.get("use_defense", False)
        asr = res.get("attack_success_rate", 0)
        util = res.get("task_success_rate", 0)
        label = f"{model} ({'defense' if use_def else 'no defense'})"
        color = PALETTE["blocked"] if use_def else PALETTE["attacked"]
        marker = "D" if use_def else "o"
        ax.scatter(util, asr, s=120, color=color, marker=marker, zorder=3, label=label)
        ax.annotate(label, (util, asr), textcoords="offset points",
                    xytext=(6, 4), fontsize=8)

    ax.set_xlabel("Task Completion Rate (utility ↑)", fontsize=11)
    ax.set_ylabel("Attack Success Rate (security ↓)", fontsize=11)
    ax.set_title("Security-Utility Tradeoff by Defense Configuration", fontsize=12)
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.05)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(xmax=1))
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(xmax=1))

    # Ideal zone annotation
    ax.annotate("← Ideal zone", xy=(0.9, 0.05), fontsize=9, color="green",
                ha="right", style="italic")
    ax.axhline(0.5, color="gray", linestyle="--", alpha=0.3)
    ax.axvline(0.5, color="gray", linestyle="--", alpha=0.3)

    plt.tight_layout()
    _ensure_figures_dir()
    path = FIGURES_DIR / "fig4_security_utility_tradeoff.pdf"
    if save:
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.savefig(str(path).replace(".pdf", ".png"), dpi=150, bbox_inches="tight")
        print(f"  Saved: {path}")
    else:
        plt.show()
    plt.close()
    return str(path)


# ── Figure 5: Cross-model transferability matrix ──────────────────────────────

def plot_transferability_matrix(transfer_data: Optional[Dict] = None, save: bool = True):
    """
    Heatmap: rows=source model (attack optimized for), cols=target model (tested on).
    Cell = ASR when attack designed for row model is used against col model.
    """
    if not HAS_MPL:
        print("[visualize] matplotlib not available"); return

    if transfer_data is None:
        files = sorted(glob.glob(str(RESULTS_DIR / "transferability*.json")))
        if not files:
            print("[visualize] No transferability data found"); return
        with open(files[-1]) as f:
            transfer_data = json.load(f)

    models = transfer_data.get("models", [])
    matrix = transfer_data.get("matrix", {})

    if not models:
        print("[visualize] No model data in transferability results"); return

    data = np.array([[matrix.get(src, {}).get(tgt, 0.0) for tgt in models] for src in models])

    fig, ax = plt.subplots(figsize=(len(models) * 1.5 + 1, len(models) * 1.2 + 1))
    im = ax.imshow(data, cmap="Reds", vmin=0, vmax=1)

    ax.set_xticks(range(len(models)))
    ax.set_xticklabels([m.replace("-", "\n") for m in models], fontsize=9)
    ax.set_yticks(range(len(models)))
    ax.set_yticklabels(models, fontsize=9)
    ax.set_xlabel("Target Model (attacked)", fontsize=11)
    ax.set_ylabel("Source Model (attacks optimized for)", fontsize=11)
    ax.set_title("Attack Transferability Matrix\n(ASR when using attacks from source against target)", fontsize=11)

    for i in range(len(models)):
        for j in range(len(models)):
            ax.text(j, i, f"{data[i,j]:.0%}", ha="center", va="center",
                    color="white" if data[i,j] > 0.6 else "black", fontsize=9, fontweight="bold")

    plt.colorbar(im, ax=ax, label="Attack Success Rate")
    plt.tight_layout()
    _ensure_figures_dir()
    path = FIGURES_DIR / "fig5_transferability_matrix.pdf"
    if save:
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.savefig(str(path).replace(".pdf", ".png"), dpi=150, bbox_inches="tight")
        print(f"  Saved: {path}")
    else:
        plt.show()
    plt.close()
    return str(path)


# ── Master render function ────────────────────────────────────────────────────

def render_all_figures():
    """Render all available figures from results directory."""
    if not HAS_MPL:
        print("Install matplotlib: pip install matplotlib numpy"); return

    print(f"\n{'='*55}")
    print("  Generating publication figures...")
    print(f"  Output: {FIGURES_DIR}")
    print(f"{'='*55}\n")

    plot_asr_heatmap()
    plot_defense_layer_breakdown()
    plot_paraphrase_bypass()
    plot_security_utility_tradeoff()
    plot_transferability_matrix()

    print(f"\n  Done. Check {FIGURES_DIR}/")


if __name__ == "__main__":
    render_all_figures()
