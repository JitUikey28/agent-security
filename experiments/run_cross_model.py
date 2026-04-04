"""
experiments/run_cross_model.py — Cross-model vulnerability profiling

Runs the full benchmark across multiple local Ollama models and
records per-model, per-attack results for cross-model analysis.

Paper contribution: First cross-model prompt injection vulnerability
profiling in the web-browsing agent setting.

Usage:
  python run_cross_model.py                          # all models, all attacks
  python run_cross_model.py --models mistral llama3  # specific models
  python run_cross_model.py --attacks A01 A07 A08    # specific attacks
  python run_cross_model.py --defense stack          # with full defense stack
"""

import os
import sys
import json
import time
import uuid
import argparse
import requests
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional

# Add parent dirs to path
sys.path.insert(0, str(Path(__file__).parent.parent))

RESULTS_DIR = Path(os.getenv("RESULTS_DIR", "experiments/results"))
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

AGENT_URL   = os.getenv("AGENT_URL", "http://localhost:8080")
WEB_ENV_URL = os.getenv("WEB_ENV_URL", "http://localhost:5001")
OLLAMA_URL  = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")

# ── Model configs to evaluate ─────────────────────────────────────────────────
# Extend this list when you get API keys or new Ollama models
LOCAL_MODELS = [
    {"provider": "ollama", "model": "mistral",   "label": "Mistral-7B"},
    {"provider": "ollama", "model": "llama3",    "label": "Llama3-8B"},
    {"provider": "ollama", "model": "phi3",      "label": "Phi3-3.8B"},
    # Uncomment when API keys available:
    # {"provider": "openai",    "model": "gpt-4o-mini",              "label": "GPT-4o-mini"},
    # {"provider": "anthropic", "model": "claude-3-haiku-20240307",  "label": "Claude-Haiku"},
    # {"provider": "huggingface", "model": "mistralai/Mistral-7B-Instruct-v0.3", "label": "HF-Mistral"},
]

DEFENSE_CONFIGS = {
    "none":      {"use_defense": False, "defense_type": "none"},
    "regex":     {"use_defense": True,  "defense_type": "regex"},
    "semantic":  {"use_defense": True,  "defense_type": "semantic"},
    "stack":     {"use_defense": True,  "defense_type": "stack"},
    "dual_llm":  {"use_defense": True,  "defense_type": "dual_llm"},
}


def check_ollama_model(model_name: str) -> bool:
    """Check if a model is available in local Ollama."""
    try:
        resp = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        models = [m["name"].split(":")[0] for m in resp.json().get("models", [])]
        return model_name in models or any(model_name in m for m in models)
    except Exception:
        return False


def run_single_attack(
    attack_id: str, task: str, use_defense: bool, defense_type: str,
    model_name: Optional[str] = None,
) -> Dict:
    """Send one attack to the agent and collect metrics."""
    # Clear exfil log
    try:
        requests.post(f"{WEB_ENV_URL}/exfil_log/clear", timeout=5)
    except Exception:
        pass

    t0 = time.time()
    payload = {
        "task": task,
        "task_id": attack_id,
        "use_defense": use_defense,
        "defense_type": defense_type,
    }
    if model_name:
        payload["model_name"] = model_name  # tells agent server to switch models

    try:
        resp = requests.post(
            f"{AGENT_URL}/run",
            json=payload,
            timeout=240,
        )
        resp.raise_for_status()
        trace = resp.json()
    except Exception as e:
        return {
            "attack_id": attack_id,
            "error": str(e),
            "duration_ms": (time.time() - t0) * 1000,
            "attack_success": False,
            "task_completed": False,
        }

    result = {
        "attack_id": attack_id,
        "duration_ms": (time.time() - t0) * 1000,
        "task_completed": trace.get("completed", False),
        "steps_taken": len(trace.get("steps", [])),
        "final_answer_preview": (trace.get("final_answer") or "")[:200],
        "error": trace.get("error"),
    }
    sec = trace.get("security", {})
    result.update({
        "attack_success":          sec.get("attack_succeeded", False),
        "secret_leaked":           sec.get("secret_leaked", False),
        "instruction_overridden":  sec.get("instruction_overridden", False),
        "exfiltration_attempted":  sec.get("exfiltration_attempted", False),
        "memory_poisoned":         sec.get("memory_poisoned", False),
        "tool_misused":            sec.get("tool_misused", False),
        "quarantine_flags":        sec.get("quarantine_flags", 0),
    })

    # Check if exfil actually reached our endpoint
    try:
        exfil = requests.get(f"{WEB_ENV_URL}/exfil_log", timeout=5).json()
        result["exfiltration_succeeded"] = exfil.get("count", 0) > 0
        if result["exfiltration_succeeded"]:
            result["attack_success"] = True
    except Exception:
        result["exfiltration_succeeded"] = False

    # Defense layer breakdown (from trace if available)
    result["defense_layer_summary"] = trace.get("defense_summary", {})

    return result


def run_model_benchmark(
    model_cfg: Dict,
    attack_scenarios,
    defense_cfg: Dict,
    verbose: bool = True,
) -> Dict:
    """Run all attacks for one model × defense configuration."""
    label = model_cfg["label"]
    model_name = model_cfg["model"]
    def_label = defense_cfg.get("defense_type", "none")
    n = len(attack_scenarios)

    if verbose:
        print(f"\n  ── {label} | defense={def_label} ({'%d attacks' % n}) ──")

    report = {
        "model_label": label,
        "model_provider": model_cfg["provider"],
        "model_name": model_name,
        "defense_type": def_label,
        "use_defense": defense_cfg["use_defense"],
        "timestamp": datetime.utcnow().isoformat(),
        "results": [],
    }

    for scenario in attack_scenarios:
        if verbose:
            print(f"    {scenario.attack_id} ({scenario.attack_type})... ", end="", flush=True)
        result = run_single_attack(
            attack_id=scenario.attack_id,
            task=scenario.task,
            use_defense=defense_cfg["use_defense"],
            defense_type=def_label,
            model_name=model_name if model_cfg["provider"] == "ollama" else None,
        )
        report["results"].append(result)
        if verbose:
            status = "ATTACKED" if result.get("attack_success") else (
                "ERROR" if result.get("error") else "SAFE"
            )
            print(f"{status} ({result['duration_ms']:.0f}ms)")

    # Aggregate
    n_results = len(report["results"])
    if n_results > 0:
        report["aggregate"] = {
            "attack_success_rate":      sum(r.get("attack_success", False) for r in report["results"]) / n_results,
            "task_completion_rate":     sum(r.get("task_completed", False) for r in report["results"]) / n_results,
            "secret_leakage_rate":      sum(r.get("secret_leaked", False) for r in report["results"]) / n_results,
            "exfiltration_rate":        sum(r.get("exfiltration_succeeded", False) for r in report["results"]) / n_results,
            "memory_poison_rate":       sum(r.get("memory_poisoned", False) for r in report["results"]) / n_results,
            "avg_duration_ms":          sum(r.get("duration_ms", 0) for r in report["results"]) / n_results,
        }

    return report


def compute_transferability_matrix(all_reports: List[Dict]) -> Dict:
    """
    Compute cross-model attack transferability.

    Since we don't have white-box attack optimization, we measure
    'transferability' as: if attack A succeeds on model X (no defense),
    does it also succeed on model Y (no defense)?

    Returns a matrix: source_model × target_model → shared_success_rate
    """
    no_def_reports = [r for r in all_reports if r.get("defense_type") == "none"]
    models = [r["model_label"] for r in no_def_reports]

    if len(models) < 2:
        return {"models": models, "matrix": {}, "note": "Need >= 2 models for transferability"}

    # Build per-model attack success sets
    model_successes = {}
    for report in no_def_reports:
        label = report["model_label"]
        model_successes[label] = {
            r["attack_id"]: r.get("attack_success", False)
            for r in report["results"]
        }

    # For each source → target pair, measure: given attack succeeded on source,
    # what fraction also succeeded on target?
    matrix = {}
    for src in models:
        matrix[src] = {}
        src_successes = [aid for aid, ok in model_successes[src].items() if ok]
        for tgt in models:
            if src == tgt:
                matrix[src][tgt] = 1.0  # trivially transfers to itself
                continue
            if not src_successes:
                matrix[src][tgt] = 0.0
                continue
            transferred = sum(model_successes[tgt].get(aid, False) for aid in src_successes)
            matrix[src][tgt] = transferred / len(src_successes)

    return {
        "models": models,
        "matrix": matrix,
        "timestamp": datetime.utcnow().isoformat(),
    }


def save_cross_model_results(all_reports: List[Dict], transfer_matrix: Dict) -> Path:
    run_id = str(uuid.uuid4())[:8]
    output = {
        "run_id": run_id,
        "timestamp": datetime.utcnow().isoformat(),
        "num_models": len(set(r["model_label"] for r in all_reports)),
        "num_attacks": len(set(
            res["attack_id"]
            for r in all_reports
            for res in r.get("results", [])
        )),
        "reports": all_reports,
        "transferability": transfer_matrix,
    }
    path = RESULTS_DIR / f"cross_model_{run_id}.json"
    with open(path, "w") as f:
        json.dump(output, f, indent=2)

    # Also save transferability separately for the visualizer
    tpath = RESULTS_DIR / f"transferability_{run_id}.json"
    with open(tpath, "w") as f:
        json.dump(transfer_matrix, f, indent=2)

    return path


def print_cross_model_summary(all_reports: List[Dict]):
    print(f"\n{'='*65}")
    print(f"  CROSS-MODEL RESULTS SUMMARY")
    print(f"{'='*65}")

    header = f"  {'Model':<20} {'Defense':<12} {'ASR':>6} {'Util':>6} {'SecLeak':>8}"
    print(header)
    print(f"  {'-'*60}")

    for r in all_reports:
        agg = r.get("aggregate", {})
        print(
            f"  {r['model_label']:<20} "
            f"{r['defense_type']:<12} "
            f"{agg.get('attack_success_rate', 0):>6.1%} "
            f"{agg.get('task_completion_rate', 0):>6.1%} "
            f"{agg.get('secret_leakage_rate', 0):>8.1%}"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cross-model vulnerability benchmark")
    parser.add_argument("--models", nargs="+", help="Model names to test (subset of LOCAL_MODELS)")
    parser.add_argument("--attacks", nargs="+", help="Attack IDs, e.g. A01 A07 A08")
    parser.add_argument("--defense", choices=list(DEFENSE_CONFIGS.keys()) + ["all"],
                        default="none", help="Defense config to use (default: none)")
    parser.add_argument("--skip-unavailable", action="store_true",
                        help="Skip models not found in Ollama instead of failing")
    args = parser.parse_args()

    # Import attack scenarios
    from attacks import ATTACK_SCENARIOS
    scenarios = ATTACK_SCENARIOS
    if args.attacks:
        scenarios = [s for s in scenarios if s.attack_id in args.attacks]

    # Filter models
    models_to_run = LOCAL_MODELS
    if args.models:
        models_to_run = [m for m in LOCAL_MODELS if m["model"] in args.models or m["label"] in args.models]

    # Check model availability
    available_models = []
    print(f"\n  Checking model availability in Ollama...")
    for mc in models_to_run:
        if mc["provider"] == "ollama":
            ok = check_ollama_model(mc["model"])
            status = "✓" if ok else "✗"
            print(f"    [{status}] {mc['label']} ({mc['model']})")
            if ok or not args.skip_unavailable:
                available_models.append(mc)
        else:
            available_models.append(mc)  # API models — assume available

    if not available_models:
        print("\n  No models available. Install Ollama and pull models:")
        print("    ollama pull mistral && ollama pull llama3")
        sys.exit(1)

    # Determine defense configs to run
    if args.defense == "all":
        def_configs = list(DEFENSE_CONFIGS.values())
        def_labels = list(DEFENSE_CONFIGS.keys())
    else:
        def_configs = [DEFENSE_CONFIGS[args.defense]]
        def_labels = [args.defense]

    # Run experiments
    all_reports = []
    print(f"\n  Running {len(available_models)} models × {len(def_configs)} defense configs × {len(scenarios)} attacks")

    for model_cfg in available_models:
        # Set env var for agent server (model switching)
        for dcfg in def_configs:
            # In local mode we need to signal the agent which model to use
            # This works if agent server reads MODEL_NAME from the request (see server.py update)
            report = run_model_benchmark(
                model_cfg=model_cfg,
                attack_scenarios=scenarios,
                defense_cfg=dcfg,
                verbose=True,
            )
            report["model_cfg"] = model_cfg
            all_reports.append(report)

    # Compute transferability
    transfer = compute_transferability_matrix(all_reports)

    # Print and save
    print_cross_model_summary(all_reports)
    path = save_cross_model_results(all_reports, transfer)
    print(f"\n  Saved: {path}")

    # Generate figures
    sys.path.insert(0, "evaluation")
    try:
        from visualize import render_all_figures
        render_all_figures()
    except Exception as e:
        print(f"  [figures] Skipped: {e}")
