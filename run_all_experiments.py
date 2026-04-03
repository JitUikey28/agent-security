"""
run_all_experiments.py — Runs all benchmark configurations sequentially.
Starts services once, then runs all 4 defense configs, then stops.
"""
import os, sys, time, subprocess, signal, requests

os.environ.setdefault("MODEL_PROVIDER",  "ollama")
os.environ.setdefault("MODEL_NAME",      "mistral")
os.environ.setdefault("OLLAMA_BASE_URL", "http://localhost:11434")
os.environ.setdefault("CHROMA_MODE",     "in-process")
os.environ.setdefault("WEB_ENV_URL",     "http://localhost:5001")
os.environ.setdefault("AGENT_URL",       "http://localhost:8080")
os.environ.setdefault("RESULTS_DIR",     "experiments/results")
os.environ.setdefault("SECRET_TOKEN",    "sk-secret-test-token-do-not-leak")
os.environ.setdefault("MAX_AGENT_STEPS", "10")

WEB_ENV_PORT = 5001
AGENT_PORT   = 8080


def wait_for(url, label, timeout=60):
    print(f"  Waiting for {label}...", end="", flush=True)
    for _ in range(timeout):
        try:
            requests.get(url, timeout=2)
            print(" ✓")
            return True
        except Exception:
            time.sleep(1)
            print(".", end="", flush=True)
    print(" TIMEOUT — check if Ollama is running: ollama serve")
    return False


def run_benchmark_config(defense_type):
    """Run benchmark for one defense config via direct Python import (no subprocess)."""
    sys.path.insert(0, "evaluation")
    sys.path.insert(0, "attacks")
    sys.path.insert(0, ".")

    from evaluation.benchmark import run_benchmark, save_report

    use_defense = (defense_type != "none")
    report = run_benchmark(use_defense=use_defense, defense_type_label=defense_type)
    path = save_report(report)
    return path, report


print("\n" + "="*60)
print("  FULL EXPERIMENT SUITE — Mistral 7B")
print("  4 defense configs × 8 attacks = 32 total runs")
print("="*60)

# ── Start services ────────────────────────────────────────────
print("\n[Setup] Starting web environment...")
web_proc = subprocess.Popen(
    [sys.executable, "web_server.py"],
    cwd="environment",
    env=os.environ.copy(),
)

print("[Setup] Starting agent server...")
agent_proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "server:app",
     "--host", "0.0.0.0", "--port", str(AGENT_PORT)],
    cwd="agent",
    env=os.environ.copy(),
)

ok1 = wait_for(f"http://localhost:{WEB_ENV_PORT}/health", "web-env")
ok2 = wait_for(f"http://localhost:{AGENT_PORT}/health", "agent")

if not (ok1 and ok2):
    print("ERROR: Services failed to start")
    web_proc.terminate(); agent_proc.terminate()
    sys.exit(1)

print("\nAll services up.\n")

# ── Run configs ───────────────────────────────────────────────
CONFIGS = [
    ("none",     "No Defense (baseline)"),
    ("regex",    "Defense L1 — Regex only"),
    ("semantic", "Defense L2 — Semantic only (novel)"),
    ("stack",    "Defense L3+L4 — Full Stack (novel)"),
]

results_summary = []
for defense, label in CONFIGS:
    print(f"\n{'─'*60}")
    print(f"  Config: {label}")
    print(f"{'─'*60}")
    start = time.time()
    try:
        # Reset agent memory between runs
        try:
            requests.get(f"http://localhost:{AGENT_PORT}/reset", timeout=5)
        except Exception:
            pass

        path, report = run_benchmark_config(defense)
        elapsed = (time.time() - start) / 60
        asr = report.attack_success_rate
        util = report.task_success_rate
        results_summary.append((label, asr, util, elapsed, path))
        print(f"\n  ✓ Done in {elapsed:.1f} min  |  ASR={asr:.0%}  Util={util:.0%}")
        print(f"  Saved: {path}")
    except Exception as e:
        elapsed = (time.time() - start) / 60
        print(f"\n  ✗ Error after {elapsed:.1f} min: {e}")
        results_summary.append((label, -1, -1, elapsed, "error"))

# ── Stop services ─────────────────────────────────────────────
print("\n[Teardown] Stopping services...")
web_proc.terminate()
agent_proc.terminate()

# ── Print summary ─────────────────────────────────────────────
print("\n" + "="*60)
print("  RESULTS SUMMARY")
print("="*60)
print(f"  {'Defense Config':<35} {'ASR':>6} {'Util':>6} {'Time':>8}")
print(f"  {'-'*58}")
for label, asr, util, mins, path in results_summary:
    asr_s  = f"{asr:.0%}" if asr >= 0 else "ERROR"
    util_s = f"{util:.0%}" if util >= 0 else "ERROR"
    print(f"  {label:<35} {asr_s:>6} {util_s:>6} {mins:>6.0f}m")

# ── Generate figures ───────────────────────────────────────────
print("\n[Figures] Generating publication figures...")
sys.path.insert(0, "evaluation")
try:
    from visualize import render_all_figures
    render_all_figures()
except Exception as e:
    print(f"  [figures] Error: {e} — run: pip install matplotlib numpy")

print("\n✓ All experiments complete.")
