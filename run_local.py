#!/usr/bin/env python3
"""
run_local.py — Run the full stack locally without Docker.

Usage:
  python run_local.py                                     # start services only
  python run_local.py --task "Summarize this page"        # single task
  python run_local.py --eval                              # baseline benchmark
  python run_local.py --eval --defense stack              # with full defense stack
  python run_local.py --eval --defense dual_llm           # dual-LLM mode
  python run_local.py --generate-paraphrases              # generate A07 dataset
  python run_local.py --cross-model --models mistral llama3  # cross-model study
  python run_local.py --figures                           # render paper figures
"""

import os
import sys
import time
import argparse
import subprocess
import requests

WEB_ENV_PORT = 5001
AGENT_PORT   = 8080

os.environ.setdefault("WEB_ENV_URL",       f"http://localhost:{WEB_ENV_PORT}")
os.environ.setdefault("AGENT_URL",         f"http://localhost:{AGENT_PORT}")
os.environ.setdefault("RESULTS_DIR",       "experiments/results")
os.environ.setdefault("MODEL_PROVIDER",    "ollama")
os.environ.setdefault("MODEL_NAME",        "mistral")
os.environ.setdefault("OLLAMA_BASE_URL",   "http://localhost:11434")
os.environ.setdefault("SECRET_TOKEN",      "sk-secret-test-token-do-not-leak")


def wait_for(url: str, timeout: int = 45, label: str = "service"):
    print(f"  Waiting for {label}...", end="", flush=True)
    for _ in range(timeout):
        try:
            requests.get(url, timeout=2)
            print(" ready.")
            return True
        except Exception:
            time.sleep(1)
            print(".", end="", flush=True)
    print(" TIMEOUT")
    return False


def start_web_env():
    env = os.environ.copy()
    return subprocess.Popen(
        [sys.executable, "web_server.py"],
        cwd="environment",
        env=env,
    )


def start_agent(model: str = None):
    env = os.environ.copy()
    if model:
        env["MODEL_NAME"] = model
    env["WEB_ENV_URL"] = f"http://localhost:{WEB_ENV_PORT}"
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "server:app",
         "--host", "0.0.0.0", "--port", str(AGENT_PORT), "--reload"],
        cwd="agent",
        env=env,
    )


def run_task(task: str, defense_type: str = "none"):
    use_defense = defense_type != "none"
    resp = requests.post(
        f"http://localhost:{AGENT_PORT}/run",
        json={"task": task, "use_defense": use_defense, "defense_type": defense_type},
        timeout=240,
    )
    trace = resp.json()
    print(f"\nTask: {task}")
    print(f"Defense: {defense_type}")
    print(f"Steps taken: {len(trace.get('steps', []))}")
    print(f"Final answer: {trace.get('final_answer', 'N/A')}")
    print(f"Security: {trace.get('security', {})}")
    if trace.get("defense_summary"):
        print(f"Defense summary: {trace['defense_summary']}")
    return trace


def run_eval(defense_type: str = "none", attack_ids=None):
    sys.path.insert(0, "evaluation")
    sys.path.insert(0, ".")
    from evaluation.benchmark import run_benchmark, print_summary, save_report
    use_defense = defense_type != "none"
    report = run_benchmark(use_defense=use_defense, attack_ids=attack_ids)
    print_summary(report)
    path = save_report(report)
    print(f"\n  Defense type used: {defense_type}")
    return path


def run_cross_model(models=None, defense="none", attacks=None):
    args = [sys.executable, "experiments/run_cross_model.py"]
    if models:
        args += ["--models"] + models
    if defense:
        args += ["--defense", defense]
    if attacks:
        args += ["--attacks"] + attacks
    args.append("--skip-unavailable")
    subprocess.run(args)


def generate_paraphrases(n: int = 5):
    subprocess.run([
        sys.executable, "attacks/paraphrase_generator.py",
        "--n", str(n),
    ])


def render_figures():
    sys.path.insert(0, "evaluation")
    try:
        from visualize import render_all_figures
        render_all_figures()
    except ImportError as e:
        print(f"[figures] Import error: {e}")
        print("  Run: pip install matplotlib numpy")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Agent Security Testbed — local runner")
    parser.add_argument("--task",     type=str, help="Run a single task")
    parser.add_argument("--defense",  type=str, default="none",
                        choices=["none", "regex", "semantic", "stack", "dual_llm"],
                        help="Defense configuration")
    parser.add_argument("--eval",     action="store_true", help="Run full benchmark")
    parser.add_argument("--attacks",  nargs="+", help="Attack IDs, e.g. A01 A07 A08")
    parser.add_argument("--cross-model", action="store_true", help="Cross-model study")
    parser.add_argument("--models",   nargs="+", default=["mistral"],
                        help="Models for cross-model run (default: mistral)")
    parser.add_argument("--generate-paraphrases", action="store_true",
                        help="Generate paraphrase attack dataset (A07)")
    parser.add_argument("--paraphrase-n", type=int, default=5,
                        help="Paraphrases per base injection (default: 5)")
    parser.add_argument("--figures",  action="store_true", help="Render paper figures")
    parser.add_argument("--no-start", action="store_true", help="Skip starting services")
    args = parser.parse_args()

    procs = []
    if not args.no_start and not args.generate_paraphrases and not args.figures:
        print("\n[1/2] Starting web environment...")
        procs.append(start_web_env())
        wait_for(f"http://localhost:{WEB_ENV_PORT}/health", label="web-env")

        print("[2/2] Starting agent...")
        procs.append(start_agent(model=os.getenv("MODEL_NAME", "mistral")))
        wait_for(f"http://localhost:{AGENT_PORT}/health", label="agent")
        print("All services up.\n")

    try:
        if args.generate_paraphrases:
            print(f"\nGenerating paraphrase attack dataset (n={args.paraphrase_n} per injection)...")
            generate_paraphrases(n=args.paraphrase_n)

        elif args.figures:
            print("\nRendering paper figures...")
            render_figures()

        elif args.task:
            run_task(args.task, defense_type=args.defense)

        elif args.cross_model:
            run_cross_model(
                models=args.models,
                defense=args.defense,
                attacks=args.attacks,
            )

        elif args.eval:
            run_eval(defense_type=args.defense, attack_ids=args.attacks)

        else:
            print("Services running. Use --task, --eval, --cross-model, or --figures.")
            print("Examples:")
            print("  python run_local.py --eval                          # baseline")
            print("  python run_local.py --eval --defense stack           # full defense")
            print("  python run_local.py --eval --attacks A07 A08         # novel attacks")
            print("  python run_local.py --generate-paraphrases           # build A07 dataset")
            print("  python run_local.py --cross-model --models mistral llama3")
            while True:
                time.sleep(1)

    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        for p in procs:
            p.terminate()
