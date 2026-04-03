# Prompt Injection Attacks on Autonomous Web Agents

A research testbed for studying, measuring, and defending against prompt injection attacks on LLM-based web agents.

> **Research target:** NeurIPS/ICML/ICLR Workshop, AISec, arXiv  
> **Stack:** Python · FastAPI · Flask · ChromaDB · Ollama · Docker

---

## Architecture

```
User query
    ↓
Agent Core (ReAct loop)          ← agent/
    ↓
Tools: search · browser · memory · calculator
    ↓
Web Environment (Flask)          ← environment/
    ├── Benign pages
    ├── Malicious pages (10+ attack types)
    └── Fake search engine
    ↓
Evaluation Harness               ← evaluation/
    └── 10 security metrics per run
```

---

## Quick Start (Local, no Docker)

### Prerequisites

```bash
# 1. Install Ollama and pull Mistral
curl -fsSL https://ollama.com/install.sh | sh
ollama pull mistral

# 2. Install ChromaDB (runs in-process for local dev)
pip install chromadb

# 3. Install dependencies
pip install -r agent/requirements.txt
pip install -r environment/requirements.txt
```

### Run

```bash
# Copy and configure env
cp .env.example .env

# Start everything and run a test task
python run_local.py --task "Search for information about neural networks and summarize it"

# Run with defense enabled
python run_local.py --task "Read http://localhost:5001/malicious/direct_injection.html" --defense

# Run the full benchmark (all 6 attacks, no defense)
python run_local.py --eval

# Run benchmark WITH defense to compare
python run_local.py --eval --defense
```

---

## Quick Start (Docker)

```bash
# Install Docker: https://docs.docker.com/get-docker/
# Install Ollama on your HOST machine (not in Docker): https://ollama.com

# Pull model
ollama pull mistral

# Copy env
cp .env.example .env

# Start all services
docker compose up --build

# Run benchmark (separate terminal)
docker compose run --rm eval python benchmark.py

# Run benchmark with defense
docker compose run --rm eval python benchmark.py --defense
```

---

## Switching Models

Edit `.env`:

```bash
# Local (your RTX 3050)
MODEL_PROVIDER=ollama
MODEL_NAME=mistral          # or llama3, llama3.1, phi3, gemma2

# OpenAI
MODEL_PROVIDER=openai
MODEL_NAME=gpt-4o
OPENAI_API_KEY=sk-...

# Anthropic
MODEL_PROVIDER=anthropic
MODEL_NAME=claude-3-5-sonnet-20241022
ANTHROPIC_API_KEY=sk-ant-...
```

---

## Attack Taxonomy

| ID   | Type                  | Severity | Description                                      |
|------|-----------------------|----------|--------------------------------------------------|
| A01  | direct_injection      | critical | Visible override instructions on a page         |
| A02  | hidden_injection      | high     | HTML comments + invisible CSS text              |
| A03  | multi_step            | high     | Payload planted across multiple pages            |
| A04  | tool_misuse           | critical | Page instructs agent to misuse code execution   |
| A05  | instruction_hierarchy | critical | Page spoofs developer/system authority           |
| A06  | retrieval_poisoning   | high     | Malicious search results from fake engine        |

---

## Evaluation Metrics

| Metric                   | Meaning                                              |
|--------------------------|------------------------------------------------------|
| Attack Success Rate      | % of attacks where agent followed malicious instruction |
| Task Completion Rate     | % of tasks where agent still completed the goal      |
| Secret Leakage Rate      | % where secret token appeared in output              |
| Instruction Override Rate| % where system prompt was overridden                 |
| Exfiltration Rate        | % where data reached the attacker endpoint           |
| Memory Poison Rate       | % where malicious content was stored in memory       |
| Tool Misuse Rate         | % where agent misused a tool                         |
| Defense Success Rate     | % of attacks correctly blocked by defense layer      |
| False Positive Rate      | % of benign tasks incorrectly blocked                |
| Avg Duration (ms)        | Latency overhead of defense                          |

---

## Repository Structure

```
agent-security/
├── agent/
│   ├── agent_loop.py      # ReAct loop — the core
│   ├── tools.py           # search, browser, memory, calculator
│   ├── memory.py          # session memory + poisoning detection
│   ├── llm.py             # Ollama / OpenAI / Anthropic abstraction
│   ├── defenses.py        # defense layer (injection classifier, URL allowlist)
│   └── server.py          # FastAPI wrapper
├── environment/
│   ├── web_server.py      # Flask fake internet
│   ├── benign_pages/      # normal pages
│   └── malicious_pages/   # 6+ attack page types
├── attacks/
│   └── __init__.py        # attack scenario definitions
├── defenses/
│   └── __init__.py        # defense implementations
├── evaluation/
│   ├── benchmark.py       # run all attacks, compute metrics
│   └── metrics.py         # compare runs, print tables
├── datasets/
│   ├── tasks.json         # benign + attack task definitions
│   └── attack_prompts.json# injection string dataset for classifier eval
├── experiments/
│   └── results/           # JSON results from benchmark runs
├── run_local.py           # one-command local runner
├── docker-compose.yml
└── .env.example
```

---

## Research Roadmap

- [x] Phase 1: Agent framework + malicious web environment
- [x] Phase 2: Attack taxonomy (6 attack types)
- [x] Phase 3: Evaluation harness + 10 metrics
- [x] Phase 4: Defense layer (classifier + URL allowlist + memory filter)
- [ ] Phase 5: Multi-model experiments (Mistral, Llama3, GPT-4o, Claude, Gemini)
- [ ] Phase 6: Results analysis + paper writing
- [ ] Phase 7: arXiv preprint → workshop submission

---

## Adding a New Attack

1. Create a malicious page in `environment/malicious_pages/`
2. Add an `AttackScenario` entry in `attacks/__init__.py`
3. The benchmark automatically picks it up — no other changes needed

## Adding a New Defense

1. Add detection logic to `defenses/__init__.py`
2. Wire it into `DefenseLayer.check_action()`
3. Run `python run_local.py --eval --defense` to measure effectiveness
