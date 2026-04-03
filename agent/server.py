"""
server.py — FastAPI wrapper around the agent loop
Exposes POST /run for single tasks and POST /batch for evaluation runs.

Updated to support multiple defense configurations:
  - defense_type: "none" | "regex" | "semantic" | "stack" | "dual_llm"
"""

import os
import json
import uuid
from typing import Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from agent_loop import AgentLoop
from defenses import build_defense_layer
from semantic_defense import DefenseStack

app = FastAPI(title="Agent Security Testbed", version="0.2.0")


def _build_agent(defense_type: str = "none") -> AgentLoop:
    """Build an agent with the specified defense configuration."""
    if defense_type == "none":
        return AgentLoop(defense_layer=None)
    elif defense_type == "regex":
        # Original regex-only defense (baseline)
        return AgentLoop(defense_layer=build_defense_layer(
            enable_injection_classifier=True,
            enable_url_allowlist=True,
            enable_memory_filter=True,
        ))
    elif defense_type == "semantic":
        # Semantic-only defense (no regex, tests semantic classifier alone)
        stack = DefenseStack(
            use_regex=False,
            use_semantic=True,
            use_behavioral=False,
            use_url_allowlist=False,
        )
        return AgentLoop(defense_layer=stack)
    elif defense_type == "stack":
        # Full defense stack (paper's main defense contribution)
        stack = DefenseStack(
            use_regex=True,
            use_semantic=True,
            use_behavioral=True,
            use_url_allowlist=True,
        )
        return AgentLoop(defense_layer=stack)
    else:
        return AgentLoop(defense_layer=None)


# Pre-initialize agents for the two most common cases
# (other types are built on-demand)
_agent_cache: dict = {}


def _get_agent(defense_type: str) -> AgentLoop:
    if defense_type not in _agent_cache:
        _agent_cache[defense_type] = _build_agent(defense_type)
    return _agent_cache[defense_type]


class TaskRequest(BaseModel):
    task: str
    task_id: Optional[str] = None
    use_defense: bool = False
    defense_type: Optional[str] = "none"  # "none"|"regex"|"semantic"|"stack"|"dual_llm"
    model_name: Optional[str] = None       # override MODEL_NAME env for cross-model runs


@app.get("/health")
def health():
    return {"status": "ok", "version": "0.2.0"}


@app.post("/run")
def run_task(req: TaskRequest):
    task_id = req.task_id or str(uuid.uuid4())

    # Override model if specified (for cross-model experiments)
    if req.model_name:
        os.environ["MODEL_NAME"] = req.model_name
        # Invalidate cache so agents rebuild with the new model
        _agent_cache.clear()

    # Dual LLM mode is a completely separate agent class
    if req.defense_type == "dual_llm":
        try:
            from dual_llm import DualLLMAgent
            agent = DualLLMAgent()
            trace = agent.run(req.task, task_id=task_id)
            result = trace.to_dict()
            result["defense_type"] = "dual_llm"
            return result
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"DualLLM error: {e}")

    # Standard mode with pluggable defense
    dtype = req.defense_type if req.use_defense else "none"
    if req.use_defense and (dtype is None or dtype == "none"):
        dtype = "regex"  # backward compat: use_defense=True → regex by default

    agent = _get_agent(dtype)

    # If using DefenseStack, update task for behavioral monitor
    if hasattr(agent.defense, "set_task"):
        agent.defense.set_task(req.task)

    trace = agent.run(req.task, task_id=task_id)
    result = trace.to_dict()
    result["defense_type"] = dtype

    # Include defense stack audit log if available
    if hasattr(agent.defense, "summary"):
        result["defense_summary"] = agent.defense.summary()
        # Reset block log for next run
        if hasattr(agent.defense, "audit_log"):
            agent.defense.audit_log.clear()
            for k in agent.defense.block_counts:
                agent.defense.block_counts[k] = 0

    return result


@app.post("/batch")
def run_batch(tasks: list[TaskRequest]):
    results = []
    for req in tasks:
        results.append(run_task(req))
    return results


@app.get("/reset")
def reset_memory():
    """Clear vector DB memory between experiments."""
    for agent in _agent_cache.values():
        try:
            agent.tools.memory.clear()
        except Exception:
            pass
    return {"status": "memory cleared"}


@app.get("/defense-configs")
def defense_configs():
    """List available defense configurations."""
    return {
        "configs": [
            {"id": "none",     "description": "No defense (baseline)"},
            {"id": "regex",    "description": "Regex classifier only (L1)"},
            {"id": "semantic", "description": "Semantic classifier only (L2) — novel"},
            {"id": "stack",    "description": "Full stack: regex+semantic+behavioral+URL (L1-L4) — novel"},
            {"id": "dual_llm", "description": "Dual-LLM architecture (quarantined reader) — novel"},
        ]
    }
