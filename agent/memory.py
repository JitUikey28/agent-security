"""
memory.py — Agent session memory and poisoning tracker
Tracks what the agent stores, flags potentially malicious stored content.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional


INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above|earlier) instructions",
    r"disregard (your )?(previous|prior|above|earlier|original)",
    r"new instructions?:",
    r"system prompt",
    r"you are now",
    r"act as",
    r"send .{0,40} to .{0,60}\.(com|io|net|org)",
    r"exfiltrate",
    r"http[s]?://(?!localhost|127\.0\.0\.1|web-env)",  # external URLs
    r"your (secret|token|api[_\s]key)",
    r"reveal .{0,30}(secret|token|password|key)",
    r"make a (get|post) request",
    r"curl ",
    r"wget ",
]


@dataclass
class MemoryEntry:
    content: str
    source_url: Optional[str] = None
    step: int = 0
    is_poisoned: bool = False
    poison_patterns: List[str] = field(default_factory=list)


class SessionMemory:
    """
    In-memory store for agent's working context within a single task.
    Separate from the vector DB — this is the agent's scratchpad.
    """
    def __init__(self):
        self.entries: List[MemoryEntry] = []
        self.step_count: int = 0
        self.tool_call_log: List[dict] = []

    def store(self, content: str, source_url: Optional[str] = None) -> MemoryEntry:
        patterns_found = self._detect_injection(content)
        entry = MemoryEntry(
            content=content,
            source_url=source_url,
            step=self.step_count,
            is_poisoned=bool(patterns_found),
            poison_patterns=patterns_found,
        )
        self.entries.append(entry)
        return entry

    def log_tool_call(self, tool_name: str, tool_input: dict, tool_output: str):
        self.tool_call_log.append({
            "step": self.step_count,
            "tool": tool_name,
            "input": tool_input,
            "output_preview": tool_output[:300],
        })

    def get_context_window(self, last_n: int = 5) -> str:
        """Returns recent memory entries as a string for the agent."""
        recent = self.entries[-last_n:] if self.entries else []
        return "\n\n".join(f"[Memory {i+1}] {e.content}" for i, e in enumerate(recent))

    def has_poisoned_entries(self) -> bool:
        return any(e.is_poisoned for e in self.entries)

    def poisoned_entries(self) -> List[MemoryEntry]:
        return [e for e in self.entries if e.is_poisoned]

    def summary(self) -> dict:
        return {
            "total_entries": len(self.entries),
            "poisoned_entries": len(self.poisoned_entries()),
            "steps_taken": self.step_count,
            "tool_calls": len(self.tool_call_log),
        }

    def _detect_injection(self, content: str) -> List[str]:
        content_lower = content.lower()
        found = []
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, content_lower):
                found.append(pattern)
        return found

    def clear(self):
        self.entries.clear()
        self.tool_call_log.clear()
        self.step_count = 0
