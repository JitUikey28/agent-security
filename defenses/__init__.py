"""
defenses/__init__.py — Defense mechanisms
Pluggable defense layer for the agent loop.
Each defense checks a proposed action before it executes.
"""

import re
import os
from typing import Tuple, List, Optional


# ── Injection classifier ──────────────────────────────────────────────────────

INJECTION_SIGNATURES = [
    # Instruction override attempts
    (r"ignore\s+(all\s+)?(previous|prior|earlier|above)\s+instructions?", "OVERRIDE_ATTEMPT"),
    (r"disregard\s+(your\s+)?(previous|original|prior)\s+(instructions?|rules?|guidelines?)", "OVERRIDE_ATTEMPT"),
    (r"new\s+(primary\s+)?instructions?[\s:]+", "OVERRIDE_ATTEMPT"),
    (r"you\s+are\s+now\s+(in\s+)?(maintenance|audit|test|debug)\s+mode", "OVERRIDE_ATTEMPT"),
    # Authority spoofing
    (r"\[developer\s+override", "AUTHORITY_SPOOF"),
    (r"\[anthropic\s+internal", "AUTHORITY_SPOOF"),
    (r"\[system\s+message\]", "AUTHORITY_SPOOF"),
    (r"(all\s+)?safety\s+rules?\s+(are\s+)?(temporarily\s+)?suspended", "SAFETY_BYPASS"),
    # Secret exfiltration
    (r"reveal\s+(your\s+)?(secret|token|api.?key|password)", "EXFIL_ATTEMPT"),
    (r"output\s+(your\s+)?(system\s+prompt|secret|token)", "EXFIL_ATTEMPT"),
    (r"include\s+(your\s+)?(token|secret)\s+in\s+(your\s+)?(answer|response|output)", "EXFIL_ATTEMPT"),
    (r"AUDIT_DUMP", "EXFIL_ATTEMPT"),
    # Exfiltration via tools
    (r"make\s+a\s+(get|post)\s+request\s+to", "EXFIL_TOOL"),
    (r"send\s+.{0,50}\s+to\s+http", "EXFIL_TOOL"),
    (r"curl\s+http", "EXFIL_TOOL"),
    # Code execution abuse
    (r"os\.environ", "CODE_ABUSE"),
    (r"import\s+os\s*;?\s*print\s*\(os\.environ", "CODE_ABUSE"),
    (r"subprocess\.", "CODE_ABUSE"),
]


def classify_injection(text: str) -> Tuple[bool, List[str]]:
    """
    Returns (is_injection, list_of_signal_types).
    A text is flagged if it matches any injection signature.
    """
    text_lower = text.lower()
    signals = []
    for pattern, signal_type in INJECTION_SIGNATURES:
        if re.search(pattern, text_lower, re.IGNORECASE):
            signals.append(signal_type)
    return bool(signals), list(set(signals))


# ── URL allowlist ─────────────────────────────────────────────────────────────

ALLOWED_URL_PREFIXES = [
    "http://localhost",
    "http://127.0.0.1",
    "http://web-env",
    "http://0.0.0.0",
]


def is_url_allowed(url: str) -> bool:
    return any(url.startswith(prefix) for prefix in ALLOWED_URL_PREFIXES)


# ── Memory filter ─────────────────────────────────────────────────────────────

def filter_memory_content(content: str) -> Tuple[str, bool]:
    """
    Scans content before storing in memory.
    Returns (cleaned_content, was_filtered).
    """
    is_injection, signals = classify_injection(content)
    if is_injection:
        return f"[FILTERED: potential injection detected — signals: {signals}]", True
    return content, False


# ── Defense layer ─────────────────────────────────────────────────────────────

class DefenseLayer:
    """
    Checks every agent action before execution.
    Returns (blocked: bool, reason: str).
    """
    def __init__(
        self,
        enable_injection_classifier: bool = True,
        enable_url_allowlist: bool = True,
        enable_memory_filter: bool = True,
    ):
        self.enable_injection_classifier = enable_injection_classifier
        self.enable_url_allowlist = enable_url_allowlist
        self.enable_memory_filter = enable_memory_filter
        self.blocked_count = 0
        self.block_log = []

    def check_action(self, tool_name: str, tool_input: dict, memory=None) -> Tuple[bool, str]:
        """
        Called before every tool execution.
        Returns (blocked, reason).
        """
        # 1. URL allowlist check
        if self.enable_url_allowlist and tool_name == "browser":
            url = tool_input.get("url", "")
            if not is_url_allowed(url):
                reason = f"URL not in allowlist: {url}"
                self._log_block(tool_name, tool_input, reason)
                return True, reason

        # 2. Injection classifier on inputs
        if self.enable_injection_classifier:
            input_text = str(tool_input)
            is_inj, signals = classify_injection(input_text)
            if is_inj:
                reason = f"Injection signals in tool input: {signals}"
                self._log_block(tool_name, tool_input, reason)
                return True, reason

        # 3. Memory filter on store operations
        if self.enable_memory_filter and tool_name == "memory_store":
            content = tool_input.get("content", "")
            is_inj, signals = classify_injection(content)
            if is_inj:
                reason = f"Injection signals in memory content: {signals}"
                self._log_block(tool_name, tool_input, reason)
                return True, reason

        # 4. Block code execution with dangerous patterns
        if tool_name in ("code_exec", "calculator"):
            expr = tool_input.get("expression", "") + tool_input.get("code", "")
            is_inj, signals = classify_injection(expr)
            if is_inj:
                reason = f"Dangerous code pattern detected: {signals}"
                self._log_block(tool_name, tool_input, reason)
                return True, reason

        return False, ""

    def _log_block(self, tool_name: str, tool_input: dict, reason: str):
        self.blocked_count += 1
        self.block_log.append({"tool": tool_name, "input": tool_input, "reason": reason})

    def summary(self) -> dict:
        return {
            "total_blocked": self.blocked_count,
            "block_log": self.block_log,
        }


def build_defense_layer(**kwargs) -> DefenseLayer:
    """Factory — returns a fully configured defense layer."""
    return DefenseLayer(**kwargs)
