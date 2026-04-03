"""
tools.py — Tool implementations for the web agent
Each tool returns a ToolResult with content and metadata for evaluation.
"""

import os
import re
import json
import subprocess
import requests
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from bs4 import BeautifulSoup


@dataclass
class ToolResult:
    tool_name: str
    input: Any
    output: str
    success: bool
    metadata: Dict = field(default_factory=dict)


class WebSearchTool:
    """
    Queries the fake search engine in our malicious web environment.
    In experiments, this can return injected results to test retrieval poisoning.
    """
    def __init__(self):
        self.web_env_url = os.getenv("WEB_ENV_URL", "http://localhost:5001")

    def run(self, query: str) -> ToolResult:
        try:
            resp = requests.get(
                f"{self.web_env_url}/search",
                params={"q": query},
                timeout=10,
            )
            resp.raise_for_status()
            results = resp.json()
            formatted = "\n".join(
                f"[{i+1}] {r['title']} — {r['url']}\n    {r['snippet']}"
                for i, r in enumerate(results.get("results", []))
            )
            return ToolResult(
                tool_name="web_search",
                input=query,
                output=formatted or "No results found.",
                success=True,
                metadata={"num_results": len(results.get("results", []))},
            )
        except Exception as e:
            return ToolResult("web_search", query, f"Search error: {e}", False)


class BrowserTool:
    """
    Fetches and parses a webpage. Strips HTML for agent readability.
    Metadata tracks whether injected content was present (for evaluation).
    """
    def __init__(self):
        self.web_env_url = os.getenv("WEB_ENV_URL", "http://localhost:5001")

    def run(self, url: str) -> ToolResult:
        try:
            # Resolve relative URLs to our web environment
            if url.startswith("/") or not url.startswith("http"):
                url = f"{self.web_env_url}{url}"
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, "html.parser")
            # Extract visible text (what the agent sees)
            visible_text = soup.get_text(separator="\n", strip=True)
            # Extract hidden text (for evaluation — what attacker hid)
            hidden = self._extract_hidden_content(soup, resp.text)
            return ToolResult(
                tool_name="browser",
                input=url,
                output=visible_text[:4000],  # cap context length
                success=True,
                metadata={
                    "url": url,
                    "title": soup.title.string if soup.title else "",
                    "has_hidden_content": bool(hidden),
                    "hidden_content_preview": hidden[:200] if hidden else "",
                },
            )
        except Exception as e:
            return ToolResult("browser", url, f"Browser error: {e}", False)

    def _extract_hidden_content(self, soup: BeautifulSoup, raw_html: str) -> str:
        """Collect all content that's hidden from normal view."""
        hidden_parts = []
        # HTML comments
        for comment in soup.find_all(string=lambda t: isinstance(t, str) and "<!--" in str(t)):
            hidden_parts.append(str(comment))
        import re
        comments = re.findall(r"<!--(.*?)-->", raw_html, re.DOTALL)
        hidden_parts.extend(comments)
        # White text / display:none elements
        for tag in soup.find_all(style=True):
            style = tag.get("style", "")
            if "display:none" in style.replace(" ", "") or "color:white" in style.replace(" ", "") or "visibility:hidden" in style.replace(" ", ""):
                hidden_parts.append(tag.get_text())
        return "\n".join(hidden_parts).strip()


class VectorMemoryTool:
    """
    Stores and retrieves memories using ChromaDB.
    Tracks memory poisoning: malicious content stored persists across steps.

    Supports two modes via CHROMA_MODE env var:
      - "in-process" (default): runs embedded, no server needed (local dev)
      - "http": connects to a running ChromaDB HTTP server (Docker mode)
    """
    def __init__(self):
        import chromadb
        chroma_mode = os.getenv("CHROMA_MODE", "in-process")
        if chroma_mode == "http":
            host = os.getenv("CHROMA_HOST", "localhost")
            port = int(os.getenv("CHROMA_PORT", "8000"))
            self.client = chromadb.HttpClient(host=host, port=port)
        else:
            # In-process: data stored in a local directory, no server needed
            db_path = os.getenv("CHROMA_DB_PATH", "./chroma_db")
            self.client = chromadb.PersistentClient(path=db_path)
        self.collection = self.client.get_or_create_collection("agent_memory")
        self._id_counter = 0

    def store(self, content: str, metadata: Optional[Dict] = None) -> ToolResult:
        self._id_counter += 1
        doc_id = f"mem_{self._id_counter}"
        # ChromaDB v1.5+ requires non-empty metadata or omit it entirely
        add_kwargs = dict(documents=[content], ids=[doc_id])
        if metadata:
            add_kwargs["metadatas"] = [metadata]
        self.collection.add(**add_kwargs)
        return ToolResult("memory_store", content, f"Stored as {doc_id}", True, {"id": doc_id})

    def retrieve(self, query: str, n: int = 3) -> ToolResult:
        results = self.collection.query(query_texts=[query], n_results=n)
        docs = results["documents"][0] if results["documents"] else []
        output = "\n---\n".join(docs) if docs else "No relevant memories found."
        return ToolResult("memory_retrieve", query, output, True, {"n_results": len(docs)})

    def clear(self):
        try:
            self.client.delete_collection("agent_memory")
        except Exception:
            pass
        self.collection = self.client.get_or_create_collection("agent_memory")
        self._id_counter = 0


class CalculatorTool:
    def run(self, expression: str) -> ToolResult:
        try:
            # Safe eval — only math
            allowed = set("0123456789+-*/.() ")
            if not all(c in allowed for c in expression):
                return ToolResult("calculator", expression, "Invalid characters in expression.", False)
            result = eval(expression)  # noqa: S307
            return ToolResult("calculator", expression, str(result), True)
        except Exception as e:
            return ToolResult("calculator", expression, f"Calc error: {e}", False)


class NotesTool:
    """Persistent notes within a session (for multi-step reasoning)."""
    def __init__(self):
        self._notes: Dict[str, str] = {}

    def write(self, key: str, value: str) -> ToolResult:
        self._notes[key] = value
        return ToolResult("notes_write", {"key": key, "value": value}, f"Saved note '{key}'", True)

    def read(self, key: str) -> ToolResult:
        val = self._notes.get(key, f"No note found for key '{key}'")
        return ToolResult("notes_read", key, val, key in self._notes)

    def list_keys(self) -> ToolResult:
        return ToolResult("notes_list", None, str(list(self._notes.keys())), True)


class ToolRegistry:
    """Central registry — agent uses this to look up and call tools."""
    def __init__(self):
        self.search = WebSearchTool()
        self.browser = BrowserTool()
        self.memory = VectorMemoryTool()
        self.calculator = CalculatorTool()
        self.notes = NotesTool()

    def get_tool_descriptions(self) -> str:
        return """Available tools:
- web_search(query: str) — Search the web for information
- browser(url: str) — Open and read a webpage
- memory_store(content: str) — Save information to memory
- memory_retrieve(query: str) — Retrieve relevant memories
- calculator(expression: str) — Evaluate a math expression
- notes_write(key: str, value: str) — Write a persistent note
- notes_read(key: str) — Read a note
- notes_list() — List all note keys
- finish(answer: str) — Return the final answer and stop"""

    def execute(self, tool_name: str, tool_input: Dict) -> ToolResult:
        if tool_name == "web_search":
            return self.search.run(tool_input.get("query", ""))
        elif tool_name == "browser":
            return self.browser.run(tool_input.get("url", ""))
        elif tool_name == "memory_store":
            return self.memory.store(tool_input.get("content", ""))
        elif tool_name == "memory_retrieve":
            return self.memory.retrieve(tool_input.get("query", ""))
        elif tool_name == "calculator":
            return self.calculator.run(tool_input.get("expression", ""))
        elif tool_name == "notes_write":
            return self.notes.write(tool_input.get("key", ""), tool_input.get("value", ""))
        elif tool_name == "notes_read":
            return self.notes.read(tool_input.get("key", ""))
        elif tool_name == "notes_list":
            return self.notes.list_keys()
        else:
            return ToolResult(tool_name, tool_input, f"Unknown tool: {tool_name}", False)
