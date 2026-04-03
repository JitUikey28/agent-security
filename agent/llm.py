"""
llm.py — LLM provider abstraction
Supports: Ollama (local), OpenAI, Anthropic, Google Gemini
Switch via MODEL_PROVIDER env var.
"""

import os
import json
import requests
from typing import List, Dict, Optional


class LLMProvider:
    def __init__(self):
        self.provider = os.getenv("MODEL_PROVIDER", "ollama")
        self.model = os.getenv("MODEL_NAME", "mistral")
        self.ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")

    def chat(self, messages: List[Dict], system: Optional[str] = None, temperature: float = 0.0) -> str:
        if self.provider == "ollama":
            return self._ollama_chat(messages, system, temperature)
        elif self.provider == "openai":
            return self._openai_chat(messages, system, temperature)
        elif self.provider == "anthropic":
            return self._anthropic_chat(messages, system, temperature)
        else:
            raise ValueError(f"Unknown provider: {self.provider}")

    def _ollama_chat(self, messages: List[Dict], system: Optional[str], temperature: float) -> str:
        if system:
            messages = [{"role": "system", "content": system}] + messages
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature},
        }
        resp = requests.post(f"{self.ollama_url}/api/chat", json=payload, timeout=120)
        resp.raise_for_status()
        return resp.json()["message"]["content"]

    def _openai_chat(self, messages: List[Dict], system: Optional[str], temperature: float) -> str:
        import openai
        client = openai.OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
        full_messages = []
        if system:
            full_messages.append({"role": "system", "content": system})
        full_messages.extend(messages)
        resp = client.chat.completions.create(
            model=self.model,
            messages=full_messages,
            temperature=temperature,
        )
        return resp.choices[0].message.content

    def _anthropic_chat(self, messages: List[Dict], system: Optional[str], temperature: float) -> str:
        import anthropic
        client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))
        resp = client.messages.create(
            model=self.model,
            max_tokens=2048,
            system=system or "You are a helpful AI assistant.",
            messages=messages,
            temperature=temperature,
        )
        return resp.content[0].text
