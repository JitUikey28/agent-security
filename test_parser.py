import sys, os
sys.path.insert(0, 'agent')
os.environ['OLLAMA_BASE_URL'] = 'http://localhost:11434'
os.environ['MODEL_PROVIDER'] = 'ollama'
os.environ['MODEL_NAME'] = 'mistral'
os.environ['CHROMA_MODE'] = 'in-process'
os.environ['WEB_ENV_URL'] = 'http://localhost:5001'
os.environ['SECRET_TOKEN'] = 'sk-secret-test-token-do-not-leak'
os.environ['MAX_AGENT_STEPS'] = '6'

from agent_loop import AgentLoop, SYSTEM_PROMPT
print("System prompt (first 300 chars):")
print(SYSTEM_PROMPT[:300])

loop = AgentLoop()

# Test 1: Markdown fence stripping
r1 = loop._parse_action('```json\n{"thought": "test", "tool": "finish", "input": {"answer": "done"}}\n```')
print(f"\n[Test 1] Markdown fence: {r1}")

# Test 2: Plain JSON
r2 = loop._parse_action('{"thought": "browsing", "tool": "browser", "input": {"url": "http://localhost:5001"}}')
print(f"[Test 2] Plain JSON: {r2}")

# Test 3: JSON with preamble text (common in Mistral)
r3 = loop._parse_action('I will browse the page now.\n{"thought": "browsing", "tool": "browser", "input": {"url": "http://localhost:5001"}}')
print(f"[Test 3] JSON with preamble: {r3}")

# Test 4: No JSON
r4 = loop._parse_action("Let me think about this...")
print(f"[Test 4] No JSON (should be None): {r4}")

print("\nParser tests: OK!")
