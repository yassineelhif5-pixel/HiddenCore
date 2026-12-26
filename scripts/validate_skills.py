#!/usr/bin/env python3
"""Validate installed agent-skill manifests and their runtime bindings."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SKILLS = {
    "ghost": ("/v1/skills/ghost/simulate", "ghost_simulate"),
    "switch": ("/v1/skills/switch/preflight", "switch_preflight"),
}

for name, (endpoint, tool) in SKILLS.items():
    manifest = ROOT / "skills" / name / "SKILL.md"
    if not manifest.is_file():
        raise SystemExit(f"Missing skill manifest: {manifest}")
    text = manifest.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        raise SystemExit(f"{manifest} must start with YAML front matter")
    closing = text.find("\n---\n", 4)
    if closing < 0:
        raise SystemExit(f"{manifest} has no closing front-matter delimiter")
    frontmatter = text[4:closing]
    parsed_name = re.search(r"^name:\\s*(.+)$", frontmatter, re.MULTILINE)
    parsed_description = re.search(r"^description:\\s*(.+)$", frontmatter, re.MULTILINE)
    if not parsed_name or parsed_name.group(1).strip() != name:
        raise SystemExit(f"{manifest} name must be {name}")
    if not parsed_description or not parsed_description.group(1).strip():
        raise SystemExit(f"{manifest} must have a non-empty description")
    if endpoint not in text or tool not in text:
        raise SystemExit(f"{manifest} must document {endpoint} and MCP tool {tool}")

runtime = (ROOT / "backend" / "src" / "hidden_core" / "skills_runtime.py").read_text(encoding="utf-8")
api = (ROOT / "backend" / "src" / "hidden_core" / "main.py").read_text(encoding="utf-8")
mcp = (ROOT / "backend" / "src" / "hidden_core" / "mcp_server.py").read_text(encoding="utf-8")
tests = ROOT / "backend" / "tests" / "test_agent_skills.py"
docs = ROOT / "docs" / "AGENT_SKILLS.md"
for symbol in ("simulate_ghost", "preflight_switch"):
    if f"def {symbol}(" not in runtime:
        raise SystemExit(f"Missing runtime function: {symbol}")
for endpoint, tool in SKILLS.values():
    if endpoint not in api or tool not in mcp:
        raise SystemExit(f"Missing API/MCP binding for {endpoint} / {tool}")
if not tests.is_file() or not docs.is_file():
    raise SystemExit("Agent skill integration tests or host documentation are missing")
print("Agent skill manifests, API/MCP bindings, tests and docs are valid.")
