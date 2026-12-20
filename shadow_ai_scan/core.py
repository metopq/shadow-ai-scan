from __future__ import annotations
import json, os, re
from pathlib import Path
from typing import Any, Sequence

PROVIDERS: dict[str, str] = {
    "openai": r"(?:api\.openai\.com|from\s+openai|import\s+openai|OPENAI_API_KEY)",
    "anthropic": r"(?:api\.anthropic\.com|from\s+anthropic|import\s+anthropic|ANTHROPIC_API_KEY)",
    "google_gemini": r"(?:generativelanguage\.googleapis\.com|google\.genai|GEMINI_API_KEY)",
    "huggingface": r"(?:huggingface\.co|transformers|huggingface_hub|HF_TOKEN)",
    "aws_bedrock": r"(?:bedrock-runtime|boto3.*bedrock)",
    "ollama_local": r"(?:localhost:11434|import\s+ollama)",
    "mcp_server": r"(?:mcpServers|modelcontextprotocol|FastMCP)",
}

KEY_PATTERNS: dict[str, str] = {
    "OPENAI_KEY": r"sk-[A-Za-z0-9_-]{20,}",
    "ANTHROPIC_KEY": r"sk-ant-[A-Za-z0-9_-]{20,}",
    "HF_TOKEN": r"hf_[A-Za-z0-9]{20,}",
    "GITHUB_TOKEN": r"gh[pousr]_[A-Za-z0-9]{20,}",
}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".json", ".yml", ".yaml", ".toml", ".env", ".txt", ".md"}

def scan_directory(root: str | Path, *, sanctioned_providers: Sequence[str] = ()) -> dict[str, Any]:
    sanctioned = {p.lower() for p in sanctioned_providers}
    root_p = Path(root)
    findings: list[dict[str, Any]] = []
    inventory: dict[str, int] = {}

    for dirpath, dirnames, filenames in os.walk(root_p):
        dirnames[:] = [dn for dn in dirnames if dn not in SKIP_DIRS]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.suffix.lower() not in SCAN_EXTS and not fn.startswith(".env"):
                continue
            try:
                content = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(fp.relative_to(root_p))
            for prov, pat in PROVIDERS.items():
                if re.search(pat, content, re.IGNORECASE):
                    inventory[prov] = inventory.get(prov, 0) + 1
                    if sanctioned and prov not in sanctioned:
                        findings.append({"severity": "HIGH", "rule": "unsanctioned_provider", "provider": prov, "file": rel, "message": f"Unsanctioned AI provider '{prov}' detected in {rel}."})
            for kname, kpat in KEY_PATTERNS.items():
                if re.search(kpat, content):
                    findings.append({"severity": "CRITICAL", "rule": "hardcoded_ai_key", "provider": kname, "file": rel, "message": f"Potential hardcoded {kname} found in {rel}."})

    return {"root": str(root_p), "providers_detected": dict(sorted(inventory.items())), "findings": findings, "clean": not findings}

def to_sarif(report: dict[str, Any]) -> str:
    results = [
        {
            "ruleId": f"shadow-ai-scan/{f['rule']}",
            "level": "error" if f["severity"] == "CRITICAL" else "warning",
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}],
        }
        for f in report.get("findings", [])
    ]
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "shadow-ai-scan"}}, "results": results}]}, indent=2)
