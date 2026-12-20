from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Sequence

PROVIDERS: dict[str, str] = {
    "openai": r"(?:api\.openai\.com|from\s+openai|import\s+openai|OPENAI_API_KEY)",
    "anthropic": r"(?:api\.anthropic\.com|from\s+anthropic|import\s+anthropic|ANTHROPIC_API_KEY)",
    "google_gemini": r"(?:generativelanguage\.googleapis\.com|google\.genai|GEMINI_API_KEY)",
    "huggingface": r"(?:huggingface\.co|transformers|huggingface_hub|HF_TOKEN)",
    "aws_bedrock": r"(?:bedrock-runtime|boto3.*bedrock)",
    "azure_openai": r"(?:openai\.azure\.com|AZURE_OPENAI_API_KEY)",
    "vertex_ai": r"(?:aiplatform\.googleapis\.com|vertexai)",
    "groq": r"(?:api\.groq\.com|GROQ_API_KEY)",
    "mistral": r"(?:api\.mistral\.ai|MISTRAL_API_KEY)",
    "cohere": r"(?:api\.cohere\.ai|COHERE_API_KEY)",
    "deepseek": r"(?:api\.deepseek\.com|DEEPSEEK_API_KEY)",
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
                lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            rel = str(fp.relative_to(root_p))
            seen_prov: set[str] = set()
            for idx, line in enumerate(lines, start=1):
                for prov, pat in PROVIDERS.items():
                    if prov not in seen_prov and re.search(pat, line, re.IGNORECASE):
                        seen_prov.add(prov)
                        inventory[prov] = inventory.get(prov, 0) + 1
                        if sanctioned and prov not in sanctioned:
                            findings.append(
                                {
                                    "severity": "HIGH",
                                    "rule": "unsanctioned_provider",
                                    "provider": prov,
                                    "file": rel,
                                    "line": idx,
                                    "message": f"Unsanctioned AI provider '{prov}' detected in {rel}:{idx}.",
                                }
                            )
                for kname, kpat in KEY_PATTERNS.items():
                    if re.search(kpat, line):
                        findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule": "hardcoded_ai_key",
                                "provider": kname,
                                "file": rel,
                                "line": idx,
                                "message": f"Potential hardcoded {kname} found in {rel}:{idx}.",
                            }
                        )

    risk = min(100, sum(35 if f["severity"] == "CRITICAL" else 15 for f in findings))
    return {
        "root": str(root_p),
        "risk_score": risk,
        "providers_detected": dict(sorted(inventory.items())),
        "findings": findings,
        "clean": not findings,
    }


def to_sarif(report: dict[str, Any]) -> str:
    results = [
        {
            "ruleId": f"shadow-ai-scan/{f['rule']}",
            "level": "error" if f["severity"] == "CRITICAL" else "warning",
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f.get("line", 1)},
                    }
                }
            ],
        }
        for f in report.get("findings", [])
    ]
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "shadow-ai-scan", "version": "0.2.0"}},
                    "results": results,
                }
            ],
        },
        indent=2,
    )


def to_markdown(report: dict[str, Any]) -> str:
    status = "CLEAN" if report["clean"] else "FINDINGS"
    lines = [f"### Shadow AI Scan: {status} (Risk {report['risk_score']}/100)"]
    if report["providers_detected"]:
        lines.append(
            "Detected providers: "
            + ", ".join(f"`{k}` ({v})" for k, v in report["providers_detected"].items())
        )
    if report["findings"]:
        lines.extend(["", "| Severity | Rule | Location | Detail |", "| :--- | :--- | :--- | :--- |"])
        for f in report["findings"]:
            lines.append(
                f"| {f['severity']} | `{f['rule']}` | `{f['file']}:{f.get('line', 1)}` | {f['message']} |"
            )
    return "\n".join(lines)
