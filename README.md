# shadow-ai-scan

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**Zero-Dependency Repository Scanner for Unsanctioned Shadow AI Providers, MCP Configs, and Leaked LLM API Keys.**

`shadow-ai-scan` gives CISOs, AppSec engineers, and platform teams instant visibility into unapproved AI integrations, Model Context Protocol (MCP) server definitions, and hardcoded provider credentials before code reaches production.

---

## Executive Summary & Risk Landscape

Enterprise AI adoption routinely outpaces formal security review:
- **98% shadow AI prevalence:** **98%** of surveyed CIOs and CTOs report shadow AI usage outside sanctioned corporate tools ([Klique 2026–2027 State of Enterprise AI Survey](https://klique.ai/the-control-gap-2026-2027/)).
- **Silent data egress:** Developers integrate unsanctioned LLM SDKs or point MCP configs at external endpoints without DLP approval, legal DPA coverage, or audit logging.
- **Credential sprawl:** Provider keys committed inside `.env` examples, test fixtures, notebooks, or CI configs create immediate billing abuse and data exposure.

`shadow-ai-scan` runs offline in milliseconds with **zero external dependencies** and exports native **SARIF 2.1.0**, **Markdown**, and **JSON**.

---

## Detection Architecture

```mermaid
flowchart LR
    Repo["Target Codebase\n(Source, Configs, MCP JSON)"] --> Walk["Deterministic Walker\n(Ignores .git / cache)"]
    Walk --> Providers["AI Provider Detector\n(vs. --allow Sanctioned List)"]
    Walk --> MCP["MCP Configuration Auditor\n(External Servers & Transports)"]
    Walk --> Keys["Secret Pattern Scanner\n(Hardcoded LLM API Keys)"]
    Providers --> Report["Inventory & Risk Report\n(clean: true/false)"]
    MCP --> Report
    Keys --> Report
    Report --> MD["Markdown Summary"]
    Report --> JSON["Structured JSON"]
    Report --> SARIF["SARIF 2.1.0"]
```

---

## Scanning Guarantees & Policy Semantics

1. **Allowlist-First Governance:** Pass `--allow <provider>` repeatedly to define your organization's approved vendors. Every discovered provider outside the allowlist is flagged as **unsanctioned shadow AI**.
2. **Deterministic Offline Execution:** Zero telemetry, zero outbound HTTP calls, zero third-party packages. Safe for air-gapped networks and regulated codebases.
3. **CI Fail-Closed Semantics:** Exits with code `0` only when `report["clean"]` is `True`; exits with code `1` whenever unsanctioned usage or credential risks are found.

---

## Installation

```bash
git clone https://github.com/metopq/shadow-ai-scan.git
cd shadow-ai-scan
pip install -e .
```

Requires **Python 3.10+**. Zero third-party dependencies.

---

## Complete CLI Reference

| Command | Purpose | Exit Code |
| :--- | :--- | :--- |
| `shadow-ai-scan [path] [--allow PROVIDER]... [--format json\|sarif\|markdown]` | Scan directory for shadow AI providers, MCP configs, and leaked API keys | `0` clean, `1` findings |

### Common Recipes

```bash
# Scan current repo allowing only OpenAI and Anthropic
shadow-ai-scan . --allow openai --allow anthropic --format markdown

# Generate SARIF 2.1.0 for GitHub Security tab
shadow-ai-scan . --allow openai --format sarif > shadow-ai.sarif

# Machine-readable JSON output for SIEM / CMDB ingestion
shadow-ai-scan /path/to/monorepo --format json
```

---

## Python SDK Reference

All public symbols in `shadow_ai_scan.core`:

- `scan_directory(path, sanctioned_providers=None) -> dict` — Walks `path`, evaluates AI provider usage against `sanctioned_providers`, inspects MCP configs and key patterns, and returns a structured report dictionary with `clean`, findings, and summary metadata.
- `to_markdown(report) -> str` — Formats a human-readable Markdown report suitable for PR comments and audit tickets.
- `to_sarif(report) -> str` — Formats findings as SARIF 2.1.0 for GitHub Code Scanning and IDE overlays.

```python
from shadow_ai_scan.core import scan_directory, to_markdown

report = scan_directory(".", sanctioned_providers=["openai", "vertex"])
print(to_markdown(report))
assert report["clean"], "Shadow AI or leaked key detected!"
```

---

## GitHub Actions Marketplace

```yaml
name: Shadow AI Policy Gate
on: [pull_request, push]

jobs:
  shadow-ai:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: metopq/shadow-ai-scan@v0.2.0
        with:
          path: .
          allow: openai,anthropic
          format: markdown
```

---

## Compliance & Governance Mapping

| Finding Class | SOC 2 Type II | ISO/IEC 27001:2022 | NIST AI RMF 1.0 | Governance Objective |
| :--- | :--- | :--- | :--- | :--- |
| Unsanctioned AI Provider | `CC6.6`, `CC9.2` | `A.5.21`, `A.8.20` | `MP1`, `GV6` | Vendor & DPA enforcement |
| Unapproved MCP Server | `CC6.1`, `CC6.6` | `A.8.9`, `A.8.20` | `MP2` | Tool-boundary containment |
| Hardcoded API Key | `CC6.1`, `CC6.7` | `A.8.24`, `A.5.17` | `MG2` | Credential hygiene |

---

## Threat Model & Suite Integration

- **In Scope:** Static source/config inventory of AI providers, MCP server configs, and hardcoded API key patterns with CI gating and SARIF export.
- **Out of Scope:** Browser-extension tracking of end-user SaaS chat tabs, live network proxy DLP, automated secret rotation.
- **Enterprise AI Governance Suite:** Pair with [`agent-passport`](https://github.com/metopq/agent-passport), [`a2a-guard`](https://github.com/metopq/a2a-guard), [`cost-per-outcome`](https://github.com/metopq/cost-per-outcome), and [`eval-gate`](https://github.com/metopq/eval-gate).

## Security & License

See [SECURITY.md](SECURITY.md) for responsible disclosure. MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
