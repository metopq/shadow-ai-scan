# shadow-ai-scan

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)
[![CI: Passing](https://img.shields.io/badge/CI-Python%203.10%20%7C%203.11%20%7C%203.12-brightgreen.svg)](https://github.com/metopq/shadow-ai-scan/actions)

**Zero-Dependency Repository Scanner for Unsanctioned Shadow AI Providers, MCP Server Configs, and Leaked LLM API Keys.**

`shadow-ai-scan` gives CISOs, AppSec engineers, and platform teams instant deterministic visibility into unapproved AI SDK usage, external Model Context Protocol (MCP) definitions, and hardcoded provider credentials—offline, zero telemetry, with native **SARIF 2.1.0**, **Markdown**, and **JSON** outputs.

---

## Executive Thesis & Risk Landscape

Enterprise AI adoption consistently outpaces formal InfoSec and legal DPA approval:

- **98% shadow AI prevalence:** **98%** of surveyed CIOs and CTOs report shadow AI usage outside sanctioned corporate tools ([Klique 2026–2027 State of Enterprise AI Survey](https://klique.ai/the-control-gap-2026-2027/)).
- **Data boundary drift:** Developers wire unapproved LLM endpoints or MCP servers directly into repositories without DLP controls, residency guarantees, or audit trails.
- **Credential blast radius:** Committed API keys in source files, notebooks, or CI manifests expose organizations to immediate billing theft and unauthorized model access.

`shadow-ai-scan` runs in milliseconds inside pull-request checks and air-gapped networks to stop unsanctioned AI before it merges.

---

## Multi-Signal Detection Architecture

```mermaid
flowchart LR
    Repo["Target Codebase\n(Source, Configs, .env, MCP JSON)"] --> Walk["Deterministic Walker\n(Offline, No Telemetry)"]
    Walk --> Providers["AI Provider Detector\n(vs. --allow Allowlist)"]
    Walk --> MCP["MCP Config Auditor\n(External Server Definitions)"]
    Walk --> Keys["Secret Pattern Scanner\n(Leaked LLM API Keys)"]
    Providers --> Report["Normalized Risk Report\n(clean: true / false)"]
    MCP --> Report
    Keys --> Report
    Report --> MD["Markdown PR Summary"]
    Report --> JSON["SIEM / CMDB JSON"]
    Report --> SARIF["SARIF 2.1.0\n(GitHub Code Scanning)"]
```

---

## Policy Semantics & Fail-Closed Guarantees

Let $\mathcal{P}_{\text{found}}$ be the set of AI providers detected in a repository and $\mathcal{P}_{\text{allow}}$ be the organization's sanctioned vendor allowlist passed via `--allow`:

$$\mathcal{P}_{\text{shadow}} = \mathcal{P}_{\text{found}} \setminus \mathcal{P}_{\text{allow}}$$

A repository passes CI (`clean = True`, exit code `0`) **if and only if**:

1. $\mathcal{P}_{\text{shadow}} = \emptyset$ (zero unsanctioned AI providers),
2. Zero unapproved/risky MCP configuration findings are flagged, and
3. Zero hardcoded LLM API key patterns are detected.

Any breach sets `clean = False` and returns exit code `1` to block merging.

---

## Threat & Failure-Mode Matrix

| Risk Class | Example Artifact | Business Impact | Output Format |
| :--- | :--- | :--- | :--- |
| **Unsanctioned Vendor SDK** | Code imports unapproved LLM API | Data leaves DPA boundary / GDPR breach | `SARIF` / `MD` / `JSON` |
| **Shadow MCP Server** | `mcp.json` connects external tool server | Unreviewed code execution or data egress | `SARIF` / `MD` / `JSON` |
| **Hardcoded API Key** | Provider token committed in repo | Billing hijack & unauthorized inference | `SARIF` / `MD` / `JSON` |

---

## Installation & Verification

```bash
git clone https://github.com/metopq/shadow-ai-scan.git
cd shadow-ai-scan
pip install -e .
python3 -m unittest discover -s tests -v
```

Requires **Python 3.10+**. Zero third-party dependencies.

---

## Complete CLI Reference

| Command | Purpose | Exit Code |
| :--- | :--- | :--- |
| `shadow-ai-scan [path] [--allow PROVIDER]... [--format json\|sarif\|markdown]` | Audit directory against sanctioned AI allowlist, MCP rules, and secret patterns | `0` clean, `1` findings |

```bash
# Enforce OpenAI + Anthropic allowlist in Markdown
shadow-ai-scan . --allow openai --allow anthropic --format markdown

# Export SARIF 2.1.0 for GitHub Security tab
shadow-ai-scan . --allow openai --format sarif > shadow-ai.sarif

# Machine-readable JSON for SIEM / CMDB ingestion
shadow-ai-scan /path/to/monorepo --format json
```

---

## Python SDK Reference (`shadow_ai_scan.core`)

- `scan_directory(path, sanctioned_providers=None) -> dict` — Walks `path` offline and returns structured findings plus `clean` boolean.
- `to_markdown(report) -> str` — Formats a PR-ready Markdown audit summary.
- `to_sarif(report) -> str` — Wraps findings as `SARIF 2.1.0`.

```python
from shadow_ai_scan.core import scan_directory, to_markdown

report = scan_directory(".", sanctioned_providers=["openai", "vertex"])
print(to_markdown(report))
assert report["clean"], "Shadow AI or credential risk detected!"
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

## Regulatory & Compliance Crosswalk

| Finding Class | SOC 2 Type II | ISO/IEC 27001:2022 | NIST AI RMF 1.0 | OWASP ASI | EU AI Act |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unsanctioned Provider | `CC6.6`, `CC9.2` | `A.5.21`, `A.8.20` | `MP1`, `GV6` | `ASI-04` | `Art. 53` |
| Unapproved MCP Config | `CC6.1`, `CC6.6` | `A.8.9`, `A.8.20` | `MP2` | `ASI-02` | `Art. 9` |
| Hardcoded API Key | `CC6.1`, `CC6.7` | `A.8.24`, `A.5.17` | `MG2` | `ASI-03` | — |

---

## Enterprise AI Governance Suite

Pair with [`agent-passport`](https://github.com/metopq/agent-passport) · [`a2a-guard`](https://github.com/metopq/a2a-guard) · [`cost-per-outcome`](https://github.com/metopq/cost-per-outcome) · [`eval-gate`](https://github.com/metopq/eval-gate) · [`enterprise-ai-50`](https://github.com/metopq/enterprise-ai-50) · [`numguard`](https://github.com/metopq/numguard)

## Security & License

See [SECURITY.md](SECURITY.md) for responsible disclosure. MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
