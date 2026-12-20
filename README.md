# shadow-ai-scan

Fast zero-dependency CLI scanner that inventories **Shadow AI** providers, Hugging Face usage, MCP servers, and hardcoded AI API keys across any repo — with **SARIF 2.1.0** output.

```bash
pip install -e .
shadow-ai-scan . --allow aws_bedrock --format sarif > shadow-ai.sarif
```

MIT License — © 2026 Rashid (`metopq`).
