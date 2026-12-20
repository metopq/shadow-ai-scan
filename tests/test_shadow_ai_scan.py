import json, tempfile, unittest
from pathlib import Path
from shadow_ai_scan.core import scan_directory, to_sarif

class TestShadowAIScan(unittest.TestCase):
    def test_detects_unsanctioned_provider_and_key(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "app.py").write_text("import openai\nKEY = 'sk-" + "A" * 25 + "'\n", encoding="utf-8")
            (p / "mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
            rep = scan_directory(p, sanctioned_providers=["aws_bedrock"])
            self.assertIn("openai", rep["providers_detected"])
            self.assertIn("mcp_server", rep["providers_detected"])
            self.assertFalse(rep["clean"])
            sarif = json.loads(to_sarif(rep))
            self.assertEqual(sarif["version"], "2.1.0")

if __name__ == "__main__":
    unittest.main()
