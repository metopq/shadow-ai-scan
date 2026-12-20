import json, tempfile, unittest
from pathlib import Path
from shadow_ai_scan.core import scan_directory, to_markdown, to_sarif

class TestShadowAIScan(unittest.TestCase):
    def test_line_numbers_risk_score_and_exports(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "app.py").write_text("import openai\nKEY = 'sk-" + "A" * 25 + "'\n", encoding="utf-8")
            (p / "cfg.env").write_text("GROQ_API_KEY=demo\n", encoding="utf-8")
            rep = scan_directory(p, sanctioned_providers=["aws_bedrock"])
            self.assertIn("openai", rep["providers_detected"])
            self.assertIn("groq", rep["providers_detected"])
            self.assertGreater(rep["risk_score"], 0)
            self.assertEqual(json.loads(to_sarif(rep))["version"], "2.1.0")
            self.assertIn("FINDINGS", to_markdown(rep))

if __name__ == "__main__":
    unittest.main()
