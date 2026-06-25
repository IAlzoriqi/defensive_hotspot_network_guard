import unittest
import tempfile
import os
import json
from dhng.models import NetworkSnapshot, Device, RiskItem
from dhng.reporters.json_report import generate_json_report
from dhng.reporters.markdown_report import generate_markdown_report

class TestReporters(unittest.TestCase):
    def setUp(self):
        self.snapshot = NetworkSnapshot(
            timestamp="2026-06-25T12-00-00",
            profile="test_profile",
            gateway="192.168.1.1",
            dns_servers=["1.1.1.1"],
            devices=[
                Device(ip="192.168.1.1", label="Router", role="router", discovered_at="2026-06-25")
            ],
            risks=[
                RiskItem(
                    severity="CRITICAL",
                    category="NETWORK",
                    title="Test Risk",
                    description="This is a test description",
                    remediation="Fix it",
                    evidence="None"
                )
            ]
        )
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config = {
            "reports": {
                "output_dir": self.temp_dir.name
            }
        }
        
    def tearDown(self):
        self.temp_dir.cleanup()
        
    def test_json_report_generation(self):
        filepath = generate_json_report(self.snapshot, self.config)
        self.assertTrue(os.path.exists(filepath))
        
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            self.assertEqual(data["profile"], "test_profile")
            self.assertEqual(len(data["risks"]), 1)
            self.assertEqual(data["risks"][0]["title"], "Test Risk")
            
    def test_markdown_report_generation(self):
        filepath = generate_markdown_report(self.snapshot, self.config)
        self.assertTrue(os.path.exists(filepath))
        
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()
            self.assertIn("Defensive Hotspot Network Audit Report", content)
            self.assertIn("CRITICAL", content)
            self.assertIn("Test Risk", content)

if __name__ == "__main__":
    unittest.main()
