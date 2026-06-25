import unittest
from dhng.models import NetworkSnapshot, Device
from dhng.engine.diff import compute_snapshot_diff

class TestDiffEngine(unittest.TestCase):
    def test_diff_new_device(self):
        baseline = NetworkSnapshot(
            timestamp="2026-06-25T11:00:00",
            profile="test",
            gateway="192.168.1.1",
            devices=[
                Device(ip="192.168.1.1", discovered_at="2026-06-25T11:00:00")
            ]
        )
        current = NetworkSnapshot(
            timestamp="2026-06-25T12:00:00",
            profile="test",
            gateway="192.168.1.1",
            devices=[
                Device(ip="192.168.1.1", discovered_at="2026-06-25T11:00:00"),
                Device(ip="192.168.1.50", discovered_at="2026-06-25T12:00:00") # new device
            ]
        )
        
        diff = compute_snapshot_diff(current, baseline)
        self.assertTrue(diff["has_changes"])
        self.assertEqual(len(diff["new_devices"]), 1)
        self.assertEqual(diff["new_devices"][0]["ip"], "192.168.1.50")
        
    def test_diff_gateway_change(self):
        baseline = NetworkSnapshot(
            timestamp="2026-06-25T11:00:00",
            profile="test",
            gateway="192.168.1.1"
        )
        current = NetworkSnapshot(
            timestamp="2026-06-25T12:00:00",
            profile="test",
            gateway="192.168.1.254"
        )
        
        diff = compute_snapshot_diff(current, baseline)
        self.assertTrue(diff["has_changes"])
        self.assertTrue(diff["gateway_changed"])
        self.assertEqual(diff["new_gateway"], "192.168.1.254")

if __name__ == "__main__":
    unittest.main()
