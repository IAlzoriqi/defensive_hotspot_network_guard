import unittest
from dhng.models import NetworkSnapshot, RiskItem, Device, ArpEntry
from dhng.rules.network_rules import evaluate_network_rules

class TestRiskRules(unittest.TestCase):
    def test_gateway_changed_risk(self):
        snapshot = NetworkSnapshot(
            timestamp="2026-06-25T12:00:00",
            profile="test",
            gateway="192.168.1.254", # different gateway
            dns_servers=["1.1.1.1"],
            arp_table=[]
        )
        config = {
            "gateway_allowlist": ["192.168.1.1"],
            "dns_allowlist": ["1.1.1.1"]
        }
        
        risks = evaluate_network_rules(snapshot, config)
        self.assertTrue(any(r.severity == "CRITICAL" and "Gateway" in r.title for r in risks))
        
    def test_dns_changed_risk(self):
        snapshot = NetworkSnapshot(
            timestamp="2026-06-25T12:00:00",
            profile="test",
            gateway="192.168.1.1",
            dns_servers=["8.8.4.4"], # unauthorized dns
            arp_table=[]
        )
        config = {
            "gateway_allowlist": ["192.168.1.1"],
            "dns_allowlist": ["1.1.1.1"]
        }
        
        risks = evaluate_network_rules(snapshot, config)
        self.assertTrue(any(r.severity == "CRITICAL" and "DNS" in r.title for r in risks))

    def test_arp_spoofing_risk(self):
        # Two IPs with same MAC
        snapshot = NetworkSnapshot(
            timestamp="2026-06-25T12:00:00",
            profile="test",
            gateway="192.168.1.1",
            dns_servers=["1.1.1.1"],
            arp_table=[
                ArpEntry(ip="192.168.1.1", mac="00:11:22:33:44:55", interface="wlan0"),
                ArpEntry(ip="192.168.1.99", mac="00:11:22:33:44:55", interface="wlan0")
            ]
        )
        config = {
            "gateway_allowlist": ["192.168.1.1"],
            "dns_allowlist": ["1.1.1.1"]
        }
        
        risks = evaluate_network_rules(snapshot, config)
        self.assertTrue(any(r.severity == "HIGH" and "ARP" in r.title for r in risks))

if __name__ == "__main__":
    unittest.main()
