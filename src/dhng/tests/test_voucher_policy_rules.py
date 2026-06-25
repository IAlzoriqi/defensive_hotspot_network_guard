import unittest
from dhng.models import NetworkSnapshot, HotspotAuditResult, VoucherAuditMetric
from dhng.rules.voucher_policy_rules import evaluate_voucher_rules

class TestVoucherPolicyRules(unittest.TestCase):
    def test_brute_force_detection(self):
        snapshot = NetworkSnapshot(
            timestamp="2026-06-25T12:00:00",
            profile="test",
            hotspot_audit=HotspotAuditResult(
                captive_portal_url="http://hotspot.local",
                https_available=False,
                admin_panel_exposed=False,
                dns_consistent=True,
                gateway_consistent=True,
                rate_limit_documented=True,
                voucher_metrics=VoucherAuditMetric(
                    total_failed_attempts=15,
                    unique_failed_sources=["192.168.1.100"],
                    potential_brute_forcers=["192.168.1.100"] # flagged
                ),
                audited_at="2026-06-25T12:00:00"
            )
        )
        config = {
            "hotspot": {
                "voucher_policy": {
                    "min_length": 8,
                    "require_expiry": True,
                    "require_single_use": True,
                    "max_failed_attempts_before_lock": 5
                }
            }
        }
        
        risks = evaluate_voucher_rules(snapshot, config)
        self.assertTrue(any(r.severity == "CRITICAL" and "Brute-Force" in r.title for r in risks))
        
    def test_weak_length_risk(self):
        snapshot = NetworkSnapshot(timestamp="2026-06-25T12:00:00", profile="test")
        config = {
            "hotspot": {
                "voucher_policy": {
                    "min_length": 4, # too weak!
                    "require_expiry": True,
                    "require_single_use": True
                }
            }
        }
        
        risks = evaluate_voucher_rules(snapshot, config)
        self.assertTrue(any(r.severity == "HIGH" and "Length" in r.title for r in risks))

if __name__ == "__main__":
    unittest.main()
