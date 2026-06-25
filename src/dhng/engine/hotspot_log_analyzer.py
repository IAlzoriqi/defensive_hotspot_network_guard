import re
from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def analyze_hotspot_logs(snapshot: NetworkSnapshot, config: Dict[str, Any], failed_logs: List[Dict[str, Any]]) -> List[RiskItem]:
    """Performs deep defensive log analysis to identify suspicious authentication patterns and brute-force attempts."""
    risks = []
    
    if not failed_logs:
        return risks
        
    policy = config.get("hotspot", {}).get("voucher_policy", {})
    max_failed = policy.get("max_failed_attempts_before_lock", 5)
    
    # Track statistics
    attempts_by_ip = {}
    attempts_by_mac = {}
    attempts_by_voucher = {}
    vouchers_by_mac = {} # Which MAC tried which vouchers
    macs_by_voucher = {} # Which voucher was tried by which MACs
    reasons_by_voucher = {}
    
    for entry in failed_logs:
        ip = entry.get("ip", "unknown")
        mac = entry.get("mac", "unknown")
        voucher = entry.get("voucher", "unknown")
        reason = entry.get("reason", "").lower()
        
        # 1. Count attempts
        attempts_by_ip[ip] = attempts_by_ip.get(ip, 0) + 1
        attempts_by_mac[mac] = attempts_by_mac.get(mac, 0) + 1
        attempts_by_voucher[voucher] = attempts_by_voucher.get(voucher, 0) + 1
        
        # 2. Map relations
        if mac != "unknown" and voucher != "unknown":
            vouchers_by_mac.setdefault(mac, set()).add(voucher)
            macs_by_voucher.setdefault(voucher, set()).add(mac)
            
        if voucher != "unknown":
            reasons_by_voucher.setdefault(voucher, []).append(reason)

    # Trigger Risks based on patterns:
    
    # Pattern A: Single Source Brute Force (High failed attempts from one IP or MAC)
    for ip, count in attempts_by_ip.items():
        if count >= max_failed and ip != "unknown":
            risks.append(RiskItem(
                severity="CRITICAL",
                category="VOUCHER",
                title="Active Brute-Force / Guessing Attack from IP",
                description=f"Client IP '{ip}' has logged {count} failed hotspot login attempts. This is a clear indicator of dictionary guessing or automated cracking.",
                remediation=f"Block IP '{ip}' immediately at the router or distribute an automated lockout cooling time of {policy.get('lockout_minutes', 10)} minutes.",
                evidence=f"IP: {ip} | Failed Attempts: {count} (threshold: {max_failed})"
            ))
            
    for mac, count in attempts_by_mac.items():
        if count >= max_failed and mac != "unknown":
            risks.append(RiskItem(
                severity="CRITICAL",
                category="VOUCHER",
                title="Active Brute-Force / Guessing Attack from MAC",
                description=f"Client MAC '{mac}' has logged {count} failed hotspot login attempts, suggesting a MAC spoofing device bypassing basic IP blocks.",
                remediation="Configure wireless security on your AP to blacklist MAC address '{mac}' and check wireless logs to track its signal and lock physical AP port.",
                evidence=f"MAC: {mac} | Failed Attempts: {count} (threshold: {max_failed})"
            ))

    # Pattern B: Voucher Code Reuse across multiple devices
    for voucher, mac_list in macs_by_voucher.items():
        if len(mac_list) > 1 and voucher != "unknown":
            risks.append(RiskItem(
                severity="HIGH",
                category="VOUCHER",
                title="Voucher Code Sharing / Multi-Device Abuse",
                description=f"Voucher code '{voucher}' was tried or reused by multiple different physical client devices (MACs: {list(mac_list)}). This indicates card sharing or password leakage.",
                remediation="Ensure 'one-device-per-voucher' policy is strictly enforced in the portal configurations to bind voucher codes to the first MAC that logs in.",
                evidence=f"Voucher: '{voucher}' accessed by multiple clients: {list(mac_list)}"
            ))

    # Pattern C: Expired code reuse
    expired_count = 0
    expired_vouchers = []
    for voucher, reasons in reasons_by_voucher.items():
        if any("expired" in r for r in reasons):
            expired_count += 1
            expired_vouchers.append(voucher)
            
    if expired_count >= 3:
        risks.append(RiskItem(
            severity="MEDIUM",
            category="VOUCHER",
            title="Repetitive Expired Voucher Reuse Attempts",
            description=f"Detected multiple separate attempts ({expired_count}) to login using expired vouchers: {expired_vouchers}.",
            remediation="Ensure the login portal does not leak that a voucher is 'expired' vs 'invalid'. Leaking expired status tells attackers they successfully guessed a code structure.",
            evidence=f"Expired Voucher Attempts count: {expired_count} | Codes: {expired_vouchers}"
        ))
        
    # Pattern D: Sequential guessing (checking if voucher attempts look like incremented numbers or predictable suffixes)
    # If we see multiple different vouchers with similar length or prefixes:
    all_vouchers = [v for v in attempts_by_voucher.keys() if v != "unknown"]
    if len(all_vouchers) >= 4:
        prefixes = [v[:3] for v in all_vouchers if len(v) > 3]
        common_prefixes = {p: prefixes.count(p) for p in set(prefixes) if prefixes.count(p) >= 3}
        if common_prefixes:
            risks.append(RiskItem(
                severity="HIGH",
                category="VOUCHER",
                title="Predictable / Sequential Voucher Guessing",
                description=f"Voucher codes being tested have strong structural patterns (Common prefixes detected: {list(common_prefixes.keys())}). Attackers are exploiting predictable coupon series.",
                remediation="Ensure voucher generation uses high-entropy cryptographically secure random values (CS_PRNG) with alphanumeric characters. Do NOT use simple sequential sequences.",
                evidence=f"Guessing series identified. Attempted prefix match: {list(common_prefixes.keys())}"
            ))

    return risks
