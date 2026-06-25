import math
from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def audit_voucher_policy(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    """Audits the strength, entropy, lockout parameters, and rate-limits of voucher policies."""
    risks = []
    
    hotspot_cfg = config.get("hotspot", {})
    policy = hotspot_cfg.get("voucher_policy", {})
    
    if not policy:
        return risks
        
    min_length = policy.get("min_length", 8)
    require_expiry = policy.get("require_expiry", True)
    require_single_use = policy.get("require_single_use", True)
    max_failed = policy.get("max_failed_attempts_before_lock", 5)
    lockout_mins = policy.get("lockout_minutes", 10)
    rate_limit = policy.get("rate_limit_required", True)
    
    # 1. Entropy & Code Length evaluation
    # Let's assume alphanumeric defaults unless numeric_only is set
    alphabet_size = 36 # a-z0-9
    is_numeric = policy.get("numeric_only", False)
    if is_numeric:
        alphabet_size = 10 # 0-9
        
    total_combinations = math.pow(alphabet_size, min_length)
    
    # Check if combinations are too small (brute force threat)
    if total_combinations < 1_000_000:
        risks.append(RiskItem(
            severity="CRITICAL",
            category="VOUCHER",
            title="Weak Voucher Code Entropy (Easy Brute-Force)",
            description=f"Your voucher codes are configured with extremely low complexity (length {min_length}, numeric only: {is_numeric}). Total possible code combinations are only {int(total_combinations):,}, which can be brute-forced in minutes.",
            remediation="Increase the 'min_length' parameter to at least 8 characters and use alphanumeric characters (letters + numbers) to exponentially increase the password space.",
            evidence=f"Combinations: {int(total_combinations):,} | Length: {min_length}"
        ))
    elif total_combinations < 100_000_000:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Low Voucher Code Complexity",
            description=f"Your voucher codes have moderate entropy (length {min_length}, {alphabet_size} alphabet). Total possible keys are {int(total_combinations):,}, making them susceptible to coordinated login portal testing.",
            remediation="Set 'min_length' to 8 or 10 characters and enforce random alphanumeric formats.",
            evidence=f"Combinations: {int(total_combinations):,} | Length: {min_length}"
        ))

    # 2. Lockout and Cooldown audit
    if max_failed > 10:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Excessive Login Failure Threshold",
            description=f"The voucher lockout policy is set to '{max_failed}' failed attempts before temporary block. This allows attackers too many try-and-fail opportunities.",
            remediation="Reduce the failure threshold 'max_failed_attempts_before_lock' to 3 or 5 attempts to throttle credential attacks early.",
            evidence=f"Lockout threshold: {max_failed}"
        ))
        
    if lockout_mins < 5:
        risks.append(RiskItem(
            severity="MEDIUM",
            category="VOUCHER",
            title="Short Lockout Cooling Period",
            description=f"The lockout cooling time is only {lockout_mins} minute(s). Brute-force scrapers can pause and resume guessing without substantial penalty.",
            remediation="Set the cooling time 'lockout_minutes' to at least 10 or 15 minutes to increase the cost of guessing.",
            evidence=f"Lockout Cooldown: {lockout_mins} mins"
        ))

    # 3. Expiry & Re-use checks
    if not require_expiry:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Permanent (No Expiry) Voucher Policy",
            description="Vouchers do not require an expiration date. Lost or discarded cards can be picked up and reused by unauthorized clients indefinitely.",
            remediation="Enforce strict expiration limits on all coupon cards (e.g., 24 hours or 30 days maximum validity from generation).",
            evidence="voucher_policy.require_expiry: false"
        ))
        
    if not require_single_use:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Voucher Multi-Use Enabled (No MAC Binding)",
            description="Vouchers are configured to allow concurrent or repeated use from multiple client devices. This enables users to share one card with their entire workspace/family.",
            remediation="Bind each active voucher strictly to the first device MAC address that connects, and prevent concurrent active sessions using the same ticket.",
            evidence="voucher_policy.require_single_use: false"
        ))
        
    # 4. Portal Error leaks (Security Through Obscurity / Information Disclosure)
    # Check if error message is verbose
    if policy.get("leak_detailed_errors", True):
         risks.append(RiskItem(
            severity="MEDIUM",
            category="VOUCHER",
            title="Captive Portal Information Leakage",
            description="Your login portal leaks verbose error messages (e.g. 'code expired', 'invalid voucher' vs 'incorrect password'). This assists brute-forcing systems in classifying database states.",
            remediation="Enforce a generic login feedback message: 'Invalid voucher code or authentication failure'.",
            evidence="leak_detailed_errors: true"
         ))

    return risks
