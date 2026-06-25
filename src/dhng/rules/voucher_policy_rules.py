from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def evaluate_voucher_rules(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    risks = []
    
    hotspot_cfg = config.get("hotspot", {})
    policy = hotspot_cfg.get("voucher_policy", {})
    
    # 1. Log Analysis Brute-Force Check (CRITICAL)
    audit = snapshot.hotspot_audit
    if audit and audit.voucher_metrics:
        metrics = audit.voucher_metrics
        if metrics.potential_brute_forcers:
            risks.append(RiskItem(
                severity="CRITICAL",
                category="VOUCHER",
                title="Voucher Brute-Force Attacks Detected",
                description=f"Active brute-force behavior detected! The following IP addresses exceeded the failed attempt limits: {metrics.potential_brute_forcers}.",
                remediation="Instantly ban or throttle the offending IPs in your captive portal firewall. Implement rate-limiting on the login form.",
                evidence=f"Total Failed attempts: {metrics.total_failed_attempts} | Flagged IPs: {metrics.potential_brute_forcers}"
            ))
            
    # 2. Length check
    min_length = policy.get("min_length", 8)
    if min_length < 6:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Weak Voucher Code Length",
            description=f"The configured minimum voucher length is '{min_length}', which is extremely easy to guess or brute-force.",
            remediation="Increase the minimum voucher code length to at least 8 alphanumeric characters to improve entropy.",
            evidence=f"Configured min_length: {min_length}"
        ))
    elif min_length < 8:
        risks.append(RiskItem(
            severity="MEDIUM",
            category="VOUCHER",
            title="Suboptimal Voucher Code Length",
            description=f"The minimum voucher length is set to '{min_length}'. While stronger than 6, 8 characters is the modern secure baseline.",
            remediation="Increase voucher card generation length to 8 characters or more.",
            evidence=f"Configured min_length: {min_length}"
        ))
        
    # 3. Lockout policies
    rate_limit_required = policy.get("rate_limit_required", True)
    if not rate_limit_required:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="No Login Form Rate Limiting Enforced",
            description="The captive portal configuration does not require rate-limiting on the card authentication login form.",
            remediation="Configure web server rate limiting (e.g., limit_req in Nginx) or hotspot login rate-limiting to prevent automated card guessers.",
            evidence="rate_limit_required: False"
        ))
        
    max_failed = policy.get("max_failed_attempts_before_lock", 5)
    if max_failed > 10:
        risks.append(RiskItem(
            severity="MEDIUM",
            category="VOUCHER",
            title="High Failed Attempts Limit Allowed",
            description=f"Clients can fail up to '{max_failed}' login attempts before being locked out. This is a very high threshold.",
            remediation="Lower the failed login attempts threshold to between 3 and 5 attempts.",
            evidence=f"max_failed_attempts_before_lock: {max_failed}"
        ))
        
    # 4. Require expiry / single-use checks
    require_expiry = policy.get("require_expiry", True)
    if not require_expiry:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Voucher Expiration Policy Disabled",
            description="Vouchers do not require an expiration date. This allows unused codes to remain active indefinitely, increasing long-term guessing vulnerability.",
            remediation="Enforce an automatic expiration date (e.g., 30 days from creation) on all generated voucher codes.",
            evidence="require_expiry: False"
        ))
        
    require_single_use = policy.get("require_single_use", True)
    if not require_single_use:
        risks.append(RiskItem(
            severity="HIGH",
            category="VOUCHER",
            title="Voucher Multi-Use Permitted",
            description="Vouchers are not restricted to a single concurrent device. Attackers sharing or cloning codes can bypass network control.",
            remediation="Configure the hotspot to strictly tie a voucher code to the first MAC address that activates it.",
            evidence="require_single_use: False"
        ))
        
    return risks
