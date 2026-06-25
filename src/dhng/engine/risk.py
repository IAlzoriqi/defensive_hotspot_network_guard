from typing import Dict, Any, List
from dhng.models import NetworkSnapshot, RiskItem

# Core rules
from dhng.rules.network_rules import evaluate_network_rules
from dhng.rules.port_rules import evaluate_port_rules
from dhng.rules.hotspot_rules import evaluate_hotspot_rules
from dhng.rules.voucher_policy_rules import evaluate_voucher_rules

# Advanced engines
from dhng.engine.rogue_dhcp_detector import detect_rogue_dhcp
from dhng.engine.gateway_drift_detector import detect_gateway_drift
from dhng.engine.dns_drift_detector import detect_dns_drift
from dhng.engine.client_isolation_checker import check_client_isolation
from dhng.engine.hotspot_log_analyzer import analyze_hotspot_logs
from dhng.engine.voucher_policy_auditor import audit_voucher_policy
from dhng.engine.admin_surface_auditor import audit_admin_surface
from dhng.engine.alert_manager import dispatch_alerts
from dhng.engine.asset_inventory_manager import sync_snapshot_to_inventory, audit_unauthorized_assets
from dhng.adapters import get_adapter

def analyze_snapshot_risks(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    profile_level = config.get("audit_profile", "forensic").lower()
    print(f"[*] Running defensive audit rules engine with level: {profile_level}...")
    
    risks = []
    
    # 1. Synchronize newly discovered devices to asset inventory baseline database
    sync_snapshot_to_inventory(snapshot, config)
    
    # LEVEL: safe_passive (Minimalist passive file-read checks)
    if profile_level in ["safe_passive", "safe_active", "admin_audit", "forensic"]:
        # Run baseline network structure and config verification rules
        risks.extend(evaluate_network_rules(snapshot, config))
        
        # Verify if any active default gateway drift occurred
        risks.extend(detect_gateway_drift(snapshot, config))
        
        # Verify if active DNS resolver list drifted from allowlist
        risks.extend(detect_dns_drift(snapshot, config))
        
        # Audit voucher expiration, rate-limiting configurations
        risks.extend(audit_voucher_policy(snapshot, config))

    # LEVEL: safe_active (Passive + safe socket and connectivity checks)
    if profile_level in ["safe_active", "admin_audit", "forensic"]:
        # Run port auditing rules
        risks.extend(evaluate_port_rules(snapshot, config))
        
        # Check guest station client isolation
        risks.extend(check_client_isolation(snapshot, config))
        
        # Evaluate standard captive portal HTTPS & page exposures
        risks.extend(evaluate_hotspot_rules(snapshot, config))

    # LEVEL: admin_audit (Active + secure querying of Router API credentials)
    if profile_level in ["admin_audit", "forensic"]:
        # Retrieve router metrics via adapter
        try:
            adapter = get_adapter(config)
            
            # Audit Router administrative surface exposures
            risks.extend(audit_admin_surface(snapshot, config))
            
            # Detect rogue dhcp on leased hosts
            risks.extend(detect_rogue_dhcp(snapshot, config))
            
            # Audit rogue/pending assets from SQLite
            risks.extend(audit_unauthorized_assets(snapshot, config))
        except Exception as e:
            print(f"[-] Error loading router API adapter: {e}")

    # LEVEL: forensic (Deep analysis of failure authentication logs & patterns)
    if profile_level in ["forensic"]:
        try:
            adapter = get_adapter(config)
            failed_logs = adapter.get_failed_login_logs()
            
            # Run deep pattern analytics on logs (consecutive attempts, voucher sharing)
            risks.extend(analyze_hotspot_logs(snapshot, config, failed_logs))
        except Exception as e:
            print(f"[-] Forensic log parser error: {e}")

    # Deduplicate risks based on category, title, and evidence
    unique_risks = []
    seen = set()
    for r in risks:
        key = (r.category, r.title, r.evidence)
        if key not in seen:
            seen.add(key)
            unique_risks.append(r)
            
    snapshot.risks = unique_risks
    print(f"[+] Audit engine complete. Discovered {len(unique_risks)} defensive risks.")
    
    # Dispatch Alerts through Webhook, Slack, or Telegram with cooldown limits
    dispatch_alerts(snapshot, config)
    
    return unique_risks
