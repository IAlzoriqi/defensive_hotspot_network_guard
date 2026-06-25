import os
import re
from typing import List, Dict, Any
from dhng.models import VoucherAuditMetric

# Sample log lines we can write as a demo if no log file exists
DEMO_LOGS = """2026-06-25 10:15:30 [AUTH] Failed login attempt with voucher 'V-9938' from IP 192.168.1.52 (MAC: AA:BB:CC:DD:EE:FF) - Reason: Invalid code
2026-06-25 10:15:42 [AUTH] Failed login attempt with voucher 'V-9938' from IP 192.168.1.52 (MAC: AA:BB:CC:DD:EE:FF) - Reason: Invalid code
2026-06-25 10:15:55 [AUTH] Failed login attempt with voucher 'V-1122' from IP 192.168.1.52 (MAC: AA:BB:CC:DD:EE:FF) - Reason: Invalid code
2026-06-25 10:16:10 [AUTH] Failed login attempt with voucher 'V-8834' from IP 192.168.1.52 (MAC: AA:BB:CC:DD:EE:FF) - Reason: Invalid code
2026-06-25 10:16:25 [AUTH] Failed login attempt with voucher 'V-5541' from IP 192.168.1.52 (MAC: AA:BB:CC:DD:EE:FF) - Reason: Invalid code
2026-06-25 10:20:01 [AUTH] Failed login attempt with voucher 'ABC123XY' from IP 192.168.1.108 (MAC: 11:22:33:44:55:66) - Reason: Expired
"""

def parse_failed_voucher_attempts(log_paths: List[str], policy_cfg: Dict[str, Any]) -> VoucherAuditMetric:
    failed_attempts = 0
    failed_ips = []
    ip_attempts_count = {}
    
    max_failed = policy_cfg.get("max_failed_attempts_before_lock", 5)
    
    # If no files, or files don't exist, let's write a demo log if a path is specified, so that it can be parsed
    for path in log_paths:
        if not os.path.exists(path):
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(DEMO_LOGS)
                print(f"[*] Generated demo hotspot authentication log at '{path}'")
            except Exception:
                pass

    for path in log_paths:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        # Search for patterns indicating failed attempts
                        if "failed" in line.lower() or "invalid" in line.lower():
                            failed_attempts += 1
                            # Extract IP address
                            ip_match = re.search(r'IP (\d+\.\d+\.\d+\.\d+)', line)
                            if ip_match:
                                ip = ip_match.group(1)
                                failed_ips.append(ip)
                                ip_attempts_count[ip] = ip_attempts_count.get(ip, 0) + 1
            except Exception as e:
                print(f"[-] Error reading log file '{path}': {e}")
                
    potential_brute_forcers = []
    for ip, count in ip_attempts_count.items():
        if count >= max_failed:
            potential_brute_forcers.append(ip)
            
    return VoucherAuditMetric(
        total_failed_attempts=failed_attempts,
        unique_failed_sources=list(set(failed_ips)),
        potential_brute_forcers=potential_brute_forcers
    )
