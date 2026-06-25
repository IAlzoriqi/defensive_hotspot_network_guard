import os
import json
from typing import Dict, Any
from dhng.models import NetworkSnapshot

def generate_json_report(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> str:
    output_dir = config.get("reports", {}).get("output_dir", "./reports")
    os.makedirs(output_dir, exist_ok=True)
    
    filename = f"dhng_report_{snapshot.timestamp.replace(':', '-')}.json"
    filepath = os.path.join(output_dir, filename)
    
    report_data = {
        "timestamp": snapshot.timestamp,
        "profile": snapshot.profile,
        "security_score": max(0, 100 - len(snapshot.risks) * 15), # basic score
        "summary": {
            "total_devices": len(snapshot.devices),
            "total_risks_found": len(snapshot.risks),
            "risks_by_severity": {
                "CRITICAL": len([r for r in snapshot.risks if r.severity == "CRITICAL"]),
                "HIGH": len([r for r in snapshot.risks if r.severity == "HIGH"]),
                "MEDIUM": len([r for r in snapshot.risks if r.severity == "MEDIUM"]),
                "LOW": len([r for r in snapshot.risks if r.severity == "LOW"])
            }
        },
        "devices": [d.model_dump() for d in snapshot.devices],
        "risks": [r.model_dump() for r in snapshot.risks],
        "dns_servers": snapshot.dns_servers,
        "gateway": snapshot.gateway
    }
    
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        print(f"[+] JSON Security Report saved to: {filepath}")
    except Exception as e:
        print(f"[-] Error writing JSON report: {e}")
        
    return filepath
