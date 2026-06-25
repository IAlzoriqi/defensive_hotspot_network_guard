from typing import Dict, Any, List, Optional
from dhng.models import NetworkSnapshot, Device

def compute_snapshot_diff(current: NetworkSnapshot, baseline: Optional[NetworkSnapshot]) -> Dict[str, Any]:
    if not baseline:
        return {
            "has_changes": False,
            "message": "No baseline snapshot found to compare against."
        }
        
    diffs = {
        "new_devices": [],
        "removed_devices": [],
        "new_open_ports": [],  # list of dicts: {"ip": x, "port": y, "service": z}
        "dns_changed": False,
        "old_dns": baseline.dns_servers,
        "new_dns": current.dns_servers,
        "gateway_changed": False,
        "old_gateway": baseline.gateway,
        "new_gateway": current.gateway,
        "has_changes": False
    }
    
    # 1. Device changes
    current_devs = {d.ip: d for d in current.devices}
    baseline_devs = {d.ip: d for d in baseline.devices}
    
    # New devices
    for ip, dev in current_devs.items():
        if ip not in baseline_devs:
            diffs["new_devices"].append(dev.model_dump())
            diffs["has_changes"] = True
            
    # Removed devices
    for ip, dev in baseline_devs.items():
        if ip not in current_devs:
            diffs["removed_devices"].append(dev.model_dump())
            diffs["has_changes"] = True
            
    # 2. Open ports changes
    for ip, dev in current_devs.items():
        if ip in baseline_devs:
            old_ports = set(baseline_devs[ip].open_ports)
            new_ports = set(dev.open_ports)
            added_ports = new_ports - old_ports
            if added_ports:
                for port in added_ports:
                    diffs["new_open_ports"].append({
                        "ip": ip,
                        "port": port,
                        "hostname": dev.hostname
                    })
                    diffs["has_changes"] = True
                    
    # 3. DNS changes
    if set(current.dns_servers) != set(baseline.dns_servers):
        diffs["dns_changed"] = True
        diffs["has_changes"] = True
        
    # 4. Gateway changes
    if current.gateway != baseline.gateway:
        diffs["gateway_changed"] = True
        diffs["has_changes"] = True
        
    return diffs
