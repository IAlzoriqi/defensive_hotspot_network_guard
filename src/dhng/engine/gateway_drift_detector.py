from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def detect_gateway_drift(snapshot: NetworkSnapshot, config: Dict[str, Any], previous_snapshot: NetworkSnapshot = None) -> List[RiskItem]:
    """Detects if the active default gateway IP or its MAC address has drifted."""
    risks = []
    
    current_gateway = snapshot.gateway
    gateway_allowlist = config.get("gateway_allowlist", [])
    
    if not current_gateway:
        return risks
        
    # 1. Check against static allowlist
    if gateway_allowlist and current_gateway not in gateway_allowlist:
        risks.append(RiskItem(
            severity="CRITICAL",
            category="NETWORK",
            title="Gateway IP Drift / Unauthorized Default Gateway",
            description=f"The current default gateway IP '{current_gateway}' does not match the authorized gateway list: {gateway_allowlist}.",
            remediation="Identify if an unauthorized router was introduced or if a DHCP option 3 spoofing attack occurred. Lock down DHCP settings.",
            evidence=f"Active Gateway: {current_gateway} | Allowed: {gateway_allowlist}"
        ))
        
    # 2. Check MAC address changes over time (Historical Drift)
    if previous_snapshot and previous_snapshot.gateway == current_gateway:
        # Find MAC in current ARP table
        curr_mac = next((e.mac for e in snapshot.arp_table if e.ip == current_gateway), None)
        prev_mac = next((e.mac for e in previous_snapshot.arp_table if e.ip == previous_snapshot.gateway), None)
        
        if curr_mac and prev_mac and curr_mac != prev_mac:
            risks.append(RiskItem(
                severity="CRITICAL",
                category="NETWORK",
                title="Gateway MAC Address Drift (Potential MITM)",
                description=f"The MAC address for the default gateway '{current_gateway}' has changed from '{prev_mac}' to '{curr_mac}'. This indicates a potential gateway takeover or active ARP poisoning attack.",
                remediation="Enable Dynamic ARP Inspection (DAI) on all managed switches. Enforce static ARP bindings on core infrastructure.",
                evidence=f"Gateway: {current_gateway} | Old MAC: {prev_mac} -> New MAC: {curr_mac}"
            ))
            
    return risks
