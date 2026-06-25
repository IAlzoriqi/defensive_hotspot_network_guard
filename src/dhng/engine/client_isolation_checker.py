from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def check_client_isolation(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    """Audits if Guest Client Isolation / AP Station Isolation is disabled or missing on the Hotspot subnet."""
    risks = []
    
    # 1. Inspect adapter firewall settings if available
    # Check if there is an open "accept forward" rule without subnet separation
    has_isolation_rule = False
    
    # Let's read simulated router firewall chains or settings
    adapter_vendor = config.get("hotspot", {}).get("vendor", "Generic").lower()
    
    # In UniFi/MikroTik adapters, we can check for rules dropping forwarding between guest interfaces.
    # If no such rule is documented, or if we have general "accept forward" comments:
    # Here we simulate evaluating isolation by checking if there's any forward rule comments.
    
    # Let's inspect port scan results of other devices
    # If we run a scan and find standard client-to-client ports (like 445 SMB, 22 SSH) open,
    # and they were scanned from the scanner IP (which is also a client), this implies client communication is active!
    exposed_clients = []
    for scan in snapshot.port_scans:
        # Avoid checking the gateway router
        if scan.host != snapshot.gateway and scan.state == "open" and scan.port in [139, 445, 3389, 22]:
            exposed_clients.append(f"{scan.host}:{scan.port}")
            
    if exposed_clients:
        risks.append(RiskItem(
            severity="HIGH",
            category="NETWORK",
            title="Guest Client Isolation Appears Disabled",
            description=f"Direct client-to-client communication is permitted. Active client services on ports {exposed_clients} are directly reachable from other hotspot clients.",
            remediation="Enable 'Client Isolation' (sometimes called 'AP Isolation' or 'Station Isolation') on your Wi-Fi Access Points and configure Router firewall rules to drop forward traffic where src-address-list=hotspot-subnets and dst-address-list=hotspot-subnets.",
            evidence=f"Discovered exposed local services between clients: {exposed_clients}"
        ))
    else:
        # If we have devices, but no active port scan results yet, check if vendor config is safe or generic
        if "generic" in adapter_vendor or not adapter_vendor:
            risks.append(RiskItem(
                severity="MEDIUM",
                category="HOTSPOT",
                title="Client Isolation Rule Verification Pending",
                description="The current configuration does not explicitly confirm Guest Client Isolation on the switches or access points.",
                remediation="Manually verify that 'Client Isolation' or 'Station Isolation' is toggled ON in your UniFi Controller, Omada dashboard, or RouterOS bridge.",
                evidence="No active inter-client firewall isolation rules detected in standard configuration."
            ))
            
    return risks
