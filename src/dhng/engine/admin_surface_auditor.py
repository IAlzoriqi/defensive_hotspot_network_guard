from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def audit_admin_surface(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    """Audits administrative panel exposure, unencrypted login forms, or public SNMP/management ports on the router/gateway."""
    risks = []
    
    # Check if we have active port scans
    # If the gateway router IP has administrative ports open to client requests, trigger alerts
    gateway = snapshot.gateway
    if not gateway:
        return risks
        
    admin_ports = [22, 23, 80, 443, 8080, 8443, 8291, 8728, 161, 162] # SSH, Telnet, HTTP, HTTPS, Winbox, API, SNMP
    
    open_admin_ports = []
    for scan in snapshot.port_scans:
        if scan.host == gateway and scan.state == "open" and scan.port in admin_ports:
            open_admin_ports.append(scan.port)
            
    if open_admin_ports:
        # Check if telnet is open (CRITICAL)
        if 23 in open_admin_ports:
            risks.append(RiskItem(
                severity="CRITICAL",
                category="HOTSPOT",
                title="Unencrypted Telnet Management Exposed",
                description=f"The gateway router '{gateway}' is listening on port 23 (Telnet) on the client VLAN. Telnet transmits admin passwords in cleartext.",
                remediation="Disable the Telnet service entirely in the router configuration. Enforce SSH only.",
                evidence=f"Gateway {gateway} Telnet port 23 is OPEN"
            ))
            
        # Check if HTTP is open (HIGH)
        if 80 in open_admin_ports:
            risks.append(RiskItem(
                severity="HIGH",
                category="HOTSPOT",
                title="Router Administrative Interface Accessible over HTTP",
                description=f"The gateway Web UI is reachable over unencrypted HTTP (port 80) from hotspot client devices.",
                remediation="Disable HTTP access to the router Web UI or restrict administrative access to a dedicated Management VLAN (VLAN tagging).",
                evidence=f"Gateway {gateway} port 80 (HTTP) is OPEN to client subnet"
            ))
            
        # Check Winbox / SNMP
        if 8291 in open_admin_ports:
            risks.append(RiskItem(
                severity="HIGH",
                category="HOTSPOT",
                title="MikroTik Winbox Administration Port Exposed",
                description=f"MikroTik's proprietary Winbox administration portal (port 8291) is exposed to the guest network.",
                remediation="Add an IP firewall input rule blocking port 8291 from the hotspot bridge/VLAN interface.",
                evidence=f"Gateway {gateway} Winbox port 8291 is OPEN"
            ))
            
        if 161 in open_admin_ports or 162 in open_admin_ports:
            risks.append(RiskItem(
                severity="HIGH",
                category="HOTSPOT",
                title="Router SNMP Port Publicly Accessible",
                description=f"SNMP (port 161/162) is open on the gateway. If using default community strings like 'public', clients can download complete config maps.",
                remediation="Disable SNMP or configure firewall rules to block SNMP requests on the client bridge.",
                evidence=f"Gateway SNMP open on port: {[p for p in open_admin_ports if p in [161, 162]]}"
            ))
            
        # Generic administration exposed
        remaining_ports = [p for p in open_admin_ports if p not in [23, 80, 8291, 161, 162]]
        if remaining_ports:
            risks.append(RiskItem(
                severity="MEDIUM",
                category="HOTSPOT",
                title="Router Management Ports Reachable",
                description=f"Management interfaces on ports {remaining_ports} are exposed to client addresses on the hotspot bridge.",
                remediation="Implement strict firewall input rules on the gateway router to drop all traffic from the client subnet destined for the router's local IP on these administrative ports.",
                evidence=f"Active Gateway {gateway} open admin ports: {remaining_ports}"
            ))
            
    return risks
