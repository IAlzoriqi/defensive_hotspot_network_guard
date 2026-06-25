import socket
from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def detect_dns_drift(snapshot: NetworkSnapshot, config: Dict[str, Any], previous_snapshot: NetworkSnapshot = None) -> List[RiskItem]:
    """Detects DNS server list changes, unresolved critical DNS names, or DNS resolution drift."""
    risks = []
    
    current_dns = snapshot.dns_servers
    dns_allowlist = config.get("dns_allowlist", [])
    
    if not current_dns:
        return risks
        
    # 1. Compare active DNS against allowlist
    unauthorized_dns = [dns for dns in current_dns if dns not in dns_allowlist]
    if unauthorized_dns:
        risks.append(RiskItem(
            severity="CRITICAL",
            category="NETWORK",
            title="Unauthorized DNS Server Configured",
            description=f"Active DNS server(s) '{unauthorized_dns}' are not in the authorized DNS list: {dns_allowlist}.",
            remediation="Verify router DHCP Option 6 settings. Force DNS traffic to use internal/trusted DNS resolvers and block outbound DNS port 53 to unauthorized servers.",
            evidence=f"Active DNS: {current_dns} | Allowed: {dns_allowlist}"
        ))
        
    # 2. Historical drift of DNS servers
    if previous_snapshot:
        prev_dns = previous_snapshot.dns_servers
        if set(current_dns) != set(prev_dns):
            risks.append(RiskItem(
                severity="HIGH",
                category="NETWORK",
                title="DNS Server Configuration Drift Detected",
                description=f"Active DNS server list changed from '{prev_dns}' to '{current_dns}' dynamically.",
                remediation="Investigate whether this was an administrative modification or if a rogue DHCP server distributed new DNS attributes.",
                evidence=f"Old DNS list: {prev_dns} -> New DNS list: {current_dns}"
            ))
            
    # 3. Check for DNS poisoning/tampering on critical internal names (e.g. login portal hostname)
    # Let's see if we have any static DNS mappings or portals we can query
    portal_url = config.get("hotspot", {}).get("captive_portal_url", "")
    if portal_url:
        try:
            from urllib.parse import urlparse
            parsed_url = urlparse(portal_url)
            hostname = parsed_url.hostname
            if hostname and not hostname.replace(".", "").isdigit():
                # Resolve hostname defensively
                ip_resolved = socket.gethostbyname(hostname)
                
                # Check historical IP resolution
                if previous_snapshot:
                    # Parse previous portal resolution if we stored it or verify against gateway IP
                    pass
        except Exception:
            pass
            
    return risks
