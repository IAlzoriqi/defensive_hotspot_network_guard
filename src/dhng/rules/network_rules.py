from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem, Device

def evaluate_network_rules(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    risks = []
    
    # 1. Gateway Change Rule
    gateway = snapshot.gateway
    gateway_allowlist = config.get("gateway_allowlist", [])
    if gateway and gateway_allowlist and (gateway not in gateway_allowlist):
        risks.append(RiskItem(
            severity="CRITICAL",
            category="NETWORK",
            title="Unauthorized Default Gateway Detected",
            description=f"The active default gateway has been set to '{gateway}', which is NOT in the authorized gateway allowlist.",
            remediation="Check if a rogue router or ARP spoofing attacker is advertising itself as the gateway. Reconfigure default route to the authorized gateway.",
            evidence=f"Active Gateway: {gateway} | Authorized List: {gateway_allowlist}"
        ))
        
    # 2. DNS Server Change Rule
    dns_servers = snapshot.dns_servers
    dns_allowlist = config.get("dns_allowlist", [])
    if dns_servers and dns_allowlist:
        unauthorized_dns = [dns for dns in dns_servers if dns not in dns_allowlist]
        if unauthorized_dns:
            risks.append(RiskItem(
                severity="CRITICAL",
                category="NETWORK",
                title="Unauthorized DNS Server Detected",
                description=f"Active DNS server(s) '{unauthorized_dns}' are NOT in the authorized DNS allowlist. This could lead to DNS spoofing/redirection.",
                remediation="Ensure correct DNS servers are pushed via DHCP. Audit your router's DNS settings and verify no client-side override.",
                evidence=f"Unauthorized DNS: {unauthorized_dns} | DNS Allowlist: {dns_allowlist}"
            ))
            
    # 3. ARP Duplicate MAC / ARP Poisoning Rule
    arp_table = snapshot.arp_table
    mac_to_ips = {}
    for entry in arp_table:
        if entry.mac and entry.mac != "00:00:00:00:00:00" and entry.mac != "ff:ff:ff:ff:ff:ff":
            mac_to_ips.setdefault(entry.mac, []).append(entry.ip)
            
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            risks.append(RiskItem(
                severity="HIGH",
                category="NETWORK",
                title="Potential ARP Spoofing (MITM) Detected",
                description=f"Multiple IP addresses '{ips}' are mapped to the same MAC address '{mac}'. This is a strong indicator of an ARP poisoning attack.",
                remediation="Enable IP-ARP binding / DHCP Snooping on your switches/routers. Isolate the offending client port immediately.",
                evidence=f"MAC {mac} maps to multiple IPs: {ips}"
            ))
            
    return risks
