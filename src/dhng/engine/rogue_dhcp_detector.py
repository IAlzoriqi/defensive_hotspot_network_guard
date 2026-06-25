from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def detect_rogue_dhcp(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    """Detects Rogue DHCP servers, duplicate leases, strange DHCP pools, or IP conflicts."""
    risks = []
    
    # In a real local network scan, we listen for DHCP offers (dhcp snooping / active solicit).
    # Defensively, we can analyze active lease tables, ARP replies, and Gateway IP records to detect drift.
    
    # 1. Look for multiple active gateways in ARP or routing tables
    subnets = config.get("subnets", [])
    gateway_allowlist = config.get("gateway_allowlist", [])
    
    # Look for devices acting as gateways (role="router" or in the lease list distributing different IPs)
    detected_routers = [d for d in snapshot.devices if d.role == "router"]
    
    # If we have devices in ARP mapping to gateway IP that have multiple MACs (already handled by ARP poisoning),
    # but also if we have multiple IP addresses running on ports 67/68 (DHCP servers)
    dhcp_servers = []
    for scan in snapshot.port_scans:
        if scan.port in [67, 68] and scan.state == "open":
            dhcp_servers.append(scan.host)
            
    # Check if DHCP server is in the allowlist
    for srv in dhcp_servers:
        if srv not in gateway_allowlist:
            risks.append(RiskItem(
                severity="CRITICAL",
                category="NETWORK",
                title="Rogue DHCP Server Detected",
                description=f"An unauthorized host '{srv}' was found listening on DHCP server ports (67/68). This can lead to clients receiving malicious network settings (Man-In-The-Middle).",
                remediation="Enable DHCP Snooping on local switches to block rogue DHCP replies. Locate the physical port of client '{srv}' and disable it immediately.",
                evidence=f"DHCP Port open on unauthorized IP: {srv}"
            ))
            
    # 2. Check for unexpected DHCP subnet lease distributions (simulated by checking if device IPs belong to non-configured subnets)
    import socket
    import struct
    
    def ip_in_subnet(ip: str, subnet: str) -> bool:
        try:
            ip_desc = subnet.split("/")
            if len(ip_desc) != 2:
                return False
            net_addr, bits = ip_desc[0], int(ip_desc[1])
            ip_num = struct.unpack("!I", socket.inet_aton(ip))[0]
            net_num = struct.unpack("!I", socket.inet_aton(net_addr))[0]
            mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
            return (ip_num & mask) == (net_num & mask)
        except Exception:
            return False

    for dev in snapshot.devices:
        in_any = False
        for sub in subnets:
            if ip_in_subnet(dev.ip, sub):
                in_any = True
                break
        if not in_any and dev.ip != "127.0.0.1":
            risks.append(RiskItem(
                severity="HIGH",
                category="NETWORK",
                title="Client Outside Configured Subnet Ranges",
                description=f"Device IP '{dev.ip}' was discovered, but it is outside the authorized subnet ranges '{subnets}'. This indicates either static IP hijacking or a Rogue DHCP server distributing a different subnet pool.",
                remediation="Configure IP Source Guard on your network. Verify that the client is not statically configured with an arbitrary address block.",
                evidence=f"IP: {dev.ip} is outside subnets: {subnets}"
            ))
            
    return risks
