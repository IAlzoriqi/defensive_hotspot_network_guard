from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem, Device, PortScanResult

def evaluate_port_rules(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    risks = []
    
    known_hosts = config.get("known_hosts", [])
    known_hosts_dict = {item["ip"]: item for item in known_hosts}
    
    gateway = snapshot.gateway
    
    for scan in snapshot.port_scans:
        if scan.state != "open":
            continue
            
        ip = scan.host
        port = scan.port
        service_name = scan.service or f"Port {port}"
        
        is_known = ip in known_hosts_dict
        host_info = known_hosts_dict.get(ip, {})
        expected_ports = host_info.get("expected_open_ports", [])
        
        # 1. Telnet open (CRITICAL)
        if port == 23:
            severity = "CRITICAL"
            risks.append(RiskItem(
                severity=severity,
                category="PORT",
                title="Insecure Telnet Protocol Exposed",
                description=f"Port 23 (Telnet) is open on '{ip}'. Telnet transmits credentials in plain text, making them vulnerable to packet sniffing.",
                remediation=f"Disable the Telnet service on '{ip}' and use encrypted SSH (Port 22) for remote management instead.",
                evidence=f"Host: {ip} | Port: {port} (Telnet) is OPEN"
            ))
            
        # 2. Redis/MySQL/PostgreSQL exposed (CRITICAL)
        elif port in [6379, 3306, 5432]:
            if port not in expected_ports:
                risks.append(RiskItem(
                    severity="CRITICAL",
                    category="PORT",
                    title="Database Service Publicly Exposed",
                    description=f"Database/cache service ({service_name}) is exposed on '{ip}'. This allows unauthorized network clients to attempt connection or exploitation.",
                    remediation=f"Configure '{ip}' database to bind strictly to localhost (127.0.0.1) or block external access via router/local firewall.",
                    evidence=f"Host: {ip} | Database Port: {port} is OPEN"
                ))
                
        # 3. SSH/RDP/SMB open on unexpected hosts (HIGH)
        elif port in [22, 3389, 445]:
            if not is_known or (port not in expected_ports):
                risks.append(RiskItem(
                    severity="HIGH",
                    category="PORT",
                    title="Remote Access Protocol Publicly Exposed",
                    description=f"Remote access service ({service_name}) is open on unexpected device '{ip}'. This increases attack surface for brute-force attacks.",
                    remediation=f"Restrict access to remote management ports using firewall rules, or disable the services if not actively needed.",
                    evidence=f"Host: {ip} | Port: {port} ({service_name}) is OPEN on unexpected/unknown host"
                ))
                
    return risks
