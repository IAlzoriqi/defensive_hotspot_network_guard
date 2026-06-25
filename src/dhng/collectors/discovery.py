import socket
import subprocess
import platform
import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any
from dhng.models import Device
from dhng.utils import get_current_timestamp, resolve_hostname

def ping_host(ip: str, timeout: float = 1.0) -> bool:
    """Sends a single ping to a host. Safe and read-only."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout)), ip]
        
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 0.5)
        return res.returncode == 0
    except Exception:
        return False

def tcp_ping_host(ip: str, ports: List[int] = [80, 443, 22], timeout: float = 1.0) -> bool:
    """Tries connecting to typical open ports to see if host is alive."""
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            res = s.connect_ex((ip, port))
            s.close()
            if res == 0:
                return True
        except Exception:
            pass
    return False

def discover_subnet(subnet_str: str, config: Dict[str, Any]) -> List[Device]:
    discovered_devices = []
    
    scan_cfg = config.get("scan", {})
    timeout = scan_cfg.get("timeout_seconds", 1)
    concurrency = scan_cfg.get("concurrency", 32)
    max_hosts = scan_cfg.get("max_hosts_per_run", 256)
    
    # Try parsing subnet
    try:
        network = ipaddress.ip_network(subnet_str, strict=False)
        hosts = [str(ip) for ip in network.hosts()]
    except Exception as e:
        print(f"[-] Invalid subnet config '{subnet_str}': {e}")
        return []
        
    # Cap hosts count
    if len(hosts) > max_hosts:
        print(f"[*] Subnet {subnet_str} has {len(hosts)} hosts. Limiting scan to first {max_hosts} for safety.")
        hosts = hosts[:max_hosts]
        
    known_hosts_list = config.get("known_hosts", [])
    known_hosts_dict = {item["ip"]: item for item in known_hosts_list}
    
    print(f"[*] Starting discovery on subnet: {subnet_str} (concurrency: {concurrency}, rate-limited)")
    
    def check_host(ip: str) -> Optional[Device]:
        # Rate limiting delay
        time.sleep(0.01) # safe yield
        
        is_alive = ping_host(ip, timeout)
        if not is_alive:
            is_alive = tcp_ping_host(ip, timeout=timeout)
            
        if is_alive:
            # Try finding MAC address from local ARP table
            # (In Scapy we would sniff, but to be stable and standard we read /proc/net/arp or arp -an elsewhere)
            # For discovery, hostname lookup:
            hostname = resolve_hostname(ip)
            known_info = known_hosts_dict.get(ip, {})
            
            return Device(
                ip=ip,
                mac=None,  # will be filled by ARP table consolidator
                hostname=hostname if hostname else None,
                label=known_info.get("label"),
                role=known_info.get("role"),
                discovered_at=get_current_timestamp()
            )
        return None

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(check_host, ip): ip for ip in hosts}
        for fut in as_completed(futures):
            dev = fut.result()
            if dev:
                discovered_devices.append(dev)
                print(f"[+] Discovered active device: {dev.ip} ({dev.hostname or 'no-dns'})")

    return discovered_devices
