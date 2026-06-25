import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any
from dhng.models import PortScanResult, Device
from dhng.utils import get_current_timestamp

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8291: "Winbox (MikroTik)",
    8728: "MikroTik-API",
    8729: "MikroTik-API-SSL",
    3389: "RDP"
}

def scan_single_port(host: str, port: int, timeout: float = 1.0) -> PortScanResult:
    """Tries a safe socket connect to the specified port."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        
        state = "open" if result == 0 else "closed"
        return PortScanResult(
            host=host,
            port=port,
            state=state,
            service=COMMON_SERVICES.get(port, "unknown") if state == "open" else None,
            scanned_at=get_current_timestamp()
        )
    except Exception:
        return PortScanResult(
            host=host,
            port=port,
            state="closed",
            scanned_at=get_current_timestamp()
        )

def scan_ports_for_devices(devices: List[Device], config: Dict[str, Any]) -> List[PortScanResult]:
    scan_results = []
    
    # Get port list from config
    sensitive_ports = config.get("sensitive_ports", list(COMMON_SERVICES.keys()))
    custom_ports = config.get("allowed_custom_ports", [])
    ports_to_scan = list(set(sensitive_ports + custom_ports))
    
    scan_cfg = config.get("scan", {})
    timeout = scan_cfg.get("timeout_seconds", 1.0)
    concurrency = scan_cfg.get("concurrency", 32)
    
    print(f"[*] Port scan initiated for {len(devices)} hosts across {len(ports_to_scan)} sensitive ports (concurrency={concurrency})")
    
    def scan_task(ip: str, port: int) -> PortScanResult:
        # Subtle delay to prevent flooding
        time.sleep(0.02)
        return scan_single_port(ip, port, timeout)

    tasks = []
    for dev in devices:
        for port in ports_to_scan:
            tasks.append((dev.ip, port))
            
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(scan_task, ip, port): (ip, port) for ip, port in tasks}
        
        for fut in as_completed(futures):
            res = fut.result()
            if res.state == "open":
                scan_results.append(res)
                # Map open ports directly to device object if matches
                for d in devices:
                    if d.ip == res.host:
                        if res.port not in d.open_ports:
                            d.open_ports.append(res.port)
                print(f"[+] Found open port on {res.host}: Port {res.port} ({res.service})")
                
    return scan_results
