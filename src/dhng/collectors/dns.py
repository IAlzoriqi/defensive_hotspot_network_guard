import os
import platform
import re
from typing import List
from dhng.utils import run_command

def collect_dns() -> List[str]:
    dns_servers = []
    system = platform.system().lower()
    
    if system in ["linux", "darwin"]:
        if os.path.exists("/etc/resolv.conf"):
            try:
                with open("/etc/resolv.conf", "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("nameserver"):
                            parts = line.split()
                            if len(parts) >= 2:
                                dns_servers.append(parts[1])
            except Exception:
                pass
    elif system == "windows":
        output = run_command(["nslookup", "localhost"]) # trigger DNS lookup
        output_config = run_command(["ipconfig", "/all"])
        if output_config:
            dns_lines = []
            capture = False
            for line in output_config.split("\n"):
                if "DNS Servers" in line:
                    capture = True
                    dns_lines.append(line)
                elif capture and line.startswith("   "):
                    dns_lines.append(line)
                elif capture and not line.startswith("   "):
                    capture = False
            for line in dns_lines:
                match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
                if match:
                    dns_servers.append(match.group(0))

    if not dns_servers:
        dns_servers = ["192.168.1.1", "1.1.1.1"]
    return list(set(dns_servers))
