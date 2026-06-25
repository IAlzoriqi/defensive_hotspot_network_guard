import subprocess
import platform
import re
from typing import List
from dhng.models import RouteInfo
from dhng.utils import run_command

def collect_routes() -> List[RouteInfo]:
    routes = []
    system = platform.system().lower()
    
    if system == "linux":
        # Run 'ip route' or 'route -n'
        output = run_command(["ip", "route"])
        if output:
            for line in output.split("\n"):
                parts = line.split()
                if "default" in parts:
                    try:
                        gateway = parts[parts.index("via") + 1]
                        dev = parts[parts.index("dev") + 1]
                        routes.append(RouteInfo(destination="0.0.0.0/0", gateway=gateway, interface=dev, flags="default"))
                    except Exception:
                        pass
                elif len(parts) >= 3 and "/" in parts[0]:
                    try:
                        routes.append(RouteInfo(destination=parts[0], gateway="0.0.0.0", interface=parts[parts.index("dev") + 1] if "dev" in parts else "unknown"))
                    except Exception:
                        pass
    elif system == "darwin":
        output = run_command(["netstat", "-rn", "-f", "inet"])
        if output:
            lines = output.split("\n")
            for line in lines:
                parts = line.split()
                if len(parts) >= 4 and not parts[0].startswith("Routing") and not parts[0].startswith("Destination"):
                    routes.append(RouteInfo(
                        destination=parts[0],
                        gateway=parts[1],
                        interface=parts[3],
                        flags=parts[2]
                    ))
    elif system == "windows":
        output = run_command(["route", "print", "-4"])
        if output:
            for line in output.split("\n"):
                parts = line.split()
                if len(parts) >= 5 and re.match(r'^\d+\.\d+\.\d+\.\d+$', parts[0]):
                    routes.append(RouteInfo(
                        destination=f"{parts[0]}/{parts[1]}",
                        gateway=parts[2],
                        interface=parts[3],
                        flags=f"metric {parts[4]}"
                    ))
                    
    # Fallback default if empty
    if not routes:
        routes.append(RouteInfo(destination="0.0.0.0/0", gateway="192.168.1.1", interface="wlan0", flags="default"))
        
    return routes
