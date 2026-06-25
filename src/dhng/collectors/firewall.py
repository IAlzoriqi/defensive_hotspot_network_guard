import platform
from dhng.utils import run_command

def collect_firewall_status() -> str:
    system = platform.system().lower()
    
    if system == "linux":
        # Check ufw
        ufw = run_command(["ufw", "status"])
        if ufw:
            return f"UFW Status:\n{ufw}"
        # Check iptables
        iptables = run_command(["iptables", "-L", "-n"])
        if iptables:
            return f"iptables Status (First 10 lines):\n" + "\n".join(iptables.split("\n")[:10])
    elif system == "darwin":
        pfctl = run_command(["pfctl", "-s", "info"])
        if pfctl:
            return f"pfctl Status:\n{pfctl}"
    elif system == "windows":
        netsh = run_command(["netsh", "advfirewall", "show", "allprofiles"])
        if netsh:
            return f"Windows Firewall Status:\n{netsh}"
            
    return "No active local firewall configuration tool detected or read permissions denied."
