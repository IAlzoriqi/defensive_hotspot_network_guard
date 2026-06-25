import subprocess
import platform
import datetime
import socket

def get_current_timestamp() -> str:
    return datetime.datetime.now().isoformat()

def run_command(args: list) -> str:
    """Runs a system command safely, returning stdout, or empty string on failure."""
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5)
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return ""

def is_valid_ip(ip: str) -> bool:
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
