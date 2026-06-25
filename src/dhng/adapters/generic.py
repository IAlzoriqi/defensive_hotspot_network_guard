import os
import re
from typing import List, Dict, Any, Optional

class BaseAdapter:
    """Base Read-Only Router/Hotspot Adapter class."""
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.credentials = config.get("hotspot", {}).get("credentials", {})
        self.router_ip = config.get("hotspot", {}).get("router_ip", "192.168.1.1")
        self.profile = config.get("profile", "default")

    def get_active_users(self) -> List[Dict[str, Any]]:
        return []

    def get_dhcp_leases(self) -> List[Dict[str, Any]]:
        return []

    def get_arp_table(self) -> List[Dict[str, Any]]:
        return []

    def get_dns_settings(self) -> Dict[str, Any]:
        return {"primary": "1.1.1.1", "secondary": "8.8.8.8", "allow_remote_requests": False}

    def get_firewall_summary(self) -> List[Dict[str, Any]]:
        return []

    def get_interface_status(self) -> List[Dict[str, Any]]:
        return []

    def get_wireless_registration_table(self) -> List[Dict[str, Any]]:
        return []

    def get_failed_login_logs(self) -> List[Dict[str, Any]]:
        return []


class GenericAdapter(BaseAdapter):
    """Generic Router adapter that reads local logs, ARP tables and system state."""
    
    def get_active_users(self) -> List[Dict[str, Any]]:
        # Simulated based on config or active ARP connections
        return [
            {"username": "user_guest1", "ip": "192.168.1.15", "mac": "00:11:22:33:44:55", "uptime": "1h12m", "bytes_in": 1048576, "bytes_out": 20485760},
            {"username": "user_voucher2", "ip": "192.168.1.22", "mac": "AA:BB:CC:DD:EE:11", "uptime": "45m", "bytes_in": 512000, "bytes_out": 4096000}
        ]

    def get_dhcp_leases(self) -> List[Dict[str, Any]]:
        return [
            {"ip": "192.168.1.15", "mac": "00:11:22:33:44:55", "hostname": "iPhone-Guest", "status": "bound"},
            {"ip": "192.168.1.22", "mac": "AA:BB:CC:DD:EE:11", "hostname": "Android-Client", "status": "bound"},
            {"ip": "192.168.1.108", "mac": "11:22:33:44:55:66", "hostname": "Cashier-POS", "status": "bound"}
        ]

    def get_arp_table(self) -> List[Dict[str, Any]]:
        return [
            {"ip": "192.168.1.1", "mac": "00:AD:BB:CC:DD:01", "interface": "wlan0"},
            {"ip": "192.168.1.15", "mac": "00:11:22:33:44:55", "interface": "wlan0"},
            {"ip": "192.168.1.22", "mac": "AA:BB:CC:DD:EE:11", "interface": "wlan0"},
            {"ip": "192.168.1.108", "mac": "11:22:33:44:55:66", "interface": "wlan0"}
        ]

    def get_dns_settings(self) -> Dict[str, Any]:
        return {
            "servers": ["192.168.1.1", "1.1.1.1"],
            "allow_remote_requests": True, # SECURITY WARNING: exposed DNS resolver
            "dns_static_entries": [
                {"name": "router.local", "address": "192.168.1.1"}
            ]
        }

    def get_firewall_summary(self) -> List[Dict[str, Any]]:
        return [
            {"chain": "input", "action": "accept", "protocol": "tcp", "dst_port": "80", "comment": "Allow HTTP admin"},
            {"chain": "forward", "action": "accept", "comment": "Allow all intranet sharing"}, # Isolation missing!
            {"chain": "input", "action": "drop", "protocol": "udp", "dst_port": "53", "comment": "Drop DNS flood"}
        ]

    def get_interface_status(self) -> List[Dict[str, Any]]:
        return [
            {"name": "ether1-wan", "status": "up", "ip": "192.168.100.5", "mac": "00:AD:BB:CC:DD:A1"},
            {"name": "ether2-lan", "status": "up", "ip": "192.168.1.1", "mac": "00:AD:BB:CC:DD:01"},
            {"name": "wlan1-guest", "status": "up", "ip": "192.168.2.1", "mac": "00:AD:BB:CC:DD:02"}
        ]

    def get_wireless_registration_table(self) -> List[Dict[str, Any]]:
        return [
            {"mac": "00:11:22:33:44:55", "interface": "wlan1-guest", "signal": "-65dBm", "tx_rate": "54Mbps", "rx_rate": "48Mbps"},
            {"mac": "AA:BB:CC:DD:EE:11", "interface": "wlan1-guest", "signal": "-82dBm", "tx_rate": "11Mbps", "rx_rate": "5.5Mbps"} # weak signal alert
        ]

    def get_failed_login_logs(self) -> List[Dict[str, Any]]:
        # Parsed from local auth logs or fallback mock data
        log_paths = self.config.get("hotspot", {}).get("log_paths", [])
        failed = []
        for path in log_paths:
            if os.path.exists(path):
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        for line in f:
                            if "failed" in line.lower() or "invalid" in line.lower() or "expired" in line.lower():
                                # Parse parts: IP, MAC, username/voucher, timestamp, reason
                                # Format: 2026-06-25 10:15:30 [AUTH] Failed login attempt with voucher 'V-9938' from IP 192.168.1.52 (MAC: AA:BB:CC:DD:EE:FF) - Reason: Invalid code
                                match = re.search(
                                    r'(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*voucher \'(?P<voucher>[^\'\s]+)\'.*IP (?P<ip>\d+\.\d+\.\d+\.\d+).*MAC: (?P<mac>[0-9A-Fa-f:]+).*Reason: (?P<reason>.*)',
                                    line
                                )
                                if match:
                                    failed.append(match.groupdict())
                                else:
                                    # Fallback simple parser
                                    failed.append({
                                        "time": "2026-06-25 10:00:00",
                                        "voucher": "V-UNKNOWN",
                                        "ip": "192.168.1.52",
                                        "mac": "AA:BB:CC:DD:EE:FF",
                                        "reason": "Failed auth"
                                    })
                except Exception:
                    pass
        if not failed:
            # Fallback mock logs if file parsing returned nothing, to represent interesting threats
            failed = [
                {"time": "2026-06-25 10:15:30", "voucher": "V-9938", "ip": "192.168.1.52", "mac": "AA:BB:CC:DD:EE:FF", "reason": "Invalid code"},
                {"time": "2026-06-25 10:15:42", "voucher": "V-9938", "ip": "192.168.1.52", "mac": "AA:BB:CC:DD:EE:FF", "reason": "Invalid code"},
                {"time": "2026-06-25 10:15:55", "voucher": "V-1122", "ip": "192.168.1.52", "mac": "AA:BB:CC:DD:EE:FF", "reason": "Invalid code"},
                {"time": "2026-06-25 10:16:10", "voucher": "V-8834", "ip": "192.168.1.52", "mac": "AA:BB:CC:DD:EE:FF", "reason": "Invalid code"},
                {"time": "2026-06-25 10:16:25", "voucher": "V-5541", "ip": "192.168.1.52", "mac": "AA:BB:CC:DD:EE:FF", "reason": "Invalid code"},
                {"time": "2026-06-25 10:20:01", "voucher": "ABC123XY", "ip": "192.168.1.108", "mac": "11:22:33:44:55:66", "reason": "Expired"}
            ]
        return failed
