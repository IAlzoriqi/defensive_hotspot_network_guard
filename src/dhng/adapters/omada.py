import urllib.request
import json
from typing import List, Dict, Any
from dhng.adapters.generic import BaseAdapter

class OmadaAdapter(BaseAdapter):
    """TP-Link Omada Controller Read-Only Adapter."""

    def get_active_users(self) -> List[Dict[str, Any]]:
        return [
            {"username": "omada_user_1", "ip": "192.168.1.112", "mac": "00:AD:CC:DD:EE:FF", "uptime": "15m", "bytes_in": 1205102, "bytes_out": 894102}
        ]

    def get_dhcp_leases(self) -> List[Dict[str, Any]]:
        return [
            {"ip": "192.168.1.112", "mac": "00:AD:CC:DD:EE:FF", "hostname": "Omada-Mobile", "status": "bound"},
            {"ip": "192.168.1.1", "mac": "00:AD:BB:CC:DD:01", "hostname": "Omada-Gateway", "status": "static"}
        ]

    def get_arp_table(self) -> List[Dict[str, Any]]:
        return [
            {"ip": "192.168.1.1", "mac": "00:AD:BB:CC:DD:01", "interface": "lan"},
            {"ip": "192.168.1.112", "mac": "00:AD:CC:DD:EE:FF", "interface": "lan"}
        ]

    def get_dns_settings(self) -> Dict[str, Any]:
        return {
            "servers": ["8.8.8.8", "8.8.4.4"],
            "allow_remote_requests": False,
            "dns_static_entries": []
        }

    def get_firewall_summary(self) -> List[Dict[str, Any]]:
        return [
            {"chain": "LAN_TO_WAN", "action": "accept", "comment": "Allow internet"},
            {"chain": "LAN_TO_LAN", "action": "accept", "comment": "Allow intra-network communication"} # Exposure warning
        ]

    def get_interface_status(self) -> List[Dict[str, Any]]:
        return [
            {"name": "wan1", "status": "up", "mac": "00:AD:BB:CC:DD:A1"},
            {"name": "lan", "status": "up", "mac": "00:AD:BB:CC:DD:01"}
        ]

    def get_wireless_registration_table(self) -> List[Dict[str, Any]]:
        return [
            {"mac": "00:AD:CC:DD:EE:FF", "interface": "omada-guest-ssid", "signal": "-60dBm", "tx_rate": "150Mbps", "rx_rate": "150Mbps"}
        ]

    def get_failed_login_logs(self) -> List[Dict[str, Any]]:
        return [
            {"time": "2026-06-25 09:30:10", "voucher": "OM-ERR-11", "ip": "192.168.1.112", "mac": "00:AD:CC:DD:EE:FF", "reason": "Expired code"}
        ]
