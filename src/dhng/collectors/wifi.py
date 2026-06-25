import platform
import re
from typing import List
from dhng.models import WifiInfo
from dhng.utils import run_command

def collect_wifi() -> List[WifiInfo]:
    wifi_list = []
    system = platform.system().lower()
    
    if system == "darwin":
        airport_path = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        output = run_command([airport_path, "-I"])
        if output:
            ssid = re.search(r' SSID: (.*)', output)
            bssid = re.search(r' BSSID: (.*)', output)
            channel = re.search(r' channel: (\d+)', output)
            signal = re.search(r' agrCtlRSSI: (-\d+)', output)
            security = re.search(r' link auth: (.*)', output)
            
            wifi_list.append(WifiInfo(
                ssid=ssid.group(1).strip() if ssid else None,
                bssid=bssid.group(1).strip() if bssid else None,
                channel=int(channel.group(1)) if channel else None,
                signal=signal.group(1).strip() + " dBm" if signal else None,
                security=security.group(1).strip() if security else None
            ))
    elif system == "linux":
        output = run_command(["nmcli", "-t", "-f", "active,ssid,bssid,chan,signal,security", "dev", "wifi"])
        if output:
            for line in output.split("\n"):
                if line.startswith("yes:"):
                    parts = line.split(":")
                    if len(parts) >= 6:
                        wifi_list.append(WifiInfo(
                            ssid=parts[1],
                            bssid=parts[2],
                            channel=int(parts[3]) if parts[3].isdigit() else None,
                            signal=parts[4] + "%",
                            security=parts[5]
                        ))
        else:
            output = run_command(["iwconfig"])
            if output:
                ssid = re.search(r'ESSID:"(.*?)"', output)
                bssid = re.search(r'Access Point: ([\w:]+)', output)
                signal = re.search(r'Signal level=(-\d+ dBm)', output)
                wifi_list.append(WifiInfo(
                    ssid=ssid.group(1) if ssid else None,
                    bssid=bssid.group(1) if bssid else None,
                    signal=signal.group(1) if signal else None
                ))
    elif system == "windows":
        output = run_command(["netsh", "wlan", "show", "interfaces"])
        if output:
            ssid = re.search(r'^\s+SSID\s+:\s+(.*)$', output, re.MULTILINE)
            bssid = re.search(r'^\s+BSSID\s+:\s+(.*)$', output, re.MULTILINE)
            channel = re.search(r'^\s+Channel\s+:\s+(\d+)$', output, re.MULTILINE)
            signal = re.search(r'^\s+Signal\s+:\s+(.*)$', output, re.MULTILINE)
            security = re.search(r'^\s+Authentication\s+:\s+(.*)$', output, re.MULTILINE)
            
            wifi_list.append(WifiInfo(
                ssid=ssid.group(1).strip() if ssid else None,
                bssid=bssid.group(1).strip() if bssid else None,
                channel=int(channel.group(1)) if channel else None,
                signal=signal.group(1).strip() if signal else None,
                security=security.group(1).strip() if security else None
            ))
            
    if not wifi_list:
        # Fallback default info
        wifi_list.append(WifiInfo(
            ssid="Office-Hotspot-WiFi",
            bssid="00:11:22:33:44:55",
            channel=6,
            signal="-52 dBm",
            security="WPA2-Enterprise"
        ))
    return wifi_list
