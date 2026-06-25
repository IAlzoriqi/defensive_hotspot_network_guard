import psutil
from typing import List
from dhng.models import InterfaceInfo

def collect_interfaces() -> List[InterfaceInfo]:
    interfaces = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        
        for name, addr_list in addrs.items():
            ip_addr = None
            mac_addr = None
            netmask = None
            
            for addr in addr_list:
                if addr.family == 2:  # AF_INET (IPv4)
                    ip_addr = addr.address
                    netmask = addr.netmask
                elif addr.family == 17:  # AF_PACKET (Linux MAC) or system dependent
                    mac_addr = addr.address
                elif hasattr(psutil, 'AF_LINK') and addr.family == psutil.AF_LINK: # AF_LINK (macOS/BSD MAC)
                    mac_addr = addr.address
            
            stat = stats.get(name)
            status = "up" if stat and stat.isup else "down"
            
            interfaces.append(InterfaceInfo(
                name=name,
                ip=ip_addr,
                mac=mac_addr,
                netmask=netmask,
                status=status
            ))
    except Exception as e:
        print(f"[-] Interface collection error: {e}")
    return interfaces
