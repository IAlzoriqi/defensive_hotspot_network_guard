from typing import Dict, Any
from dhng.adapters.base import BaseAdapter # wait, base was defined inside generic.py or base.py? 
# Ah, in our generic.py we defined BaseAdapter! Let's check. Yes: "class BaseAdapter: ..."
# So let's import it from generic.py or we can export it here.
from dhng.adapters.generic import BaseAdapter, GenericAdapter
from dhng.adapters.mikrotik import MikroTikAdapter
from dhng.adapters.unifi import UniFiAdapter
from dhng.adapters.omada import OmadaAdapter
from dhng.adapters.pfsense import PfSenseAdapter

def get_adapter(config: Dict[str, Any]) -> BaseAdapter:
    """Factory to retrieve correct router adapter based on configured vendor name."""
    vendor = config.get("hotspot", {}).get("vendor", "Generic").lower()
    
    if "mikrotik" in vendor:
        return MikroTikAdapter(config)
    elif "unifi" in vendor:
        return UniFiAdapter(config)
    elif "omada" in vendor:
        return OmadaAdapter(config)
    elif "pfsense" in vendor or "opsense" in vendor:
        return PfSenseAdapter(config)
    else:
        return GenericAdapter(config)
