import urllib.request
import socket
from typing import Dict, Any, List
from dhng.models import HotspotAuditResult, VoucherAuditMetric
from dhng.utils import get_current_timestamp, is_valid_ip
from dhng.collectors.logs import parse_failed_voucher_attempts

def check_url_https(url: str) -> bool:
    return url.lower().startswith("https://")

def check_admin_exposure(urls: List[str]) -> List[str]:
    """Safely checks if admin login panels are accessible on the network."""
    exposed = []
    for url in urls:
        try:
            # Low-intensity safe GET request with tiny timeout
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=1.0) as response:
                if response.status == 200:
                    exposed.append(url)
        except Exception:
            pass
    return exposed

def audit_hotspot_settings(config: Dict[str, Any], dns_servers: List[str], gateway: str) -> HotspotAuditResult:
    hotspot_cfg = config.get("hotspot", {})
    captive_url = hotspot_cfg.get("captive_portal_url", "")
    admin_urls = hotspot_cfg.get("admin_urls", [])
    
    # 1. Check HTTPS availability for Captive Portal
    https_avail = check_url_https(captive_url)
    
    # 2. Check Admin panels exposure
    exposed_admins = check_admin_exposure(admin_urls)
    admin_exposed = len(exposed_admins) > 0
    
    # 3. Check DNS consistency against allowlist
    dns_allowlist = config.get("dns_allowlist", [])
    dns_consistent = all(dns in dns_allowlist for dns in dns_servers)
    
    # 4. Check Gateway consistency against allowlist
    gateway_allowlist = config.get("gateway_allowlist", [])
    gateway_consistent = gateway in gateway_allowlist if gateway else True
    
    # 5. Voucher Policy documented review (checking if rate limiting is enabled)
    policy_cfg = hotspot_cfg.get("voucher_policy", {})
    rate_limit_doc = policy_cfg.get("rate_limit_required", False)
    
    # 6. Failed voucher attempts from logs
    log_paths = hotspot_cfg.get("log_paths", [])
    voucher_metrics = parse_failed_voucher_attempts(log_paths, policy_cfg)
    
    return HotspotAuditResult(
        captive_portal_url=captive_url,
        https_available=https_avail,
        admin_panel_exposed=admin_exposed,
        exposed_admin_urls=exposed_admins,
        dns_consistent=dns_consistent,
        gateway_consistent=gateway_consistent,
        rate_limit_documented=rate_limit_doc,
        voucher_metrics=voucher_metrics,
        audited_at=get_current_timestamp()
    )
