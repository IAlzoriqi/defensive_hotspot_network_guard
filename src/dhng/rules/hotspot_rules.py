from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem

def evaluate_hotspot_rules(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    risks = []
    
    audit = snapshot.hotspot_audit
    if not audit:
        return risks
        
    # 1. Admin panel exposed without HTTPS (CRITICAL)
    if audit.admin_panel_exposed:
        non_https_admins = [url for url in audit.exposed_admin_urls if not url.lower().startswith("https://")]
        if non_https_admins:
            risks.append(RiskItem(
                severity="CRITICAL",
                category="HOTSPOT",
                title="Router Administrative Panel Exposed over HTTP",
                description=f"Router admin login panel(s) are accessible over unencrypted HTTP: {non_https_admins}.",
                remediation="Configure router administration to use HTTPS only and disable HTTP-based remote management. Restrict administration to a specific VLAN.",
                evidence=f"Exposed HTTP Admin URLs: {non_https_admins}"
            ))
        else:
            risks.append(RiskItem(
                severity="HIGH",
                category="HOTSPOT",
                title="Router Administrative Panel Exposed on Hotspot VLAN",
                description=f"Router administration pages are reachable from the client Hotspot subnet: {audit.exposed_admin_urls}.",
                remediation="Apply firewall filter rules to block Hotspot clients from reaching the router's management IP address on administration ports.",
                evidence=f"Exposed Admin URLs: {audit.exposed_admin_urls}"
            ))
            
    # 2. Captive Portal URL uses HTTP (MEDIUM)
    if audit.captive_portal_url and not audit.https_available:
        risks.append(RiskItem(
            severity="MEDIUM",
            category="HOTSPOT",
            title="Captive Portal Login Uses Unencrypted HTTP",
            description=f"The hotspot landing page '{audit.captive_portal_url}' uses HTTP instead of HTTPS. This leaves client credentials (and voucher codes) vulnerable to sniffing.",
            remediation="Install an SSL/TLS certificate (e.g. Let's Encrypt) on the captive portal server and enforce HTTPS login redirection.",
            evidence="Captive portal protocol: HTTP (unsecured)"
        ))
        
    # 3. DNS/Gateway inconsistencies (CRITICAL)
    if not audit.dns_consistent:
        risks.append(RiskItem(
            severity="CRITICAL",
            category="HOTSPOT",
            title="Inconsistent DNS Resolution in Hotspot Configuration",
            description="The DNS servers used by the hotspot do not match the authorized DNS servers list. Clients may be directed to malicious DNS servers.",
            remediation="Audit DHCP and DNS settings on the gateway. Force client DNS to use authorized resolvers and block outbound DNS (port 53) to external IPs.",
            evidence=f"Hotspot DNS check failed validation."
        ))
        
    if not audit.gateway_consistent:
        risks.append(RiskItem(
            severity="CRITICAL",
            category="HOTSPOT",
            title="Inconsistent Hotspot Gateway IP Detected",
            description="The gateway IP address configured on the hotspot doesn't match the authorized gateways list, indicating potential redirection.",
            remediation="Verify static IP configs or DHCP pool parameters on the hotspot controller. Ensure no malicious DHCP server is active.",
            evidence=f"Gateway validation failed."
        ))
        
    return risks
