from pydantic import BaseModel, Field
from typing import List, Dict, Optional, Any

class InterfaceInfo(BaseModel):
    name: str
    ip: Optional[str] = None
    mac: Optional[str] = None
    netmask: Optional[str] = None
    status: str

class RouteInfo(BaseModel):
    destination: str
    gateway: str
    interface: str
    flags: Optional[str] = None

class ArpEntry(BaseModel):
    ip: str
    mac: str
    interface: str
    type: str = "dynamic"

class WifiInfo(BaseModel):
    ssid: Optional[str] = None
    bssid: Optional[str] = None
    channel: Optional[int] = None
    signal: Optional[str] = None
    security: Optional[str] = None

class Device(BaseModel):
    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    label: Optional[str] = None
    role: Optional[str] = None
    discovered_at: str
    open_ports: List[int] = Field(default_factory=list)

class PortScanResult(BaseModel):
    host: str
    port: int
    state: str  # "open" or "closed"
    service: Optional[str] = None
    scanned_at: str

class VoucherAuditMetric(BaseModel):
    total_failed_attempts: int = 0
    unique_failed_sources: List[str] = Field(default_factory=list)
    potential_brute_forcers: List[str] = Field(default_factory=list)

class HotspotAuditResult(BaseModel):
    captive_portal_url: str
    https_available: bool
    admin_panel_exposed: bool
    exposed_admin_urls: List[str] = Field(default_factory=list)
    dns_consistent: bool
    gateway_consistent: bool
    rate_limit_documented: bool
    voucher_metrics: VoucherAuditMetric
    audited_at: str

class RiskItem(BaseModel):
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    category: str  # "NETWORK", "PORT", "HOTSPOT", "VOUCHER"
    title: str
    description: str
    remediation: str
    evidence: str

class NetworkSnapshot(BaseModel):
    timestamp: str
    profile: str
    interfaces: List[InterfaceInfo] = Field(default_factory=list)
    routes: List[RouteInfo] = Field(default_factory=list)
    dns_servers: List[str] = Field(default_factory=list)
    gateway: Optional[str] = None
    arp_table: List[ArpEntry] = Field(default_factory=list)
    wifi_connections: List[WifiInfo] = Field(default_factory=list)
    local_listeners: List[Dict[str, Any]] = Field(default_factory=list)
    devices: List[Device] = Field(default_factory=list)
    port_scans: List[PortScanResult] = Field(default_factory=list)
    hotspot_audit: Optional[HotspotAuditResult] = None
    risks: List[RiskItem] = Field(default_factory=list)
