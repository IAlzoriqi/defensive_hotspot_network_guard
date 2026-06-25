import os
import sqlite3
import json
from typing import List, Dict, Any, Optional
from dhng.models import NetworkSnapshot, Device, RiskItem
from dhng.utils import get_current_timestamp

# Helper to ensure table exists in SQLite
def ensure_inventory_tables(db_path: str):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS asset_inventory (
            ip TEXT PRIMARY KEY,
            mac TEXT,
            hostname TEXT,
            label TEXT,
            role TEXT,
            status TEXT DEFAULT 'PENDING', -- APPROVED, PENDING, ROGUE
            trust_level INTEGER DEFAULT 50, -- 0 to 100
            first_seen TEXT,
            last_seen TEXT,
            category TEXT DEFAULT 'guest_device' -- router, access_point, cashier, printer, camera, server, guest_device
        )
    """)
    conn.commit()
    conn.close()

def sync_snapshot_to_inventory(snapshot: NetworkSnapshot, config: Dict[str, Any]):
    """Syncs newly scanned snapshot devices to the durable asset inventory database."""
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    ensure_inventory_tables(db_path)
    
    # Load known_hosts from config.yaml as the initial seed baseline
    known_hosts = {item["ip"]: item for item in config.get("known_hosts", [])}
    
    current_time = get_current_timestamp()
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    for dev in snapshot.devices:
        # Check if already exists in asset_inventory
        cursor.execute("SELECT ip, status, label, role, trust_level, category, first_seen FROM asset_inventory WHERE ip = ?", (dev.ip,))
        row = cursor.fetchone()
        
        if row:
            # Update last_seen and other optional properties
            cursor.execute("""
                UPDATE asset_inventory 
                SET last_seen = ?, hostname = coalesce(?, hostname), mac = coalesce(?, mac)
                WHERE ip = ?
            """, (current_time, dev.hostname, dev.mac, dev.ip))
        else:
            # New device found! Check if it belongs to static configured known_hosts
            status = "PENDING"
            label = dev.label or "New Discovered Device"
            role = dev.role or "guest_device"
            trust = 30 # Default low trust for guests
            category = "guest_device"
            
            if dev.ip in known_hosts:
                kh = known_hosts[dev.ip]
                status = "APPROVED"
                label = kh.get("label", "Static Approved Asset")
                role = kh.get("role", "trusted_asset")
                trust = kh.get("trust_level", 90)
                category = kh.get("role", "server")
            elif dev.ip == snapshot.gateway:
                status = "APPROVED"
                label = "Primary Gateway Router"
                role = "router"
                trust = 100
                category = "router"
                
            cursor.execute("""
                INSERT INTO asset_inventory (ip, mac, hostname, label, role, status, trust_level, first_seen, last_seen, category)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (dev.ip, dev.mac, dev.hostname, label, role, status, trust, current_time, current_time, category))
            
    conn.commit()
    conn.close()

def get_asset_list(db_path: str) -> List[Dict[str, Any]]:
    """Loads all managed assets from the SQLite inventory database."""
    ensure_inventory_tables(db_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM asset_inventory ORDER BY status DESC, last_seen DESC")
    rows = cursor.fetchall()
    conn.close()
    
    return [dict(row) for row in rows]

def update_asset_status(db_path: str, ip: str, status: str, label: str = None, role: str = None, category: str = None, trust_level: int = None):
    """Allows administrators to audit, tag and approve/reject assets dynamically."""
    ensure_inventory_tables(db_path)
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    updates = []
    params = []
    
    if status:
        updates.append("status = ?")
        params.append(status)
    if label:
        updates.append("label = ?")
        params.append(label)
    if role:
        updates.append("role = ?")
        params.append(role)
    if category:
        updates.append("category = ?")
        params.append(category)
    if trust_level is not None:
        updates.append("trust_level = ?")
        params.append(trust_level)
        
    if updates:
        params.append(ip)
        query = f"UPDATE asset_inventory SET {', '.join(updates)} WHERE ip = ?"
        cursor.execute(query, tuple(params))
        conn.commit()
        
    conn.close()

def audit_unauthorized_assets(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[RiskItem]:
    """Evaluates risks regarding unapproved/pending hosts active on sensitive network zones."""
    risks = []
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    ensure_inventory_tables(db_path)
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    for dev in snapshot.devices:
        cursor.execute("SELECT status, label, category, trust_level FROM asset_inventory WHERE ip = ?", (dev.ip,))
        row = cursor.fetchone()
        if row:
            status, label, category, trust = row
            
            # Enrich device object in-place for rendering in the UI!
            dev.label = label
            dev.role = f"{category} ({status})"
            
            if status == "ROGUE":
                risks.append(RiskItem(
                    severity="CRITICAL",
                    category="NETWORK",
                    title="Active Rogue Asset Detected on Subnet",
                    description=f"An explicit ROGUE blacklisted device '{dev.ip}' (MAC: {dev.mac or 'Unknown'}) is actively transmitting on the subnet.",
                    remediation="Immediately locate and isolate this physical MAC from the switch port. Revoke any captive portal tokens.",
                    evidence=f"Blacklisted Host: {dev.ip} | MAC: {dev.mac} | Category: {category}"
                ))
            elif status == "PENDING" and category in ["router", "access_point", "server"]:
                # High-severity assets cannot stay pending
                risks.append(RiskItem(
                    severity="HIGH",
                    category="NETWORK",
                    title="Unapproved Infrastructure Asset Active",
                    description=f"Device '{dev.ip}' is classified as '{category}' but is still marked as PENDING approval.",
                    remediation="Go to the Asset Inventory management panel and approve or blacklist this node.",
                    evidence=f"Pending Infra IP: {dev.ip} | MAC: {dev.mac}"
                ))
        else:
            # Fallback if sync hasn't run yet
            pass
            
    conn.close()
    return risks
