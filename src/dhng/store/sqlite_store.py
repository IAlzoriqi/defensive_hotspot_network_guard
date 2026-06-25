import os
import sqlite3
import json
from typing import List, Optional
from dhng.models import NetworkSnapshot, Device, RiskItem

def init_db(db_path: str) -> sqlite3.Connection:
    """Initializes the SQLite database using the schema file."""
    # Ensure directory exists
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    
    conn = sqlite3.connect(db_path)
    
    # Read and run schema.sql
    schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")
    if os.path.exists(schema_path):
        try:
            with open(schema_path, "r", encoding="utf-8") as f:
                schema_sql = f.read()
            conn.executescript(schema_sql)
            conn.commit()
        except Exception as e:
            print(f"[-] Database schema initialization error: {e}")
            
    return conn

def save_snapshot(db_path: str, snapshot: NetworkSnapshot):
    try:
        conn = init_db(db_path)
        cursor = conn.cursor()
        
        # Serialize entire snapshot as JSON for reference
        data_json = snapshot.model_dump_json()
        cursor.execute(
            "INSERT INTO snapshots (timestamp, profile, data_json) VALUES (?, ?, ?)",
            (snapshot.timestamp, snapshot.profile, data_json)
        )
        
        # Upsert discovered devices
        for dev in snapshot.devices:
            cursor.execute(
                """
                INSERT INTO devices (ip, mac, hostname, label, role, discovered_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    mac=excluded.mac,
                    hostname=excluded.hostname,
                    label=coalesce(excluded.label, devices.label),
                    role=coalesce(excluded.role, devices.role)
                """,
                (dev.ip, dev.mac, dev.hostname, dev.label, dev.role, dev.discovered_at)
            )
            
        # Store individual risk items
        for risk in snapshot.risks:
            cursor.execute(
                """
                INSERT INTO risks (severity, category, title, description, remediation, evidence, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (risk.severity, risk.category, risk.title, risk.description, risk.remediation, risk.evidence, snapshot.timestamp)
            )
            
        conn.commit()
        conn.close()
        print(f"[+] Snapshot stored successfully in SQLite: {db_path}")
    except Exception as e:
        print(f"[-] Error saving snapshot to SQLite: {e}")

def get_latest_snapshot(db_path: str) -> Optional[NetworkSnapshot]:
    if not os.path.exists(db_path):
        return None
        
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT data_json FROM snapshots ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        conn.close()
        
        if row:
            data = json.loads(row[0])
            return NetworkSnapshot(**data)
    except Exception as e:
        print(f"[-] Error loading latest snapshot: {e}")
    return None
