import os
import sys
import shutil
import json
import typer
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

# Local imports
from dhng.config import load_config
from dhng.models import NetworkSnapshot, Device, HotspotAuditResult
from dhng.utils import get_current_timestamp

# Collectors
from dhng.collectors.interfaces import collect_interfaces
from dhng.collectors.routes import collect_routes
from dhng.collectors.dns import collect_dns
from dhng.collectors.arp import collect_arp
from dhng.collectors.wifi import collect_wifi
from dhng.collectors.processes import collect_local_listeners
from dhng.collectors.discovery import discover_subnet
from dhng.collectors.ports import scan_ports_for_devices
from dhng.collectors.hotspot import audit_hotspot_settings

# Engine
from dhng.engine.risk import analyze_snapshot_risks
from dhng.engine.diff import compute_snapshot_diff
from dhng.engine.baseline import get_baseline, save_as_baseline
from dhng.engine.scheduler import run_scheduler
from dhng.engine.remediation_runbook_generator import generate_remediation_runbook
from dhng.engine.asset_inventory_manager import get_asset_list, update_asset_status

# Storage
from dhng.store.sqlite_store import save_snapshot, get_latest_snapshot

# Reporters
from dhng.reporters.json_report import generate_json_report
from dhng.reporters.markdown_report import generate_markdown_report

app = typer.Typer(help="🛡️ Defensive Hotspot Network Guard CLI")
console = Console()

DEFAULT_CONFIG = "config.yaml"
EXAMPLE_CONFIG = "config.example.yaml"

@app.command("init")
def init():
    """Create a new config.yaml from config.example.yaml."""
    console.print("[bold cyan]Initializing Defensive Hotspot Network Guard...[/bold cyan]")
    
    # Try finding config.example.yaml locally or near CLI file
    local_example = EXAMPLE_CONFIG
    if not os.path.exists(local_example):
        local_example = os.path.join(os.path.dirname(__file__), "..", "..", EXAMPLE_CONFIG)
        
    if not os.path.exists(local_example):
        console.print("[bold red]Error: config.example.yaml not found![/bold red]")
        raise typer.Exit(code=1)
        
    if os.path.exists(DEFAULT_CONFIG):
        console.print(f"[bold yellow]Config file '{DEFAULT_CONFIG}' already exists. Skipping copy.[/bold yellow]")
    else:
        shutil.copy(local_example, DEFAULT_CONFIG)
        console.print(f"[bold green]Created '{DEFAULT_CONFIG}' successfully.[/bold green]")
        console.print("[yellow]⚠️  CRITICAL: You MUST edit config.yaml and set 'authorized_network: true' and 'owner_acknowledgement: true' to use the tool![/yellow]")

@app.command("collect")
def collect(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """Collect local network state snapshot and perform a defensive rule check."""
    config = load_config(config_path)
    console.print(f"[bold green]Starting collection for profile: {config.get('profile', 'default')}[/bold green]")
    
    # 1. Collect everything
    interfaces = collect_interfaces()
    routes = collect_routes()
    dns_servers = collect_dns()
    arp_table = collect_arp()
    wifi_conns = collect_wifi()
    listeners = collect_local_listeners()
    
    # Find active gateway IP from routing table
    gateway = None
    for route in routes:
        if route.destination == "0.0.0.0/0" or route.flags == "default":
            gateway = route.gateway
            break
    if not gateway and arp_table:
        gateway = arp_table[0].ip # fallback

    # Initialize snapshot
    snapshot = NetworkSnapshot(
        timestamp=get_current_timestamp(),
        profile=config.get("profile", "default"),
        interfaces=interfaces,
        routes=routes,
        dns_servers=dns_servers,
        gateway=gateway,
        arp_table=arp_table,
        wifi_connections=wifi_conns,
        local_listeners=listeners,
        devices=[] # will be updated via discover/scan
    )
    
    # 2. Add local router or self to devices
    if gateway:
        snapshot.devices.append(Device(
            ip=gateway,
            mac=next((e.mac for e in arp_table if e.ip == gateway), None),
            label="Gateway Router",
            role="router",
            discovered_at=get_current_timestamp()
        ))
        
    # 3. Analyze risks
    analyze_snapshot_risks(snapshot, config)
    
    # 4. Save to Database
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    save_snapshot(db_path, snapshot)
    
    # Save to JSONL
    jsonl_path = config.get("storage", {}).get("jsonl_path", "./data/events.jsonl")
    if jsonl_path:
        os.makedirs(os.path.dirname(jsonl_path), exist_ok=True)
        try:
            with open(jsonl_path, "a", encoding="utf-8") as f:
                event = {
                    "event": "SNAPSHOT_COLLECTED",
                    "timestamp": snapshot.timestamp,
                    "risks_found": len(snapshot.risks),
                    "devices_count": len(snapshot.devices)
                }
                f.write(json.dumps(event) + "\n")
        except Exception:
            pass

    # Print summary
    print_risks_table(snapshot.risks)
    console.print(f"[bold green]Snapshot collection saved securely.[/bold green]")
    return snapshot

@app.command("discover")
def discover(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """Discover active devices on the authorized subnets safely."""
    config = load_config(config_path)
    subnets = config.get("subnets", [])
    
    all_discovered = []
    for subnet in subnets:
        devs = discover_subnet(subnet, config)
        all_discovered.extend(devs)
        
    # Consolidate discovered devices with ARP MAC addresses
    arp_table = collect_arp()
    arp_map = {e.ip: e.mac for e in arp_table if e.mac}
    
    for dev in all_discovered:
        if dev.ip in arp_map:
            dev.mac = arp_map[dev.ip]
            
    # Load latest snapshot and merge devices
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    snapshot = get_latest_snapshot(db_path)
    
    if not snapshot:
        # If no snapshot exists yet, run collection first
        snapshot = collect(config_path=config_path)
        
    # Merge
    existing_ips = {d.ip for d in snapshot.devices}
    for dev in all_discovered:
        if dev.ip not in existing_ips:
            snapshot.devices.append(dev)
            
    # Run risk evaluation on updated devices list
    analyze_snapshot_risks(snapshot, config)
    
    # Re-save updated snapshot
    save_snapshot(db_path, snapshot)
    
    # Print results table
    print_devices_table(snapshot.devices)
    return snapshot.devices

@app.command("scan-ports")
def scan_ports(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """Scan sensitive and custom allowed ports on discovered devices safely."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    snapshot = get_latest_snapshot(db_path)
    if not snapshot or not snapshot.devices:
        console.print("[yellow]No active devices found in database. Running discovery first...[/yellow]")
        snapshot = discover(config_path=config_path)
        
    # Perform port scan on active devices
    scans = scan_ports_for_devices(snapshot.devices, config)
    snapshot.port_scans = scans
    
    # Re-evaluate rules (e.g. database exposed, telnet open)
    analyze_snapshot_risks(snapshot, config)
    
    # Re-save
    save_snapshot(db_path, snapshot)
    
    # Print summary
    console.print("[bold green]Port scanning complete.[/bold green]")
    print_risks_table(snapshot.risks)
    return scans

@app.command("hotspot-audit")
def hotspot_audit(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """Audit captive portal security policies and parse failure authentication logs."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    snapshot = get_latest_snapshot(db_path)
    if not snapshot:
        snapshot = collect(config_path=config_path)
        
    dns_servers = snapshot.dns_servers
    gateway = snapshot.gateway or "192.168.1.1"
    
    # Run audit
    audit_res = audit_hotspot_settings(config, dns_servers, gateway)
    snapshot.hotspot_audit = audit_res
    
    # Evaluate rules
    analyze_snapshot_risks(snapshot, config)
    
    # Re-save
    save_snapshot(db_path, snapshot)
    
    # Visual Output
    console.print(Panel(
        f"[bold]Captive Portal URL:[/bold] {audit_res.captive_portal_url}\n"
        f"[bold]Enforces HTTPS Encryption:[/bold] {'✅ Yes' if audit_res.https_available else '❌ No'}\n"
        f"[bold]Exposed Admin Panels on Client Subnet:[/bold] {'🚨 Yes' if audit_res.admin_panel_exposed else '✅ No'} ({len(audit_res.exposed_admin_urls)} found)\n"
        f"[bold]DNS Configuration matches allowlist:[/bold] {'✅ Yes' if audit_res.dns_consistent else '🚨 No'}\n"
        f"[bold]Voucher Rate-limiting documented:[/bold] {'✅ Yes' if audit_res.rate_limit_documented else '🚨 No'}\n"
        f"[bold]Failed Logins / Guessing attempts:[/bold] {audit_res.voucher_metrics.total_failed_attempts} total",
        title="🔒 Hotspot Security Audit", expand=False
    ))
    
    print_risks_table(snapshot.risks)
    return audit_res

@app.command("diff")
def diff(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """Compare the last snapshot/scan against the baseline."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    # Load snapshots
    conn = sqlite3_connect(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT data_json FROM snapshots ORDER BY id DESC LIMIT 2")
    rows = cursor.fetchall()
    conn.close()
    
    if len(rows) < 2:
        console.print("[yellow]Not enough snapshots stored in database to compute a baseline diff. Run 'dhng collect' multiple times.[/yellow]")
        return
        
    current = NetworkSnapshot(**json.loads(rows[0][0]))
    baseline = NetworkSnapshot(**json.loads(rows[1][0]))
    
    diff_data = compute_snapshot_diff(current, baseline)
    
    console.print("[bold cyan]🔄 Network Baseline Comparison (Deltas)[/bold cyan]")
    
    if not diff_data["has_changes"]:
        console.print("[bold green]✅ No changes detected since the last defensive baseline snapshot.[/bold green]")
        return
        
    if diff_data["new_devices"]:
        console.print("\n[bold green]➕ New Discovered Devices Joined the Network:[/bold green]")
        for d in diff_data["new_devices"]:
            console.print(f"  - IP: {d['ip']} | MAC: {d.get('mac') or 'Unknown'} | Hostname: {d.get('hostname') or 'None'}")
            
    if diff_data["removed_devices"]:
        console.print("\n[bold red]➖ Devices that disconnected or became inactive:[/bold red]")
        for d in diff_data["removed_devices"]:
            console.print(f"  - IP: {d['ip']}")
            
    if diff_data["new_open_ports"]:
        console.print("\n[bold yellow]🔌 Newly Exposed Ports on Active Hosts:[/bold yellow]")
        for p in diff_data["new_open_ports"]:
            console.print(f"  - Host: {p['ip']} | Port: {p['port']} is now open!")
            
    if diff_data["dns_changed"]:
        console.print(f"\n[bold red]🚨 DNS Servers Modified:[/bold red] Old: {diff_data['old_dns']} ➡️ New: {diff_data['new_dns']}")
        
    if diff_data["gateway_changed"]:
        console.print(f"\n[bold red]🚨 Default Gateway Changed:[/bold red] Old: {diff_data['old_gateway']} ➡️ New: {diff_data['new_gateway']}")

@app.command("report")
def report(
    config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml"),
    format: str = typer.Option("markdown", "--format", "-f", help="Report format ('markdown' or 'json')")
):
    """Generate comprehensive audit reports with severities and remediation guidance."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    snapshot = get_latest_snapshot(db_path)
    if not snapshot:
        console.print("[yellow]No snapshots stored yet. Collecting first...[/yellow]")
        snapshot = collect(config_path=config_path)
        
    if format.lower() == "markdown":
        filepath = generate_markdown_report(snapshot, config)
        console.print(f"[bold green]Report created successfully in Markdown: {filepath}[/bold green]")
    elif format.lower() == "json":
        filepath = generate_json_report(snapshot, config)
        console.print(f"[bold green]Report created successfully in JSON: {filepath}[/bold green]")
    else:
        console.print("[bold red]Error: Format must be 'markdown' or 'json'[/bold red]")

@app.command("watch")
def watch(
    config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml"),
    interval: int = typer.Option(300, "--interval", "-i", help="Scan interval in seconds (minimum 60s)")
):
    """Start periodic background scanning and log results to SQLite/JSONL."""
    def run_cycle():
        # Trigger clean collect cycle
        collect(config_path=config_path)
        
    run_scheduler(interval, run_cycle)

def sqlite3_connect(db_path: str):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return sqlite3.connect(db_path)

def print_devices_table(devices: List[Device]):
    table = Table(title="🖥️ Network Devices Inventory", show_header=True, header_style="bold magenta")
    table.add_column("IP Address", style="cyan")
    table.add_column("MAC Address", style="green")
    table.add_column("Hostname", style="yellow")
    table.add_column("Label / Role", style="blue")
    table.add_column("Open Ports", style="red")
    
    for d in devices:
        ports_str = ", ".join(map(str, d.open_ports)) if d.open_ports else "None"
        table.add_row(
            d.ip,
            d.mac or "Unknown",
            d.hostname or "N/A",
            f"{d.label or 'Unlabeled'} ({d.role or 'Generic'})",
            ports_str
        )
    console.print(table)

def print_risks_table(risks: list):
    table = Table(title="🚨 Defensive Security Auditing Risks Found", show_header=True, header_style="bold red")
    table.add_column("Severity", style="bold")
    table.add_column("Category", style="yellow")
    table.add_column("Vulnerability Title", style="cyan")
    table.add_column("Remediation Recommendation", style="green")
    
    for r in risks:
        sev_color = "red" if r.severity == "CRITICAL" else "orange3" if r.severity == "HIGH" else "yellow" if r.severity == "MEDIUM" else "green"
        table.add_row(
            f"[{sev_color}]{r.severity}[/{sev_color}]",
            r.category,
            r.title,
            r.remediation
        )
    console.print(table)

@app.command("runbook")
def runbook(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """Generate and print step-by-step remediation runbooks for detected risks."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    snapshot = get_latest_snapshot(db_path)
    if not snapshot or not snapshot.risks:
        console.print("[yellow]No active risks found in database to remediate![/yellow]")
        return
        
    book_text = generate_remediation_runbook(snapshot.risks)
    console.print(f"\n[bold green]Generated Remediation Guidelines:[/bold green]\n")
    print(book_text)

# Asset Subcommand Typer Group
asset_app = typer.Typer(help="🖥️ Manage the local Asset Inventory Baseline database")
app.add_typer(asset_app, name="asset")

@asset_app.command("list")
def asset_list(config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")):
    """List all tracked network assets, approval status, category, and trust ratings."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    assets = get_asset_list(db_path)
    if not assets:
        console.print("[yellow]No assets tracked in inventory database yet. Run 'dhng collect' or 'dhng discover' first.[/yellow]")
        return
        
    table = Table(title="🛡️ Durable Asset Inventory Baseline", show_header=True, header_style="bold blue")
    table.add_column("IP Address", style="cyan")
    table.add_column("MAC Address", style="green")
    table.add_column("Hostname", style="yellow")
    table.add_column("Status", style="bold")
    table.add_column("Trust Level", style="magenta")
    table.add_column("Category", style="blue")
    table.add_column("Last Seen", style="dim")
    
    for a in assets:
        status_color = "green" if a["status"] == "APPROVED" else "red" if a["status"] == "ROGUE" else "yellow"
        table.add_row(
            a["ip"],
            a["mac"] or "Unknown",
            a["hostname"] or "N/A",
            f"[{status_color}]{a['status']}[/{status_color}]",
            f"{a['trust_level']}%",
            a["category"],
            a["last_seen"]
        )
    console.print(table)

@asset_app.command("approve")
def asset_approve(
    ip: str = typer.Argument(..., help="IP address of the device to approve"),
    label: str = typer.Option("Approved Asset", "--label", "-l", help="User-friendly description label"),
    role: str = typer.Option("trusted_asset", "--role", "-r", help="Access Role"),
    category: str = typer.Option("server", "--category", "-cat", help="Device Category (router, cashier, server, printer, camera, etc.)"),
    trust: int = typer.Option(90, "--trust", "-t", help="Security trust percentage index (0 to 100)"),
    config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")
):
    """Approve a discovered device and set its role, category, and trust index."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    update_asset_status(db_path, ip=ip, status="APPROVED", label=label, role=role, category=category, trust_level=trust)
    console.print(f"[bold green]✓ Successfully APPROVED device '{ip}' as {category} with {trust}% trust level.[/bold green]")

@asset_app.command("reject")
def asset_reject(
    ip: str = typer.Argument(..., help="IP address of the device to reject/blacklist"),
    config_path: str = typer.Option(DEFAULT_CONFIG, "--config", "-c", help="Path to config.yaml")
):
    """Blacklist / Reject a rogue device to trigger immediate critical alerts if seen."""
    config = load_config(config_path)
    db_path = config.get("storage", {}).get("sqlite_path", "./data/dhng.sqlite3")
    
    update_asset_status(db_path, ip=ip, status="ROGUE", trust_level=0)
    console.print(f"[bold red]✗ BLACKLISTED device '{ip}' in the Asset Inventory. Any active traffic will flag a critical risk.[/bold red]")

if __name__ == "__main__":
    app()
