import os
import sys
import yaml
from typing import Dict, Any, List

class ConfigError(Exception):
    pass

def load_config(config_path: str) -> Dict[str, Any]:
    if not os.path.exists(config_path):
        print(f"[bold red]Error: Configuration file not found at '{config_path}'[/bold red]")
        print("Please run [bold cyan]dhng init[/bold cyan] first to generate a config.yaml template.")
        sys.exit(1)

    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f) or {}
    except Exception as e:
        print(f"[bold red]Error reading configuration file: {e}[/bold red]")
        sys.exit(1)

    # SECURE GATEKEEPER CHECK
    authorized = config.get("authorized_network", False)
    owner_ack = config.get("owner_acknowledgement", False)

    if not authorized or not owner_ack:
        print("\n" + "="*80)
        print("[bold red]🚨 CRITICAL SAFETY GATE: SCANNING NOT AUTHORIZED 🚨[/bold red]")
        print("="*80)
        print("This tool is designed STRICTLY for defensive auditing of networks you own or")
        print("are authorized to test. To use this tool, you must explicitly acknowledge")
        print("ownership and authorization in your configuration file.")
        print("\nAction Required:")
        print(f"Edit [bold yellow]{config_path}[/bold yellow] and set the following variables to true:")
        print("  [bold green]authorized_network: true[/bold green]")
        print("  [bold green]owner_acknowledgement: true[/bold green]")
        print("="*80 + "\n")
        sys.exit(1)

    return config
