import time
import sys
from typing import Dict, Any, Callable

def run_scheduler(interval_seconds: int, run_task_fn: Callable[[], None]):
    if interval_seconds < 60:
        print("[bold red]Error: Watch interval cannot be less than 60 seconds for safety and rate limiting.[/bold red]")
        sys.exit(1)
        
    print(f"[*] Defensive watcher initialized. Running every {interval_seconds} seconds. Press Ctrl+C to stop.")
    
    try:
        while True:
            print(f"\n[*] Watcher triggering scan cycle at {time.strftime('%Y-%m-%d %H:%M:%S')}...")
            try:
                run_task_fn()
            except Exception as e:
                print(f"[-] Error during scheduled scan task: {e}")
                
            print(f"[*] Sleeping for {interval_seconds} seconds...")
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[*] Watcher stopped by user. Exiting safely.")
