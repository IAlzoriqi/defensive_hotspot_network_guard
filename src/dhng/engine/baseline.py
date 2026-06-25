import os
import json
from typing import Optional
from dhng.models import NetworkSnapshot
from dhng.store.sqlite_store import get_latest_snapshot, save_snapshot

def get_baseline(db_path: str) -> Optional[NetworkSnapshot]:
    """Retrieves the last stored snapshot as the comparison baseline."""
    return get_latest_snapshot(db_path)

def save_as_baseline(db_path: str, snapshot: NetworkSnapshot):
    """Saves a snapshot which will naturally act as the baseline for the next run."""
    save_snapshot(db_path, snapshot)
