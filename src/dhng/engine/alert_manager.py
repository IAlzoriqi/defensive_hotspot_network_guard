import os
import json
import urllib.request
from typing import List, Dict, Any
from dhng.models import NetworkSnapshot, RiskItem
from dhng.utils import get_current_timestamp

ALERT_HISTORY_FILE = "./data/alert_history.json"

def dispatch_alerts(snapshot: NetworkSnapshot, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Logs alerts, applies fatigue cooldowns, handles escalation, and dispatches webhooks/Telegram."""
    dispatched = []
    
    # Load alert history to handle cooldowns
    history = {}
    if os.path.exists(ALERT_HISTORY_FILE):
        try:
            with open(ALERT_HISTORY_FILE, "r", encoding="utf-8") as f:
                history = json.load(f)
        except Exception:
            pass
            
    current_time_str = get_current_timestamp()
    
    # Alert settings
    alerts_cfg = config.get("alerts", {})
    cooldown_seconds = alerts_cfg.get("cooldown_seconds", 3600) # 1 hour default
    enable_webhook = alerts_cfg.get("webhook", {}).get("enabled", False)
    webhook_url = alerts_cfg.get("webhook", {}).get("url", "")
    enable_telegram = alerts_cfg.get("telegram", {}).get("enabled", False)
    telegram_token = alerts_cfg.get("telegram", {}).get("token", "")
    telegram_chat_id = alerts_cfg.get("telegram", {}).get("chat_id", "")
    
    # Append to alert.jsonl file
    alerts_log_path = "./data/alerts.jsonl"
    os.makedirs(os.path.dirname(alerts_log_path), exist_ok=True)
    
    for r in snapshot.risks:
        key = f"{r.category}:{r.title}"
        last_triggered = history.get(key, {}).get("timestamp", "")
        occurrences = history.get(key, {}).get("occurrences", 0) + 1
        
        # Determine if in cooldown
        is_cooldown = False
        if last_triggered:
            try:
                from datetime import datetime
                fmt = "%Y-%m-%dT%H:%M:%SZ"
                dt_now = datetime.strptime(current_time_str, fmt)
                dt_last = datetime.strptime(last_triggered, fmt)
                diff = (dt_now - dt_last).total_seconds()
                if diff < cooldown_seconds:
                    is_cooldown = True
            except Exception:
                pass
                
        # Escalation check: if the risk is triggered repeatedly (more than 3 times) and was HIGH, escalate to CRITICAL
        severity = r.severity
        if occurrences >= 3 and severity == "HIGH":
            severity = "CRITICAL"
            
        history[key] = {
            "timestamp": current_time_str,
            "occurrences": occurrences,
            "severity": severity
        }
        
        if is_cooldown:
            # Suppressed to prevent fatigue
            continue
            
        alert_payload = {
            "alert_id": f"ALT-{abs(hash(key)) % 100000:05d}",
            "timestamp": current_time_str,
            "severity": severity,
            "category": r.category,
            "title": r.title,
            "description": r.description,
            "remediation": r.remediation,
            "evidence": r.evidence,
            "occurrences": occurrences
        }
        
        dispatched.append(alert_payload)
        
        # 1. Append to alerts.jsonl
        try:
            with open(alerts_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert_payload) + "\n")
        except Exception:
            pass
            
        # 2. Dispatch Webhook
        if enable_webhook and webhook_url:
            try:
                req = urllib.request.Request(
                    webhook_url,
                    data=json.dumps(alert_payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST"
                )
                with urllib.request.urlopen(req, timeout=2.0) as res:
                    pass
            except Exception:
                pass
                
        # 3. Dispatch Telegram
        if enable_telegram and telegram_token and telegram_chat_id:
            try:
                # Format Telegram message in Arabic/English beautifully
                msg_text = (
                    f"⚠️ *[Defensive Hotspot Alert]*\n"
                    f"• *الخطورة:* {severity}\n"
                    f"• *المجال:* {r.category}\n"
                    f"• *المشكلة:* {r.title}\n"
                    f"• *التفاصيل:* {r.description}\n"
                    f"• *الدليل:* `{r.evidence}`\n"
                    f"• *الحل:* {r.remediation}"
                )
                tele_url = f"https://api.telegram.org/bot{telegram_token}/sendMessage"
                tele_payload = {
                    "chat_id": telegram_chat_id,
                    "text": msg_text,
                    "parse_mode": "Markdown"
                }
                req = urllib.request.Request(
                    tele_url,
                    data=json.dumps(tele_payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST"
                )
                with urllib.request.urlopen(req, timeout=2.0) as res:
                    pass
            except Exception:
                pass

    # Save updated history
    try:
        with open(ALERT_HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
    except Exception:
        pass
        
    return dispatched
