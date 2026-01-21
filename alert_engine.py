from datetime import datetime
import json
from pathlib import Path

def make_alert(alert_type: str, severity: str, timestamp: datetime, details: dict, evidence: list[str]) -> dict:
    return {
        "alert_type": alert_type,
        "severity": severity,
        "timestamp": timestamp.isoformat(),
        "details": details,
        "evidence": evidence[:5],  # keep it tight
    }

def save_alerts(alerts: list[dict], out_path: str) -> None:
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)

def print_alerts(alerts: list[dict]) -> None:
    for a in alerts:
        print(f"[{a['severity']}] {a['alert_type']} @ {a['timestamp']} :: {a['details']}")
