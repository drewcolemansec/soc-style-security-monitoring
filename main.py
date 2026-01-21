from datetime import datetime

from parser import load_events_from_auth_log
from alert_engine import print_alerts, save_alerts

from detections.brute_force import detect_bruteforce
from detections.failed_then_success import detect_failed_then_success
from detections.off_hours_login import detect_off_hours_logins

import config


def main():
    year = datetime.now().year
    events = load_events_from_auth_log("logs/auth.log", year=year)

    alerts = []
    alerts += detect_bruteforce(
        events,
        window_minutes=config.BRUTEFORCE_WINDOW_MINUTES,
        threshold=config.BRUTEFORCE_THRESHOLD,
    )
    alerts += detect_failed_then_success(
        events,
        lookback_minutes=config.FAILED_SUCCESS_LOOKBACK_MINUTES,
        min_failures=config.FAILED_SUCCESS_MIN_FAILURES,
    )
    alerts += detect_off_hours_logins(
        events,
        start_hour=config.BUSINESS_HOURS_START,
        end_hour=config.BUSINESS_HOURS_END,
    )

    # Deduplicate alerts (reduce noise)
    unique = {}
    for alert in alerts:
        key = (alert["alert_type"], alert["timestamp"], str(alert["details"]))
        unique[key] = alert
    alerts = list(unique.values())

    # Summary (SOC-style)
    print(f"\nLoaded {len(events)} events | Generated {len(alerts)} alerts\n")

    # Output alerts
    print_alerts(alerts)
    save_alerts(alerts, "outputs/alerts.json")


if __name__ == "__main__":
    main()
