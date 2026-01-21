# SOC-Style Security Monitoring & Incident Detection (Python)

This project simulates a SOC-style monitoring tool that ingests authentication logs and generates alerts for suspicious activity.

## What it does
- Parses Linux-style authentication logs into normalized security events
- Runs detection rules to identify suspicious patterns
- Outputs severity-based alerts to console and JSON (`outputs/alerts.json`)

## Detections implemented
- **Brute Force Attempt (High):** Multiple failed logins from the same IP within a time window
- **Failed Then Successful Login (High):** Repeated failures followed by a successful login from the same IP (possible compromise)
- **Off-Hours Login (Medium):** Successful logins outside expected hours

## How to run
1. Put logs in `logs/auth.log`
2. Run:
   ```bash
   python main.py
