# SOC-Style Security Monitoring & Incident Detection (Python)

This project simulates a SOC-style security monitoring tool that ingests authentication logs, detects suspicious activity, and generates severity-based alerts with supporting evidence.

It is designed to demonstrate core blue-team and SOC analyst skills such as log analysis, detection logic, alert triage, and incident awareness.

---

## What This Tool Does

- Parses Linux-style authentication logs into normalized security events
- Detects suspicious patterns commonly monitored in Security Operations Centers (SOCs)
- Generates structured alerts with severity, context, and raw log evidence
- Outputs alerts to both terminal and JSON for investigation and reporting

---

## Detections Implemented

- **SSH Brute-Force Attempt (High)**  
  Detects multiple failed login attempts from the same IP within a configurable time window.

- **Failed-to-Successful Login (High)**  
  Identifies repeated authentication failures followed by a successful login, indicating possible credential compromise.

- **Off-Hours Login (Medium)**  
  Flags successful logins occurring outside expected business hours.

Detection thresholds and time windows are configurable to simulate SOC tuning and noise reduction.

---

## How It Works

1. Authentication logs are loaded from `logs/auth.log`
2. Log lines are parsed into structured security events
3. Detection rules analyze events for suspicious behavior
4. Alerts are generated with severity, details, and evidence
5. Results are printed to terminal and saved to `outputs/alerts.json`

---

## How to Run

```bash
python main.py
