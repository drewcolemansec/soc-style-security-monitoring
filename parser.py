import re
from datetime import datetime

SSH_FAILED_RE = re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SSH_ACCEPT_RE = re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")

def parse_auth_log_line(line: str, year: int) -> dict | None:
    """
    Parse a single Linux auth.log SSH line into a normalized event dict.
    Returns None if the line isn't relevant.
    """
    line = line.strip()
    if not line:
        return None

    # auth.log format starts with: "Jan 20 10:15:12"
    try:
        ts = datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    m_fail = SSH_FAILED_RE.search(line)
    if m_fail:
        return {
            "timestamp": ts,
            "event_type": "login_failed",
            "username": m_fail.group("user"),
            "ip": m_fail.group("ip"),
            "source": "auth.log",
            "raw": line,
        }

    m_ok = SSH_ACCEPT_RE.search(line)
    if m_ok:
        return {
            "timestamp": ts,
            "event_type": "login_success",
            "username": m_ok.group("user"),
            "ip": m_ok.group("ip"),
            "source": "auth.log",
            "raw": line,
        }

    return None


def load_events_from_auth_log(path: str, year: int) -> list[dict]:
    events = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            evt = parse_auth_log_line(line, year=year)
            if evt:
                events.append(evt)
    return events
