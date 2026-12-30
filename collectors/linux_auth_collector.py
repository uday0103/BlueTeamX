#!/usr/bin/env python3
"""BlueTeamX Linux auth-log collector (stdlib only; authorized hosts)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

API_BASE = os.getenv("BLUETEAMX_API_URL", "https://blueteamx-api.onrender.com").rstrip("/")
API_KEY = os.getenv("BLUETEAMX_API_KEY", "")
LOG_PATH = Path(os.getenv("BLUETEAMX_AUTH_LOG", "/var/log/auth.log"))
LOOKBACK_MINUTES = int(os.getenv("BLUETEAMX_LOOKBACK_MINUTES", "10"))
HOST = os.getenv("HOSTNAME", "linux-host")
MAX_EVENTS = 1000

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)")
ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from ([0-9a-fA-F:.]+)")
SUDO = re.compile(r"sudo: +([^ :]+) .*COMMAND=(.*)$")
SYSLOG_TIME = re.compile(r"^(\w{3} +\d{1,2} \d{2}:\d{2}:\d{2})")


def parse_timestamp(line: str, now: datetime) -> datetime:
    match = SYSLOG_TIME.match(line)
    if not match:
        return now
    try:
        parsed = datetime.strptime(f"{now.year} {match.group(1)}", "%Y %b %d %H:%M:%S")
        return parsed.replace(tzinfo=now.tzinfo)
    except ValueError:
        return now


def make_event(line: str, now: datetime) -> dict | None:
    stamp = parse_timestamp(line, now)
    if stamp < now - timedelta(minutes=LOOKBACK_MINUTES):
        return None
    event_type, username, source_ip, command = None, None, None, None
    match = FAILED.search(line)
    if match:
        event_type, username, source_ip = "authentication_failure", match.group(1), match.group(2)
    else:
        match = ACCEPTED.search(line)
        if match:
            event_type, username, source_ip = "authentication_success", match.group(1), match.group(2)
        else:
            match = SUDO.search(line)
            if match:
                event_type, username, command = "privileged_command", match.group(1), match.group(2)[:2048]
    if not event_type:
        return None
    digest = hashlib.sha256(f"{LOG_PATH}:{line}".encode("utf-8", "replace")).hexdigest()
    event = {
        "event_id": f"linux-auth-{digest[:32]}",
        "timestamp": stamp.isoformat(),
        "source": "linux",
        "event_type": event_type,
        "host": HOST,
        "data_origin": "real",
        "details": {"collector": "blueteamx-linux-auth", "log_path": str(LOG_PATH)},
    }
    if username:
        event["username"] = username
    if source_ip:
        event["source_ip"] = source_ip
    if command:
        event["command_line"] = command
    return event


def main() -> int:
    if not API_KEY:
        print("BLUETEAMX_API_KEY is required.", file=sys.stderr)
        return 2
    if not 1 <= LOOKBACK_MINUTES <= 1440:
        print("BLUETEAMX_LOOKBACK_MINUTES must be between 1 and 1440.", file=sys.stderr)
        return 2
    if not LOG_PATH.is_file():
        print(f"Authentication log not found: {LOG_PATH}", file=sys.stderr)
        return 2
    now = datetime.now(timezone.utc)
    events = []
    with LOG_PATH.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            item = make_event(line.rstrip("\n"), now)
            if item:
                events.append(item)
                if len(events) >= MAX_EVENTS:
                    break
    if not events:
        print("No supported SSH or sudo authentication events found in the lookback window.")
        return 0
    body = json.dumps(events).encode("utf-8")
    request = urllib.request.Request(
        f"{API_BASE}/api/v1/events",
        data=body,
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            result = json.loads(response.read().decode("utf-8"))
            print(f"Submitted {len(events)} Linux auth events; generated {len(result)} alert(s).")
    except urllib.error.HTTPError as exc:
        if exc.code == 409:
            print("Some event IDs already exist. Reduce the lookback window or wait for log rotation.")
            return 0
        print(f"API rejected the batch ({exc.code}): {exc.read().decode('utf-8', 'replace')}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Could not reach BlueTeamX API: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
