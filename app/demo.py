from datetime import datetime, timezone, timedelta

from app.detection import run_detections
from app.models import SecurityEvent


def build_demo_events() -> list[SecurityEvent]:
    now = datetime.now(timezone.utc)
    events = [
        SecurityEvent(
            timestamp=now - timedelta(seconds=30 - index),
            source="windows",
            event_type="authentication_failure",
            host="win-workstation-01",
            source_ip="203.0.113.10",
            username="analyst",
            data_origin="simulated",
        )
        for index in range(6)
    ]
    events.extend([
        SecurityEvent(
            timestamp=now,
            source="sysmon",
            event_type="process_creation",
            host="win-workstation-01",
            process_name="mimikatz.exe",
            data_origin="simulated",
        ),
        SecurityEvent(
            timestamp=now,
            source="firewall",
            event_type="connection_attempt",
            host="lab-firewall",
            source_ip="198.51.100.20",
            destination_ip=f"192.0.2.{index}",
            data_origin="simulated",
        )
        for index in range(1, 13)
    ])
    events.append(SecurityEvent(
        timestamp=now,
        source="firewall",
        event_type="outbound_connection",
        host="lab-firewall",
        destination_ip="203.0.113.66",
        data_origin="simulated",
    ))
    return events


if __name__ == "__main__":
    demo_events = build_demo_events()
    for alert in run_detections(demo_events):
        print(f"[{alert.severity}] {alert.title} | {alert.rule_id}")
        print(f"  {alert.description}")
        print(f"  MITRE: {', '.join(alert.mitre_attack)}")
