import os\nfrom collections import defaultdict
from datetime import timedelta

from app.models import Alert, SecurityEvent


KNOWN_BAD_IPS = {ip.strip() for ip in os.getenv("BLUETEAMX_IOCS", "").split(",") if ip.strip()}
SUSPICIOUS_PROCESS_NAMES = {"mimikatz.exe", "psexec.exe", "nc.exe"}


def _alert(rule_id: str, title: str, description: str, severity: str,
           mitre: list[str], events: list[SecurityEvent]) -> Alert:
    return Alert(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,  # type: ignore[arg-type]
        mitre_attack=mitre,
        event_ids=[event.event_id for event in events],
    )


def detect_brute_force(events: list[SecurityEvent], threshold: int = 5) -> list[Alert]:
    failures: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "authentication_failure" and event.source_ip:
            failures[(str(event.source_ip), event.username or "unknown")].append(event)

    alerts = []
    for (source_ip, username), matches in failures.items():
        ordered = sorted(matches, key=lambda item: item.timestamp)
        for start in range(len(ordered)):
            window = [
                item for item in ordered
                if ordered[start].timestamp <= item.timestamp
                <= ordered[start].timestamp + timedelta(minutes=5)
            ]
            if len(window) >= threshold:
                alerts.append(_alert(
                    "BTX-AUTH-001", "Possible brute-force activity",
                    f"{len(window)} failed logins for {username} from {source_ip} within five minutes.",
                    "High", ["T1110"], window,
                ))
                break
    return alerts


def detect_suspicious_process(events: list[SecurityEvent]) -> list[Alert]:
    alerts = []
    for event in events:
        process = (event.process_name or "").lower()
        command = (event.command_line or "").lower()
        if process in SUSPICIOUS_PROCESS_NAMES or "encodedcommand" in command:
            alerts.append(_alert(
                "BTX-PROC-001", "Suspicious process execution",
                f"Review process {event.process_name or 'unknown'} on {event.host}. "
                "This indicator requires analyst validation.",
                "High", ["T1059"], [event],
            ))
    return alerts


def detect_ioc_match(events: list[SecurityEvent]) -> list[Alert]:
    alerts = []
    for event in events:
        matched = []
        if event.source_ip and str(event.source_ip) in KNOWN_BAD_IPS:
            matched.append(f"IP {event.source_ip}")
        if event.destination_ip and str(event.destination_ip) in KNOWN_BAD_IPS:
            matched.append(f"IP {event.destination_ip}")
        if matched:
            alerts.append(_alert(
                "BTX-IOC-001", "Known IOC observed",
                "Matched local demonstration IOC: " + ", ".join(matched),
                "High", ["T1071"], [event],
            ))
    return alerts


def detect_port_scan(events: list[SecurityEvent], threshold: int = 10) -> list[Alert]:
    by_source: dict[str, list[SecurityEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "connection_attempt" and event.source_ip:
            by_source[str(event.source_ip)].append(event)

    alerts = []
    for source_ip, matches in by_source.items():
        destinations = {
            str(event.destination_ip)
            for event in matches if event.destination_ip is not None
        }
        if len(destinations) >= threshold:
            alerts.append(_alert(
                "BTX-NET-001", "Possible port/network scan",
                f"{source_ip} attempted connections to {len(destinations)} distinct destinations.",
                "Medium", ["T1046"], matches,
            ))
    return alerts


def run_detections(events: list[SecurityEvent]) -> list[Alert]:
    """Run all MVP rules against the supplied event batch."""
    return (
        detect_brute_force(events)
        + detect_suspicious_process(events)
        + detect_ioc_match(events)
        + detect_port_scan(events)
    )
