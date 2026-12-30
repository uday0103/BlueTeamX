import os
from collections import defaultdict
from datetime import timedelta

from app.models import Alert, SecurityEvent


KNOWN_BAD_IPS = {ip.strip() for ip in os.getenv("BLUETEAMX_IOCS", "").split(",") if ip.strip()}
SUSPICIOUS_PROCESS_NAMES = {"mimikatz.exe", "psexec.exe", "nc.exe"}
ENCODED_COMMAND_MARKERS = ("encodedcommand", " -enc ", " -encodedcommand ")
REMOTE_ACCESS_PROCESSES = {"psexec.exe", "wmic.exe", "winrs.exe"}
DNS_TUNNEL_LABEL_LENGTH = 45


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
        command = f" {(event.command_line or '').lower()} "
        if process in SUSPICIOUS_PROCESS_NAMES or any(marker in command for marker in ENCODED_COMMAND_MARKERS):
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
            matched.append(f"source IP {event.source_ip}")
        if event.destination_ip and str(event.destination_ip) in KNOWN_BAD_IPS:
            matched.append(f"destination IP {event.destination_ip}")
        if matched:
            alerts.append(_alert(
                "BTX-IOC-001", "Known IOC observed",
                "Matched configured local IOC: " + ", ".join(matched),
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


def detect_privilege_escalation(events: list[SecurityEvent]) -> list[Alert]:
    """Detect normalized privilege-change events from endpoint or identity telemetry."""
    matches = [
        event for event in events
        if event.event_type.lower() in {
            "privilege_escalation", "user_added_to_admin_group",
            "account_added_to_privileged_group", "sudo_privilege_grant",
        }
    ]
    return [
        _alert(
            "BTX-ID-001", "Privileged account or group change",
            f"Privileged access change observed on {event.host} for "
            f"{event.username or 'an unspecified account'}. Validate the actor and change request.",
            "High", ["T1098", "T1078"], [event],
        )
        for event in matches
    ]


def detect_remote_execution(events: list[SecurityEvent]) -> list[Alert]:
    """Flag common remote execution utilities when paired with remote execution telemetry."""
    alerts = []
    for event in events:
        process = (event.process_name or "").lower()
        event_type = event.event_type.lower()
        if process in REMOTE_ACCESS_PROCESSES and event_type in {
            "process_start", "process_creation", "remote_execution",
        }:
            alerts.append(_alert(
                "BTX-LAT-001", "Remote execution utility observed",
                f"{process} executed on {event.host}; verify the source, target and approved change.",
                "Medium", ["T1021", "T1569"], [event],
            ))
    return alerts


def detect_dns_anomaly(events: list[SecurityEvent]) -> list[Alert]:
    """Flag unusually long DNS labels as a triage lead, not proof of tunnelling."""
    alerts = []
    for event in events:
        domain = (event.domain or "").strip().rstrip(".")
        labels = domain.split(".") if domain else []
        if any(len(label) >= DNS_TUNNEL_LABEL_LENGTH for label in labels):
            alerts.append(_alert(
                "BTX-DNS-001", "Unusually long DNS query label",
                f"DNS query on {event.host} contains a label of at least "
                f"{DNS_TUNNEL_LABEL_LENGTH} characters ({domain[:180]}). Review query volume and entropy.",
                "Medium", ["T1071.004"], [event],
            ))
    return alerts


def detect_large_outbound_transfer(events: list[SecurityEvent], threshold_bytes: int = 100 * 1024 * 1024) -> list[Alert]:
    """Flag a single normalized outbound transfer at or above 100 MiB."""
    alerts = []
    for event in events:
        if event.event_type.lower() not in {"outbound_transfer", "file_upload", "data_transfer"}:
            continue
        raw_size = event.details.get("bytes_sent", event.details.get("bytes_out", 0))
        try:
            size = int(raw_size)
        except (TypeError, ValueError):
            continue
        if size >= threshold_bytes:
            alerts.append(_alert(
                "BTX-EXF-001", "Large outbound data transfer indicator",
                f"{size:,} bytes reported as outbound from {event.host}. Validate destination, process, user and business purpose.",
                "Medium", ["T1048"], [event],
            ))
    return alerts

def run_detections(events: list[SecurityEvent]) -> list[Alert]:
    """Run all enabled, explainable MVP rules against the supplied event set."""
    detectors = (
        detect_brute_force,
        detect_suspicious_process,
        detect_ioc_match,
        detect_port_scan,
        detect_privilege_escalation,
        detect_remote_execution,
        detect_dns_anomaly,
        detect_large_outbound_transfer,
    )
    return [alert for detector in detectors for alert in detector(events)]
