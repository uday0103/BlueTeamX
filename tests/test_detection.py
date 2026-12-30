from datetime import datetime, timezone, timedelta

import app.detection as detection
from app.detection import (
    detect_brute_force,
    detect_ioc_match,
    detect_port_scan,
    detect_privilege_escalation,
    detect_remote_execution,
    detect_dns_anomaly,
    detect_large_outbound_transfer,
    detect_suspicious_process,
)
from app.models import SecurityEvent


def event(**kwargs):
    defaults = {
        "timestamp": datetime.now(timezone.utc),
        "source": "simulation",
        "event_type": "test_event",
        "host": "lab-host",
        "data_origin": "simulated",
    }
    defaults.update(kwargs)
    return SecurityEvent(**defaults)


def test_brute_force_detects_repeated_failures():
    now = datetime.now(timezone.utc)
    events = [
        event(
            timestamp=now + timedelta(seconds=i),
            event_type="authentication_failure",
            source_ip="203.0.113.10",
            username="analyst",
        )
        for i in range(5)
    ]
    assert len(detect_brute_force(events)) == 1


def test_brute_force_does_not_alert_below_threshold():
    events = [
        event(event_type="authentication_failure", source_ip="203.0.113.10")
        for _ in range(4)
    ]
    assert detect_brute_force(events) == []


def test_suspicious_process_detection():
    assert len(detect_suspicious_process([event(process_name="mimikatz.exe")])) == 1


def test_ioc_matching_uses_configured_indicators(monkeypatch):
    monkeypatch.setattr(detection, "KNOWN_BAD_IPS", {"203.0.113.66"})
    assert len(detect_ioc_match([event(destination_ip="203.0.113.66")])) == 1


def test_ioc_matching_is_empty_without_configured_indicators(monkeypatch):
    monkeypatch.setattr(detection, "KNOWN_BAD_IPS", set())
    assert detect_ioc_match([event(destination_ip="203.0.113.66")]) == []


def test_port_scan_detection():
    now = datetime.now(timezone.utc)
    events = [
        event(
            timestamp=now,
            event_type="connection_attempt",
            source_ip="198.51.100.20",
            destination_ip=f"192.0.2.{index}",
        )
        for index in range(1, 11)
    ]
    assert len(detect_port_scan(events)) == 1



def test_privilege_escalation_detection():
    alert = detect_privilege_escalation([
        event(event_type="user_added_to_admin_group", username="test-user")
    ])
    assert len(alert) == 1
    assert alert[0].rule_id == "BTX-ID-001"
    assert "T1098" in alert[0].mitre_attack


def test_remote_execution_detection_requires_process_and_event_type():
    alert = detect_remote_execution([
        event(event_type="process_creation", process_name="psexec.exe")
    ])
    assert len(alert) == 1
    assert alert[0].rule_id == "BTX-LAT-001"
    assert detect_remote_execution([event(process_name="psexec.exe")]) == []


def test_long_dns_label_detection():
    alert = detect_dns_anomaly([
        event(event_type="dns_query", domain=("a" * 50) + ".example.test")
    ])
    assert len(alert) == 1
    assert alert[0].rule_id == "BTX-DNS-001"


def test_normal_dns_query_does_not_alert():
    assert detect_dns_anomaly([
        event(event_type="dns_query", domain="login.example.com")
    ]) == []

def test_large_outbound_transfer_detection_uses_normalized_byte_count():
    alert = detect_large_outbound_transfer([
        event(event_type="outbound_transfer", details={"bytes_sent": 120 * 1024 * 1024})
    ])
    assert len(alert) == 1
    assert alert[0].rule_id == "BTX-EXF-001"
    assert "T1048" in alert[0].mitre_attack

def test_large_outbound_transfer_ignores_small_or_untyped_events():
    assert detect_large_outbound_transfer([event(event_type="outbound_transfer", details={"bytes_sent": 1024})]) == []
    assert detect_large_outbound_transfer([event(event_type="process_creation", details={"bytes_sent": 200 * 1024 * 1024})]) == []
