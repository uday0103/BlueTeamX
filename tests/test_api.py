from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import app.main as main
from app.main import app, EVENTS, ALERTS

client = TestClient(app, headers={"X-API-Key": "test-key"})


def setup_function():
    main.API_KEY = "test-key"
    EVENTS.clear()
    ALERTS.clear()


def event_payload(**overrides):
    payload = {
        "source": "windows",
        "event_type": "authentication_failure",
        "host": "lab-windows",
        "source_ip": "203.0.113.50",
        "username": "analyst",
        "data_origin": "simulated",
    }
    payload.update(overrides)
    return payload


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_single_event_ingestion_and_listing():
    response = client.post("/api/v1/events/single", json=event_payload())
    assert response.status_code == 200
    assert response.json() == []
    listed = client.get("/api/v1/events")
    assert listed.status_code == 200
    assert len(listed.json()) == 1


def test_batch_ingestion_and_duplicate_ids():
    payload = [
        event_payload(event_id="event-1"),
        event_payload(event_id="event-2", event_type="process_start"),
    ]
    assert client.post("/api/v1/events", json=payload).status_code == 200
    assert client.post("/api/v1/events", json=payload).status_code == 409


def test_brute_force_alert_generated_after_threshold():
    now = datetime.now(timezone.utc)
    payload = [
        event_payload(
            event_id=f"failure-{index}",
            timestamp=(now + timedelta(seconds=index)).isoformat(),
        )
        for index in range(5)
    ]
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["rule_id"] == "BTX-AUTH-001"


def test_alert_status_can_be_updated():
    now = datetime.now(timezone.utc)
    payload = [
        event_payload(
            event_id=f"failure-{index}",
            timestamp=(now + timedelta(seconds=index)).isoformat(),
        )
        for index in range(5)
    ]
    alert = client.post("/api/v1/events", json=payload).json()[0]
    response = client.patch(
        f"/api/v1/alerts/{alert['alert_id']}",
        json={"status": "In Progress"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "In Progress"


def test_batch_size_is_validated():
    assert client.post("/api/v1/events", json=[]).status_code == 422


def test_write_endpoint_rejects_missing_api_key():
    unauthenticated = TestClient(app)
    response = unauthenticated.post("/api/v1/events/single", json=event_payload())
    assert response.status_code == 401


def test_health_reports_write_access_state():
    response = client.get("/health")
    assert response.json()["write_access"] == "enabled"



def test_detection_rule_catalog_exposes_enabled_rules_and_mitre():
    response = client.get("/api/v1/rules")
    assert response.status_code == 200
    rules = {item["rule_id"]: item for item in response.json()}
    assert len(rules) == 7
    assert "T1098" in rules["BTX-ID-001"]["mitre_attack"]
    assert "T1071.004" in rules["BTX-DNS-001"]["mitre_attack"]
