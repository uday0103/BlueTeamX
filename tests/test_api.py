from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.main import app, EVENTS, ALERTS

client = TestClient(app)


def setup_function():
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
