from fastapi.testclient import TestClient

from app.main import app, EVENTS, ALERTS

client = TestClient(app)


def setup_function():
    EVENTS.clear()
    ALERTS.clear()


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_ingest_event_and_list_events():
    payload = {
        "source": "windows",
        "event_type": "authentication_failure",
        "host": "lab-windows",
        "source_ip": "203.0.113.50",
        "username": "analyst",
        "data_origin": "simulated"
    }
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 200
    assert len(response.json()) == 0
    assert len(client.get("/api/v1/events").json()) == 1


def test_duplicate_event_id_is_rejected():
    payload = {
        "event_id": "stable-event-id",
        "source": "linux",
        "event_type": "authentication_failure",
        "host": "lab-linux",
        "data_origin": "simulated"
    }
    assert client.post("/api/v1/events", json=payload).status_code == 200
    assert client.post("/api/v1/events", json=payload).status_code == 409
