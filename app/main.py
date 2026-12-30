from fastapi import FastAPI, HTTPException

from app.detection import run_detections
from app.models import Alert, SecurityEvent

app = FastAPI(
    title="BlueTeamX API",
    description="Practical SOC monitoring and threat-detection MVP",
    version="0.1.0",
)

EVENTS: list[SecurityEvent] = []
ALERTS: list[Alert] = []


@app.get("/")
def root():
    return {"name": "BlueTeamX", "status": "running", "version": "0.1.0"}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/api/v1/events", response_model=list[Alert])
def ingest_event(event: SecurityEvent):
    if any(existing.event_id == event.event_id for existing in EVENTS):
        raise HTTPException(status_code=409, detail="Duplicate event_id")

    EVENTS.append(event)
    new_alerts = run_detections(EVENTS)
    known_ids = {alert.alert_id for alert in ALERTS}
    # Keep only alerts created by this ingestion call; avoid re-adding older results.
    current_event_alerts = [
        alert for alert in new_alerts
        if event.event_id in alert.event_ids
    ]
    for alert in current_event_alerts:
        if alert.alert_id not in known_ids:
            ALERTS.append(alert)
    return current_event_alerts


@app.get("/api/v1/alerts", response_model=list[Alert])
def list_alerts():
    return ALERTS


@app.get("/api/v1/events", response_model=list[SecurityEvent])
def list_events():
    return EVENTS


@app.get("/api/v1/metrics")
def metrics():
    return {
        "total_events": len(EVENTS),
        "total_alerts": len(ALERTS),
        "open_alerts": sum(alert.status != "Closed" for alert in ALERTS),
    }
