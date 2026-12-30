import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.detection import (
    detect_brute_force,
    detect_ioc_match,
    detect_port_scan,
    detect_suspicious_process,
)
from app.models import Alert, SecurityEvent

app = FastAPI(
    title="BlueTeamX API",
    description="Practical SOC monitoring and threat-detection MVP",
    version="0.1.0",
)

# Configure comma-separated frontend origins in CORS_ORIGINS.
# Wildcard is the demo default; do not use it with credentialed authentication.
origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "*").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)

EVENTS: list[SecurityEvent] = []
ALERTS: list[Alert] = []


@app.get("/")
def root():
    return {"name": "BlueTeamX", "status": "running", "version": "0.1.0"}


@app.get("/health")
def health():
    return {"status": "healthy"}


def evaluate_new_event(event: SecurityEvent) -> list[Alert]:
    """Evaluate new-event rules and batch rules, then suppress duplicate findings."""
    candidates = (
        detect_suspicious_process([event])
        + detect_ioc_match([event])
        + detect_port_scan(EVENTS)
        + detect_brute_force(EVENTS)
    )
    existing = {(a.rule_id, tuple(a.event_ids)) for a in ALERTS}
    unique: dict[tuple[str, tuple[str, ...]], Alert] = {}
    for alert in candidates:
        signature = (alert.rule_id, tuple(alert.event_ids))
        if signature not in existing:
            unique[signature] = alert
    return list(unique.values())


@app.post("/api/v1/events", response_model=list[Alert])
def ingest_event(event: SecurityEvent):
    if any(existing.event_id == event.event_id for existing in EVENTS):
        raise HTTPException(status_code=409, detail="Duplicate event_id")

    EVENTS.append(event)
    new_alerts = evaluate_new_event(event)
    ALERTS.extend(new_alerts)
    return new_alerts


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
