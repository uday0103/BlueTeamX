import os
from collections import Counter
from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.detection import (
    detect_brute_force,
    detect_ioc_match,
    detect_port_scan,
    detect_suspicious_process,
)
from app.models import Alert, SecurityEvent

app = FastAPI(
    title="BlueTeamX API",
    description="SOC event ingestion, explainable detections and alert triage",
    version="1.0.0",
)

origins = [o.strip() for o in os.getenv(
    "CORS_ORIGINS", "https://blueteamx-dashboard.onrender.com"
).split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type"],
)

# Runtime memory only. For durable retention across Render restarts, configure a database.
EVENTS: list[SecurityEvent] = []
ALERTS: list[Alert] = []


class AlertUpdate(BaseModel):
    status: Literal["New", "In Progress", "Closed"]


def evaluate_events() -> list[Alert]:
    candidates = (
        detect_brute_force(EVENTS)
        + detect_suspicious_process(EVENTS)
        + detect_ioc_match(EVENTS)
        + detect_port_scan(EVENTS)
    )
    existing = {(a.rule_id, tuple(a.event_ids)) for a in ALERTS}
    fresh = []
    seen = set()
    for alert in candidates:
        signature = (alert.rule_id, tuple(alert.event_ids))
        if signature not in existing and signature not in seen:
            fresh.append(alert)
            seen.add(signature)
    ALERTS.extend(fresh)
    return fresh


@app.get("/")
def root():
    return {"name": "BlueTeamX", "status": "running", "version": "1.0.0"}


@app.get("/health")
def health():
    return {"status": "healthy", "events": len(EVENTS), "alerts": len(ALERTS)}


@app.post("/api/v1/events", response_model=list[Alert])
def ingest_events(events: list[SecurityEvent]):\n    if not 1 <= len(events) <= 1000:\n        raise HTTPException(status_code=422, detail="Submit between 1 and 1000 events per batch")
    existing_ids = {event.event_id for event in EVENTS}
    incoming_ids = [event.event_id for event in events]
    if len(incoming_ids) != len(set(incoming_ids)) or any(eid in existing_ids for eid in incoming_ids):
        raise HTTPException(status_code=409, detail="Duplicate event_id in submitted batch or existing data")
    EVENTS.extend(events)
    return evaluate_events()


@app.post("/api/v1/events/single", response_model=list[Alert])
def ingest_single_event(event: SecurityEvent):
    if any(existing.event_id == event.event_id for existing in EVENTS):
        raise HTTPException(status_code=409, detail="Duplicate event_id")
    EVENTS.append(event)
    return evaluate_events()


@app.get("/api/v1/events", response_model=list[SecurityEvent])
def list_events(
    search: str | None = None,
    source: str | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
):
    result = EVENTS
    if source:
        result = [e for e in result if e.source == source]
    if search:
        needle = search.casefold()
        result = [e for e in result if needle in " ".join([
            e.host, e.event_type, e.username or "", e.process_name or "",
            str(e.source_ip or ""), str(e.destination_ip or ""), e.domain or ""
        ]).casefold()]
    return sorted(result, key=lambda e: e.timestamp, reverse=True)[:limit]


@app.get("/api/v1/alerts", response_model=list[Alert])
def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
):
    result = ALERTS
    if status:
        result = [a for a in result if a.status == status]
    if severity:
        result = [a for a in result if a.severity == severity]
    if search:
        needle = search.casefold()
        result = [a for a in result if needle in
                  (a.title + " " + a.description + " " + a.rule_id).casefold()]
    return sorted(result, key=lambda a: a.created_at, reverse=True)[:limit]


@app.patch("/api/v1/alerts/{alert_id}")
def update_alert(alert_id: str, update: AlertUpdate):
    for alert in ALERTS:
        if alert.alert_id == alert_id:
            alert.status = update.status
            return alert
    raise HTTPException(status_code=404, detail="Alert not found")


@app.get("/api/v1/metrics")
def metrics():
    by_severity = Counter(a.severity for a in ALERTS)
    by_status = Counter(a.status for a in ALERTS)
    by_source = Counter(e.source for e in EVENTS)
    return {
        "total_events": len(EVENTS),
        "total_alerts": len(ALERTS),
        "open_alerts": sum(a.status != "Closed" for a in ALERTS),
        "events_by_source": dict(by_source),
        "alerts_by_severity": dict(by_severity),
        "alerts_by_status": dict(by_status),
        "last_event_at": max((e.timestamp for e in EVENTS), default=None),
    }


@app.delete("/api/v1/data")
def clear_workspace(confirm: bool = False):
    if not confirm:
        raise HTTPException(status_code=400, detail="Set confirm=true to clear all events and alerts")
    EVENTS.clear()
    ALERTS.clear()
    return {"status": "cleared"}
