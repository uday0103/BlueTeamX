import os
from collections import Counter
from datetime import datetime, timezone
from typing import Literal
import hmac

import psycopg
from psycopg.types.json import Jsonb
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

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
    version="1.1.0",
)

origins = [o.strip() for o in os.getenv(
    "CORS_ORIGINS", "https://blueteamx-dashboard.onrender.com"
).split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
)

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
API_KEY = os.getenv("BLUETEAMX_API_KEY", "").strip()
EVENTS: list[SecurityEvent] = []
ALERTS: list[Alert] = []


class AlertUpdate(BaseModel):
    status: Literal["New", "In Progress", "Closed"]


def require_api_key(x_api_key: str = Header(default="", alias="X-API-Key")) -> None:
    """Fail closed until an operator configures a server-side API key."""
    if not API_KEY:
        raise HTTPException(status_code=503, detail="Write access is disabled: configure BLUETEAMX_API_KEY")
    if not x_api_key or not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="A valid X-API-Key header is required")


def db_connection():
    if not DATABASE_URL:
        return None
    return psycopg.connect(DATABASE_URL, connect_timeout=10)


def load_persistent_state() -> None:
    if not DATABASE_URL:
        return
    with db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT payload FROM public.security_events ORDER BY timestamp")
            EVENTS[:] = [SecurityEvent.model_validate(row[0]) for row in cur.fetchall()]
            cur.execute("SELECT payload FROM public.security_alerts ORDER BY created_at")
            ALERTS[:] = [Alert.model_validate(row[0]) for row in cur.fetchall()]


@app.on_event("startup")
def startup_load_state():
    load_persistent_state()


def persist_events(events: list[SecurityEvent]) -> None:
    if not DATABASE_URL:
        return
    with db_connection() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """INSERT INTO public.security_events
                   (event_id, timestamp, source, host, payload)
                   VALUES (%s, %s, %s, %s, %s)""",
                [
                    (e.event_id, e.timestamp, e.source, e.host, Jsonb(e.model_dump(mode="json")))
                    for e in events
                ],
            )


def persist_alerts(alerts: list[Alert]) -> None:
    if not DATABASE_URL or not alerts:
        return
    with db_connection() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """INSERT INTO public.security_alerts
                   (alert_id, rule_id, severity, status, created_at, payload)
                   VALUES (%s, %s, %s, %s, %s, %s)
                   ON CONFLICT (alert_id) DO NOTHING""",
                [
                    (a.alert_id, a.rule_id, a.severity, a.status, a.created_at,
                     Jsonb(a.model_dump(mode="json")))
                    for a in alerts
                ],
            )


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
    persist_alerts(fresh)
    return fresh


@app.get("/")
def root():
    return {"name": "BlueTeamX", "status": "running", "version": "1.1.0"}


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "write_access": "enabled" if API_KEY else "locked",
        "storage": "supabase-postgres" if DATABASE_URL else "in-memory",
        "events": len(EVENTS),
        "alerts": len(ALERTS),
    }


@app.post("/api/v1/events", response_model=list[Alert])
def ingest_events(events: list[SecurityEvent], _auth: None = Depends(require_api_key)):
    if not 1 <= len(events) <= 1000:
        raise HTTPException(status_code=422, detail="Submit between 1 and 1000 events per batch")
    existing_ids = {event.event_id for event in EVENTS}
    incoming_ids = [event.event_id for event in events]
    if len(incoming_ids) != len(set(incoming_ids)) or any(eid in existing_ids for eid in incoming_ids):
        raise HTTPException(status_code=409, detail="Duplicate event_id in submitted batch or existing data")
    persist_events(events)
    EVENTS.extend(events)
    return evaluate_events()


@app.post("/api/v1/events/single", response_model=list[Alert])
def ingest_single_event(event: SecurityEvent, _auth: None = Depends(require_api_key)):
    if any(existing.event_id == event.event_id for existing in EVENTS):
        raise HTTPException(status_code=409, detail="Duplicate event_id")
    persist_events([event])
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
def update_alert(alert_id: str, update: AlertUpdate, _auth: None = Depends(require_api_key)):
    for alert in ALERTS:
        if alert.alert_id == alert_id:
            alert.status = update.status
            if DATABASE_URL:
                with db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """UPDATE public.security_alerts
                               SET status = %s, payload = %s WHERE alert_id = %s""",
                            (alert.status, Jsonb(alert.model_dump(mode="json")), alert.alert_id),
                        )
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
def clear_workspace(confirm: bool = False, _auth: None = Depends(require_api_key)):
    if not confirm:
        raise HTTPException(status_code=400, detail="Set confirm=true to clear all events and alerts")
    if DATABASE_URL:
        with db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM public.security_alerts")
                cur.execute("DELETE FROM public.security_events")
    EVENTS.clear()
    ALERTS.clear()
    return {"status": "cleared"}
