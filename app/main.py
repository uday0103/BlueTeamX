import os
from collections import Counter
from datetime import datetime, timezone
from uuid import uuid4
from typing import Literal
import hmac

import psycopg
from psycopg.types.json import Jsonb
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import httpx

from app.detection import run_detections
from app.models import Alert, SecurityEvent
from app.pcap import analyze_capture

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
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
API_KEY = os.getenv("BLUETEAMX_API_KEY", "").strip()
ADMIN_API_KEY = os.getenv("BLUETEAMX_ADMIN_API_KEY", "").strip()
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_PUBLISHABLE_KEY = os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip()
EVENTS: list[SecurityEvent] = []
ALERTS: list[Alert] = []
INCIDENTS: list[dict] = []

class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=10000)
    severity: Literal["Critical", "High", "Medium", "Low"] = "Medium"
    assignee: str | None = Field(default=None, max_length=128)
    alert_ids: list[str] = Field(default_factory=list, max_length=100)

class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    severity: Literal["Critical", "High", "Medium", "Low"] | None = None
    status: Literal["Open", "Investigating", "Contained", "Resolved", "Closed"] | None = None
    assignee: str | None = Field(default=None, max_length=128)

class IncidentNote(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class AlertUpdate(BaseModel):
    status: Literal["New", "In Progress", "Closed"]


async def authenticated_user(authorization: str = Header(default="", alias="Authorization")) -> dict | None:
    """Validate Supabase access tokens through Auth; never trust client-supplied role fields."""
    if not authorization.startswith("Bearer "):
        return None
    if not SUPABASE_URL or not SUPABASE_PUBLISHABLE_KEY:
        raise HTTPException(status_code=503, detail="Supabase Auth is not configured on the API")
    token = authorization[7:].strip()
    if not token or len(token) > 8192:
        raise HTTPException(status_code=401, detail="Invalid bearer token")
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(
                f"{SUPABASE_URL}/auth/v1/user",
                headers={"apikey": SUPABASE_PUBLISHABLE_KEY, "Authorization": f"Bearer {token}"},
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="Authentication service temporarily unavailable") from exc
    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    user = response.json()
    app_metadata = user.get("app_metadata") or {}
    role = app_metadata.get("role", "analyst")
    if role not in ("analyst", "admin"):
        raise HTTPException(status_code=403, detail="This account has no BlueTeamX role")
    return {"id": user.get("id"), "email": user.get("email"), "role": role}


async def require_api_key(
    x_api_key: str = Header(default="", alias="X-API-Key"),
    authorization: str = Header(default="", alias="Authorization"),
) -> dict:
    """Accept a verified Supabase analyst/admin session or the legacy collector key."""
    if authorization.startswith("Bearer "):
        user = await authenticated_user(authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="A valid session is required")
        return user
    valid_operator = bool(API_KEY) and bool(x_api_key) and hmac.compare_digest(x_api_key, API_KEY)
    valid_admin = bool(ADMIN_API_KEY) and bool(x_api_key) and hmac.compare_digest(x_api_key, ADMIN_API_KEY)
    if valid_operator or valid_admin:
        return {"id": "service-key", "email": None, "role": "admin" if valid_admin else "analyst"}
    if not API_KEY and not ADMIN_API_KEY and not SUPABASE_URL:
        raise HTTPException(status_code=503, detail="Write access is disabled: configure Supabase Auth or an operator key")
    raise HTTPException(status_code=401, detail="A valid Supabase session or operator API key is required")


async def require_admin_key(
    x_api_key: str = Header(default="", alias="X-API-Key"),
    authorization: str = Header(default="", alias="Authorization"),
) -> dict:
    """Require a verified Supabase admin claim or the separately configured admin key."""
    if authorization.startswith("Bearer "):
        user = await authenticated_user(authorization)
        if user and user["role"] == "admin":
            return user
        raise HTTPException(status_code=403, detail="Administrator role required")
    if ADMIN_API_KEY and x_api_key and hmac.compare_digest(x_api_key, ADMIN_API_KEY):
        return {"id": "admin-service-key", "email": None, "role": "admin"}
    if not ADMIN_API_KEY:
        raise HTTPException(status_code=503, detail="Admin actions are disabled: configure Supabase Auth or BLUETEAMX_ADMIN_API_KEY")
    raise HTTPException(status_code=403, detail="Administrator authorization required")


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
            cur.execute("""SELECT incident_id,title,description,severity,status,assignee,alert_ids,event_ids,analyst_notes,created_at,updated_at,closed_at FROM public.security_incidents ORDER BY created_at DESC""")
            columns = [d.name for d in cur.description]
            INCIDENTS[:] = [dict(zip(columns, row)) for row in cur.fetchall()]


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
    candidates = run_detections(EVENTS)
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



def persist_incident(incident: dict) -> None:
    if not DATABASE_URL:
        return
    with db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""INSERT INTO public.security_incidents (incident_id,title,description,severity,status,assignee,alert_ids,event_ids,analyst_notes,created_at,updated_at,closed_at) VALUES (%(incident_id)s,%(title)s,%(description)s,%(severity)s,%(status)s,%(assignee)s,%(alert_ids)s,%(event_ids)s,%(analyst_notes)s,%(created_at)s,%(updated_at)s,%(closed_at)s) ON CONFLICT (incident_id) DO UPDATE SET title=EXCLUDED.title,description=EXCLUDED.description,severity=EXCLUDED.severity,status=EXCLUDED.status,assignee=EXCLUDED.assignee,alert_ids=EXCLUDED.alert_ids,event_ids=EXCLUDED.event_ids,analyst_notes=EXCLUDED.analyst_notes,updated_at=EXCLUDED.updated_at,closed_at=EXCLUDED.closed_at""", {**incident, "analyst_notes": Jsonb(incident["analyst_notes"])})

def make_incident(payload: IncidentCreate) -> dict:
    linked = [a for a in ALERTS if a.alert_id in payload.alert_ids]
    if len(linked) != len(set(payload.alert_ids)):
        raise HTTPException(status_code=404, detail="One or more linked alerts were not found")
    now = datetime.now(timezone.utc)
    incident = {"incident_id": f"INC-{uuid4().hex[:10].upper()}", "title": payload.title, "description": payload.description, "severity": payload.severity, "status": "Open", "assignee": payload.assignee, "alert_ids": payload.alert_ids, "event_ids": sorted({eid for a in linked for eid in a.event_ids}), "analyst_notes": [], "created_at": now, "updated_at": now, "closed_at": None}
    persist_incident(incident)
    INCIDENTS.insert(0, incident)
    return incident

@app.get("/")
def root():
    return {"name": "BlueTeamX", "status": "running", "version": "1.1.0"}


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "write_access": "enabled" if (API_KEY or ADMIN_API_KEY) else "locked",
        "admin_actions": "enabled" if ADMIN_API_KEY else "disabled",
        "storage": "supabase-postgres" if DATABASE_URL else "in-memory",
        "events": len(EVENTS),
        "alerts": len(ALERTS),
        "incidents": len(INCIDENTS),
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
    _auth: dict = Depends(require_api_key),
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
    _auth: dict = Depends(require_api_key),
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



@app.get("/api/v1/incidents")
def list_incidents(status: str | None = None, severity: str | None = None, search: str | None = None, limit: int = Query(default=500, ge=1, le=2000), _auth: dict = Depends(require_api_key)):
    result = INCIDENTS
    if status: result = [i for i in result if i["status"] == status]
    if severity: result = [i for i in result if i["severity"] == severity]
    if search:
        needle = search.casefold()
        result = [i for i in result if needle in (i["title"] + " " + i["description"] + " " + i["incident_id"]).casefold()]
    return result[:limit]

@app.post("/api/v1/incidents")
def create_incident(payload: IncidentCreate, _auth: None = Depends(require_api_key)):
    return make_incident(payload)

@app.post("/api/v1/alerts/{alert_id}/incident")
def create_incident_from_alert(alert_id: str, _auth: None = Depends(require_api_key)):
    alert = next((a for a in ALERTS if a.alert_id == alert_id), None)
    if alert is None: raise HTTPException(status_code=404, detail="Alert not found")
    existing = next((i for i in INCIDENTS if alert_id in i["alert_ids"] and i["status"] != "Closed"), None)
    if existing: return existing
    sev = alert.severity if alert.severity != "Informational" else "Low"
    return make_incident(IncidentCreate(title=alert.title, description=alert.description, severity=sev, alert_ids=[alert_id]))

@app.patch("/api/v1/incidents/{incident_id}")
def update_incident(incident_id: str, update: IncidentUpdate, _auth: None = Depends(require_api_key)):
    incident = next((i for i in INCIDENTS if i["incident_id"] == incident_id), None)
    if incident is None: raise HTTPException(status_code=404, detail="Incident not found")
    changes = update.model_dump(exclude_unset=True)
    if not changes: raise HTTPException(status_code=422, detail="Provide at least one field to update")
    incident.update(changes)
    incident["updated_at"] = datetime.now(timezone.utc)
    incident["closed_at"] = incident["updated_at"] if incident["status"] in ("Resolved", "Closed") else None
    persist_incident(incident)
    return incident

@app.post("/api/v1/incidents/{incident_id}/notes")
def add_incident_note(incident_id: str, payload: IncidentNote, _auth: None = Depends(require_api_key)):
    incident = next((i for i in INCIDENTS if i["incident_id"] == incident_id), None)
    if incident is None: raise HTTPException(status_code=404, detail="Incident not found")
    incident["analyst_notes"].append({"note": payload.note, "created_at": datetime.now(timezone.utc).isoformat()})
    incident["updated_at"] = datetime.now(timezone.utc)
    persist_incident(incident)
    return incident


@app.post("/api/v1/pcap/analyze")
async def analyze_pcap(file: UploadFile = File(...), _auth: None = Depends(require_api_key)):
    filename = (file.filename or "").lower()
    if not filename.endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=415, detail="Upload a .pcap, .pcapng or .cap file")
    data = await file.read(20 * 1024 * 1024 + 1)
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Capture exceeds the 20 MiB upload limit")
    try:
        return analyze_capture(data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        await file.close()


@app.get("/api/v1/rules")
def list_detection_rules(_auth: dict = Depends(require_api_key)):
    """Expose enabled rules and their analyst-facing MITRE mappings."""
    return [
        {
            "rule_id": "BTX-AUTH-001",
            "name": "Possible brute-force activity",
            "severity": "High",
            "mitre_attack": ["T1110"],
            "description": "Five or more authentication failures for one username from one source IP within five minutes.",
        },
        {
            "rule_id": "BTX-PROC-001",
            "name": "Suspicious process execution",
            "severity": "High",
            "mitre_attack": ["T1059"],
            "description": "Known suspicious process names or encoded PowerShell command indicators.",
        },
        {
            "rule_id": "BTX-IOC-001",
            "name": "Known IOC observed",
            "severity": "High",
            "mitre_attack": ["T1071"],
            "description": "Source or destination IP matches the configured BLUETEAMX_IOCS list.",
        },
        {
            "rule_id": "BTX-NET-001",
            "name": "Possible port/network scan",
            "severity": "Medium",
            "mitre_attack": ["T1046"],
            "description": "One source IP attempts connections to ten or more distinct destination IPs.",
        },
        {
            "rule_id": "BTX-ID-001",
            "name": "Privileged account or group change",
            "severity": "High",
            "mitre_attack": ["T1098", "T1078"],
            "description": "Normalized privileged-group membership or privilege-grant event.",
        },
        {
            "rule_id": "BTX-LAT-001",
            "name": "Remote execution utility observed",
            "severity": "Medium",
            "mitre_attack": ["T1021", "T1569"],
            "description": "PsExec, WMIC or WinRS observed with process-creation or remote-execution telemetry.",
        },
        {
            "rule_id": "BTX-DNS-001",
            "name": "Unusually long DNS query label",
            "severity": "Medium",
            "mitre_attack": ["T1071.004"],
            "description": "DNS query contains a label of at least 45 characters; analyst validation required.",
        },
    ]


@app.get("/api/v1/metrics")
def metrics(_auth: dict = Depends(require_api_key)):
    by_severity = Counter(a.severity for a in ALERTS)
    by_status = Counter(a.status for a in ALERTS)
    by_source = Counter(e.source for e in EVENTS)
    return {
        "total_events": len(EVENTS),
        "total_alerts": len(ALERTS),
        "total_incidents": len(INCIDENTS),
        "open_alerts": sum(a.status != "Closed" for a in ALERTS),
        "events_by_source": dict(by_source),
        "alerts_by_severity": dict(by_severity),
        "alerts_by_status": dict(by_status),
        "last_event_at": max((e.timestamp for e in EVENTS), default=None),
    }


@app.delete("/api/v1/data")
def clear_workspace(confirm: bool = False, _auth: None = Depends(require_admin_key)):
    if not confirm:
        raise HTTPException(status_code=400, detail="Set confirm=true to clear all events, alerts and incidents")
    if DATABASE_URL:
        with db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM public.security_alerts")
                cur.execute("DELETE FROM public.security_events")
                cur.execute("DELETE FROM public.security_incidents")
    EVENTS.clear()
    ALERTS.clear()
    INCIDENTS.clear()
    return {"status": "cleared"}
