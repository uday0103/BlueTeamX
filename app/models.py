from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, IPvAnyAddress


class SecurityEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source: Literal["windows", "sysmon", "linux", "firewall", "dns", "network", "simulation"]
    event_type: str = Field(min_length=2, max_length=100)
    host: str = Field(min_length=1, max_length=255)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    username: str | None = Field(default=None, max_length=128)
    process_name: str | None = Field(default=None, max_length=255)
    command_line: str | None = Field(default=None, max_length=2048)
    file_hash: str | None = Field(default=None, max_length=128)
    domain: str | None = Field(default=None, max_length=253)
    data_origin: Literal["real", "simulated"] = "simulated"
    details: dict[str, Any] = Field(default_factory=dict)


class Alert(BaseModel):
    alert_id: str = Field(default_factory=lambda: str(uuid4()))
    rule_id: str
    title: str
    description: str
    severity: Literal["Critical", "High", "Medium", "Low", "Informational"]
    mitre_attack: list[str] = Field(default_factory=list)
    event_ids: list[str]
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: Literal["New", "In Progress", "Closed"] = "New"
