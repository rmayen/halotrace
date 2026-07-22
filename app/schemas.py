from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models import AlertType, IncidentStatus, Severity


class AuthEventRead(BaseModel):
    id: int
    timestamp: datetime
    hostname: str | None
    outcome: str
    username: str | None
    source_ip: str | None
    message: str | None

    model_config = ConfigDict(from_attributes=True)


class AlertRead(BaseModel):
    id: int
    alert_type: AlertType
    severity: Severity
    confidence: float
    source_ip: str
    target_hostname: str | None
    affected_usernames: list[str]
    first_seen: datetime
    last_seen: datetime
    event_count: int
    explanation: str
    evidence: list[dict]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NoteRead(BaseModel):
    id: int
    author: str
    note: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class StatusHistoryRead(BaseModel):
    id: int
    from_status: IncidentStatus | None
    to_status: IncidentStatus
    changed_by: str
    reason: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentRead(BaseModel):
    id: int
    title: str
    status: IncidentStatus
    severity: Severity
    source_ip: str | None
    target_hostname: str | None
    first_seen: datetime
    last_seen: datetime
    affected_usernames: list[str]
    summary: str
    created_at: datetime
    updated_at: datetime
    alert_ids: list[int] = Field(default_factory=list)
    notes: list[NoteRead] = Field(default_factory=list)
    status_history: list[StatusHistoryRead] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    changed_by: str = Field(default="analyst", min_length=1, max_length=100)
    reason: str | None = Field(default=None, max_length=1_000)


class AnalystNoteCreate(BaseModel):
    author: str = Field(default="analyst", min_length=1, max_length=100)
    note: str = Field(min_length=1, max_length=5_000)


class IngestTextRequest(BaseModel):
    log_text: str = Field(min_length=1, max_length=262_144)


class IngestResponse(BaseModel):
    parsed_events: int
    ignored_lines: int
    alerts_created: int
    incidents_updated: int
