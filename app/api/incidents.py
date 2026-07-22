from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.dependencies import get_db
from app.models import Incident, IncidentAlert, IncidentStatus, Severity
from app.schemas import AnalystNoteCreate, IncidentRead, IncidentStatusUpdate, NoteRead
from app.services.incident_service import add_note, get_incident, update_status

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


def _incident_read(incident: Incident) -> IncidentRead:
    return IncidentRead(
        id=incident.id,
        title=incident.title,
        status=incident.status,
        severity=incident.severity,
        source_ip=incident.source_ip,
        target_hostname=incident.target_hostname,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        affected_usernames=incident.affected_usernames,
        summary=incident.summary,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        alert_ids=[link.alert_id for link in incident.alerts],
        notes=incident.notes,
        status_history=incident.status_history,
    )


@router.get("", response_model=list[IncidentRead])
def list_incidents(
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = None,
    source_ip: str | None = Query(default=None, max_length=128),
    search: str | None = Query(default=None, max_length=255),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=250),
    db: Session = Depends(get_db),
) -> list[IncidentRead]:
    stmt = (
        select(Incident)
        .options(
            selectinload(Incident.alerts).selectinload(IncidentAlert.alert),
            selectinload(Incident.notes),
            selectinload(Incident.status_history),
        )
        .order_by(Incident.updated_at.desc())
        .limit(limit)
    )
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if source_ip:
        stmt = stmt.where(Incident.source_ip == source_ip)
    if since:
        stmt = stmt.where(Incident.last_seen >= since)
    if until:
        stmt = stmt.where(Incident.first_seen <= until)
    if search:
        like = f"%{search}%"
        stmt = stmt.where(Incident.title.ilike(like) | Incident.summary.ilike(like) | Incident.source_ip.ilike(like))
    return [_incident_read(incident) for incident in db.scalars(stmt).all()]


@router.get("/{incident_id}", response_model=IncidentRead)
def read_incident(incident_id: int, db: Session = Depends(get_db)) -> IncidentRead:
    incident = get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    return _incident_read(incident)


@router.patch("/{incident_id}/status", response_model=IncidentRead)
def patch_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
) -> IncidentRead:
    incident = get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    update_status(db, incident, payload.status, payload.changed_by, payload.reason)
    db.commit()
    refreshed = get_incident(db, incident_id)
    assert refreshed is not None
    return _incident_read(refreshed)


@router.post("/{incident_id}/notes", response_model=NoteRead, status_code=status.HTTP_201_CREATED)
def post_note(
    incident_id: int,
    payload: AnalystNoteCreate,
    db: Session = Depends(get_db),
) -> NoteRead:
    incident = get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    note = add_note(db, incident, payload.author, payload.note)
    db.commit()
    db.refresh(note)
    return note
