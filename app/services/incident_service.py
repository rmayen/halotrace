from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.detection.scoring import max_severity
from app.models import (
    Alert,
    AnalystNote,
    AuditLog,
    Incident,
    IncidentAlert,
    IncidentStatus,
    StatusHistory,
)

CORRELATION_WINDOW_SECONDS = 1_800


def _overlaps(left: list[str], right: list[str]) -> bool:
    return bool(set(left).intersection(right))


def _incident_summary(alert: Alert) -> str:
    return (
        f"Related {alert.alert_type.value} alert from {alert.source_ip} "
        f"affecting {len(alert.affected_usernames)} username(s)."
    )


def _find_related_incident(db: Session, alert: Alert) -> Incident | None:
    earliest = alert.first_seen - timedelta(seconds=CORRELATION_WINDOW_SECONDS)
    latest = alert.last_seen + timedelta(seconds=CORRELATION_WINDOW_SECONDS)
    candidates = db.scalars(
        select(Incident)
        .where(Incident.source_ip == alert.source_ip)
        .where(Incident.target_hostname == alert.target_hostname)
        .where(Incident.last_seen >= earliest)
        .where(Incident.first_seen <= latest)
        .where(Incident.status.in_([IncidentStatus.open, IncidentStatus.investigating]))
    ).all()
    for incident in candidates:
        if _overlaps(incident.affected_usernames, alert.affected_usernames) or not incident.affected_usernames:
            return incident
    return candidates[0] if candidates else None


def correlate_alerts(db: Session, alerts: list[Alert]) -> list[Incident]:
    touched: list[Incident] = []
    for alert in alerts:
        incident = _find_related_incident(db, alert)
        if incident is None:
            incident = Incident(
                title=f"{alert.alert_type.value.replace('_', ' ').title()} from {alert.source_ip}",
                status=IncidentStatus.open,
                severity=alert.severity,
                source_ip=alert.source_ip,
                target_hostname=alert.target_hostname,
                first_seen=alert.first_seen,
                last_seen=alert.last_seen,
                affected_usernames=alert.affected_usernames,
                summary=_incident_summary(alert),
            )
            db.add(incident)
            db.flush()
            db.add(
                StatusHistory(
                    incident_id=incident.id,
                    from_status=None,
                    to_status=IncidentStatus.open,
                    changed_by="system",
                    reason="Incident opened by detection correlation.",
                )
            )
        else:
            incident.first_seen = min(incident.first_seen, alert.first_seen)
            incident.last_seen = max(incident.last_seen, alert.last_seen)
            incident.severity = max_severity([incident.severity, alert.severity])
            incident.affected_usernames = sorted(set(incident.affected_usernames + alert.affected_usernames))
            incident.summary = _incident_summary(alert)

        exists = db.scalar(
            select(IncidentAlert).where(
                IncidentAlert.incident_id == incident.id,
                IncidentAlert.alert_id == alert.id,
            )
        )
        if not exists:
            db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))
        if incident not in touched:
            touched.append(incident)
    db.flush()
    return touched


def get_incident(db: Session, incident_id: int) -> Incident | None:
    return db.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(
            selectinload(Incident.alerts).selectinload(IncidentAlert.alert),
            selectinload(Incident.notes),
            selectinload(Incident.status_history),
        )
    )


def update_status(
    db: Session,
    incident: Incident,
    status: IncidentStatus,
    changed_by: str,
    reason: str | None,
) -> Incident:
    previous = incident.status
    incident.status = status
    db.add(
        StatusHistory(
            incident_id=incident.id,
            from_status=previous,
            to_status=status,
            changed_by=changed_by,
            reason=reason,
        )
    )
    db.add(
        AuditLog(
            action="incident.status_updated",
            actor=changed_by,
            resource_type="incident",
            resource_id=incident.id,
            details={"from_status": previous.value, "to_status": status.value, "reason": reason},
        )
    )
    db.flush()
    return incident


def add_note(db: Session, incident: Incident, author: str, note_text: str) -> AnalystNote:
    note = AnalystNote(incident_id=incident.id, author=author, note=note_text)
    db.add(note)
    db.add(
        AuditLog(
            action="incident.note_added",
            actor=author,
            resource_type="incident",
            resource_id=incident.id,
            details={"note_length": len(note_text)},
        )
    )
    db.flush()
    return note
