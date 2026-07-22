from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.brute_force import CandidateAlert
from app.models import Alert, AuthEvent
from app.parsers.auth_log import ParsedAuthEvent


def store_auth_events(db: Session, events: list[ParsedAuthEvent]) -> list[AuthEvent]:
    records = [
        AuthEvent(
            timestamp=event.timestamp,
            hostname=event.hostname,
            service=event.service,
            outcome=event.outcome,
            username=event.username,
            source_ip=event.source_ip,
            raw_line=event.raw_line,
            message=event.message,
        )
        for event in events
    ]
    db.add_all(records)
    db.flush()
    return records


def create_alerts(db: Session, candidates: list[CandidateAlert]) -> list[Alert]:
    created: list[Alert] = []
    for candidate in candidates:
        existing = db.scalar(select(Alert).where(Alert.dedupe_key == candidate.dedupe_key))
        if existing:
            continue
        alert = Alert(
            alert_type=candidate.alert_type,
            severity=candidate.severity,
            confidence=candidate.confidence,
            source_ip=candidate.source_ip,
            target_hostname=candidate.target_hostname,
            affected_usernames=candidate.affected_usernames,
            first_seen=candidate.first_seen,
            last_seen=candidate.last_seen,
            event_count=candidate.event_count,
            explanation=candidate.explanation,
            evidence=candidate.evidence,
            dedupe_key=candidate.dedupe_key,
        )
        db.add(alert)
        db.flush()
        created.append(alert)
    return created
