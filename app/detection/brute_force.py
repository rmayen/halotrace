from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta

from app.detection.scoring import score_brute_force
from app.models import AlertType, EventOutcome, Severity
from app.parsers.auth_log import ParsedAuthEvent


@dataclass(frozen=True)
class CandidateAlert:
    alert_type: AlertType
    severity: Severity
    confidence: float
    source_ip: str
    target_hostname: str | None
    affected_usernames: list[str]
    first_seen: object
    last_seen: object
    event_count: int
    explanation: str
    evidence: list[dict]
    dedupe_key: str


def _event_evidence(events: list[ParsedAuthEvent]) -> list[dict]:
    return [
        {
            "timestamp": event.timestamp.isoformat(),
            "username": event.username,
            "source_ip": event.source_ip,
            "hostname": event.hostname,
            "message": event.message,
        }
        for event in events[:25]
    ]


def detect_brute_force(
    events: list[ParsedAuthEvent],
    window_seconds: int,
    failure_threshold: int,
) -> list[CandidateAlert]:
    alerts: list[CandidateAlert] = []
    windows: dict[tuple[str, str | None], deque[ParsedAuthEvent]] = defaultdict(deque)

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.outcome != EventOutcome.failed or not event.source_ip:
            continue
        key = (event.source_ip, event.hostname)
        bucket = windows[key]
        bucket.append(event)
        cutoff = event.timestamp - timedelta(seconds=window_seconds)
        while bucket and bucket[0].timestamp < cutoff:
            bucket.popleft()

        if len(bucket) < failure_threshold:
            continue

        current_events = list(bucket)
        usernames = sorted({candidate.username for candidate in current_events if candidate.username})
        if len(usernames) >= failure_threshold and len(current_events) == len(usernames):
            continue

        severity, confidence = score_brute_force(len(current_events), len(usernames), window_seconds)
        first_seen = current_events[0].timestamp
        last_seen = current_events[-1].timestamp
        dedupe_key = f"{AlertType.brute_force}:{event.source_ip}:{event.hostname}:{first_seen.isoformat()}:{last_seen.isoformat()}"
        alerts.append(
            CandidateAlert(
                alert_type=AlertType.brute_force,
                severity=severity,
                confidence=confidence,
                source_ip=event.source_ip,
                target_hostname=event.hostname,
                affected_usernames=usernames,
                first_seen=first_seen,
                last_seen=last_seen,
                event_count=len(current_events),
                explanation=(
                    f"{len(current_events)} failed SSH login attempts from {event.source_ip} "
                    f"against {len(usernames)} account(s) within {window_seconds} seconds."
                ),
                evidence=_event_evidence(current_events),
                dedupe_key=dedupe_key,
            )
        )
    return alerts
