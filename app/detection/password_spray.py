from collections import defaultdict, deque
from datetime import timedelta

from app.detection.brute_force import CandidateAlert, _event_evidence
from app.detection.scoring import score_password_spray
from app.models import AlertType, EventOutcome
from app.parsers.auth_log import ParsedAuthEvent


def detect_password_spray(
    events: list[ParsedAuthEvent],
    window_seconds: int,
    user_threshold: int,
) -> list[CandidateAlert]:
    alerts: list[CandidateAlert] = []
    windows: dict[tuple[str, str | None], deque[ParsedAuthEvent]] = defaultdict(deque)

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.outcome != EventOutcome.failed or not event.source_ip or not event.username:
            continue
        key = (event.source_ip, event.hostname)
        bucket = windows[key]
        bucket.append(event)
        cutoff = event.timestamp - timedelta(seconds=window_seconds)
        while bucket and bucket[0].timestamp < cutoff:
            bucket.popleft()

        current_events = list(bucket)
        usernames = sorted({candidate.username for candidate in current_events if candidate.username})
        if len(usernames) < user_threshold:
            continue

        severity, confidence = score_password_spray(len(current_events), len(usernames), window_seconds)
        first_seen = current_events[0].timestamp
        last_seen = current_events[-1].timestamp
        dedupe_key = f"{AlertType.password_spray}:{event.source_ip}:{event.hostname}:{first_seen.isoformat()}:{last_seen.isoformat()}"
        alerts.append(
            CandidateAlert(
                alert_type=AlertType.password_spray,
                severity=severity.value,
                confidence=confidence,
                source_ip=event.source_ip,
                target_hostname=event.hostname,
                affected_usernames=usernames,
                first_seen=first_seen,
                last_seen=last_seen,
                event_count=len(current_events),
                explanation=(
                    f"{event.source_ip} attempted failed SSH authentication against "
                    f"{len(usernames)} distinct usernames within {window_seconds} seconds."
                ),
                evidence=_event_evidence(current_events),
                dedupe_key=dedupe_key,
            )
        )
    return alerts
