from datetime import UTC, datetime, timedelta

from app.config import Settings
from app.detection.engine import detect_alerts
from app.models import AlertType, EventOutcome, Severity
from app.parsers.auth_log import ParsedAuthEvent


def make_event(offset: int, user: str, ip: str = "203.0.113.10") -> ParsedAuthEvent:
    return ParsedAuthEvent(
        timestamp=datetime(2026, 7, 21, 10, 0, tzinfo=UTC) + timedelta(seconds=offset),
        hostname="lab-host",
        service="sshd",
        outcome=EventOutcome.failed,
        username=user,
        source_ip=ip,
        raw_line="sample",
        message=f"Failed password for {user} from {ip}",
    )


def test_detects_brute_force() -> None:
    settings = Settings(failure_threshold=5, spray_user_threshold=5, detection_window_seconds=300)
    events = [make_event(i * 20, "root") for i in range(5)]

    alerts = detect_alerts(events, settings)

    assert len(alerts) == 1
    assert alerts[0].alert_type == AlertType.brute_force
    assert alerts[0].severity == Severity.medium
    assert alerts[0].confidence >= 0.6


def test_detects_password_spray_distinct_from_brute_force() -> None:
    settings = Settings(failure_threshold=5, spray_user_threshold=5, detection_window_seconds=300)
    events = [make_event(i * 10, user) for i, user in enumerate(["a", "b", "c", "d", "e"])]

    alerts = detect_alerts(events, settings)

    assert len(alerts) == 1
    assert alerts[0].alert_type == AlertType.password_spray
    assert alerts[0].affected_usernames == ["a", "b", "c", "d", "e"]


def test_window_boundary_is_inclusive() -> None:
    settings = Settings(failure_threshold=2, spray_user_threshold=5, detection_window_seconds=300)
    events = [make_event(0, "root"), make_event(300, "root")]

    alerts = detect_alerts(events, settings)

    assert len(alerts) == 1


def test_duplicate_suppression_keeps_one_candidate() -> None:
    settings = Settings(
        failure_threshold=3,
        spray_user_threshold=10,
        detection_window_seconds=300,
        alert_cooldown_seconds=900,
    )
    events = [make_event(i * 10, "root") for i in range(6)]

    alerts = detect_alerts(events, settings)

    assert len(alerts) == 1
    assert alerts[0].event_count == 6
