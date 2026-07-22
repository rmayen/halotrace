from datetime import UTC, datetime

from app.models import Alert, AlertType, Severity
from app.services.incident_service import correlate_alerts


def test_correlates_related_alerts(db_session) -> None:
    first = Alert(
        alert_type=AlertType.brute_force,
        severity=Severity.medium,
        confidence=0.75,
        source_ip="203.0.113.10",
        target_hostname="lab-host",
        affected_usernames=["root"],
        first_seen=datetime(2026, 7, 21, 10, 0, tzinfo=UTC),
        last_seen=datetime(2026, 7, 21, 10, 2, tzinfo=UTC),
        event_count=5,
        explanation="test",
        evidence=[],
        dedupe_key="one",
    )
    second = Alert(
        alert_type=AlertType.brute_force,
        severity=Severity.high,
        confidence=0.82,
        source_ip="203.0.113.10",
        target_hostname="lab-host",
        affected_usernames=["root", "admin"],
        first_seen=datetime(2026, 7, 21, 10, 5, tzinfo=UTC),
        last_seen=datetime(2026, 7, 21, 10, 6, tzinfo=UTC),
        event_count=10,
        explanation="test",
        evidence=[],
        dedupe_key="two",
    )
    db_session.add_all([first, second])
    db_session.flush()

    incidents = correlate_alerts(db_session, [first, second])

    assert len(incidents) == 1
    assert incidents[0].severity == Severity.high
    assert incidents[0].affected_usernames == ["admin", "root"]
