from datetime import UTC, datetime

from app.models import Alert, AlertType, IncidentStatus, Severity
from app.services.incident_service import correlate_alerts


def test_health_security_headers(client) -> None:
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_ingest_text_creates_alert_and_incident(client) -> None:
    lines = "\n".join(
        [
            f"Jul 21 10:00:0{i} lab sshd[10{i}]: Failed password for root from 203.0.113.10 port 4900{i} ssh2"
            for i in range(5)
        ]
    )

    response = client.post("/api/ingest/text", json={"log_text": lines})

    assert response.status_code == 200
    body = response.json()
    assert body["parsed_events"] == 5
    assert body["alerts_created"] == 1
    assert body["incidents_updated"] == 1


def test_malformed_json_returns_validation_error(client) -> None:
    response = client.post("/api/ingest/text", content="{bad json", headers={"content-type": "application/json"})

    assert response.status_code == 422


def test_unsupported_upload_file_type(client) -> None:
    response = client.post(
        "/api/ingest/upload",
        files={"file": ("auth.csv", b"sample", "text/plain")},
    )

    assert response.status_code == 415


def test_oversized_upload(client, monkeypatch) -> None:
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "max_upload_bytes", 4)

    response = client.post(
        "/api/ingest/upload",
        files={"file": ("auth.log", b"12345", "text/plain")},
    )

    assert response.status_code == 413


def test_rate_limiting(client, monkeypatch) -> None:
    from app.config import get_settings
    from app.dependencies import _ingest_requests

    _ingest_requests.clear()
    settings = get_settings()
    monkeypatch.setattr(settings, "ingest_rate_limit", 1)

    payload = {"log_text": "bad line"}
    assert client.post("/api/ingest/text", json=payload).status_code == 200
    assert client.post("/api/ingest/text", json=payload).status_code == 429


def test_incident_status_update_and_note(client, db_session) -> None:
    alert = Alert(
        alert_type=AlertType.brute_force,
        severity=Severity.medium,
        confidence=0.7,
        source_ip="203.0.113.10",
        target_hostname="lab",
        affected_usernames=["root"],
        first_seen=datetime(2026, 7, 21, 10, 0, tzinfo=UTC),
        last_seen=datetime(2026, 7, 21, 10, 1, tzinfo=UTC),
        event_count=5,
        explanation="test",
        evidence=[],
        dedupe_key="api-alert",
    )
    db_session.add(alert)
    db_session.flush()
    incident = correlate_alerts(db_session, [alert])[0]
    db_session.commit()

    status_response = client.patch(
        f"/api/incidents/{incident.id}/status",
        json={"status": IncidentStatus.investigating.value, "changed_by": "analyst", "reason": "reviewing"},
    )
    note_response = client.post(
        f"/api/incidents/{incident.id}/notes",
        json={"author": "analyst", "note": "Validated as lab activity."},
    )

    assert status_response.status_code == 200
    assert status_response.json()["status"] == IncidentStatus.investigating.value
    assert note_response.status_code == 201
    assert note_response.json()["note"] == "Validated as lab activity."


def test_alert_search_filter(client) -> None:
    client.post(
        "/api/ingest/text",
        json={
            "log_text": "\n".join(
                [
                    f"Jul 21 10:00:0{i} lab sshd[10{i}]: Failed password for root from 203.0.113.10 port 4900{i} ssh2"
                    for i in range(5)
                ]
            )
        },
    )

    response = client.get("/api/alerts", params={"severity": "medium", "search": "203.0.113.10"})

    assert response.status_code == 200
    assert len(response.json()) == 1
