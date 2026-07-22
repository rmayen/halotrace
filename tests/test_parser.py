from app.models import EventOutcome
from app.parsers.auth_log import parse_auth_log_line, parse_auth_log_text


def test_failed_password_parsing() -> None:
    event = parse_auth_log_line(
        "Jul 21 10:00:01 host-a sshd[1001]: Failed password for root from 203.0.113.10 port 49152 ssh2",
        default_year=2026,
    )

    assert event is not None
    assert event.outcome == EventOutcome.failed
    assert event.username == "root"
    assert event.source_ip == "203.0.113.10"
    assert event.hostname == "host-a"


def test_invalid_user_parsing() -> None:
    event = parse_auth_log_line(
        "Jul 21 10:00:01 host-a sshd[1001]: Invalid user oracle from 203.0.113.11 port 49152",
        default_year=2026,
    )

    assert event is not None
    assert event.outcome == EventOutcome.failed
    assert event.username == "oracle"


def test_successful_login_ipv6_parsing() -> None:
    event = parse_auth_log_line(
        "Jul 21 10:03:01 host-a sshd[1006]: Accepted publickey for mayen from 2001:db8::42 port 54812 ssh2",
        default_year=2026,
    )

    assert event is not None
    assert event.outcome == EventOutcome.success
    assert event.source_ip == "2001:db8::42"


def test_malformed_lines_are_ignored() -> None:
    events, ignored = parse_auth_log_text("bad line\n\nJul 99 99:99:99 host sshd: nope", default_year=2026)

    assert events == []
    assert ignored == 3
