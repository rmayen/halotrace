import re
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address

from app.models import EventOutcome

SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>[\w.\-]+)\s+"
    r"(?P<process>[\w\-]+)(?:\[\d+\])?:\s+(?P<message>.+)$"
)

FAILED_PASSWORD = re.compile(
    r"Failed password for (?:(?:invalid user)\s+)?(?P<user>[^\s]+)\s+from\s+"
    r"(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+\d+"
)
INVALID_USER = re.compile(r"Invalid user\s+(?P<user>[^\s]+)\s+from\s+(?P<ip>[0-9A-Fa-f:.]+)")
ACCEPTED = re.compile(
    r"Accepted \S+ for (?P<user>[^\s]+)\s+from\s+(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+\d+"
)


@dataclass(frozen=True)
class ParsedAuthEvent:
    timestamp: datetime
    hostname: str | None
    service: str
    outcome: EventOutcome
    username: str | None
    source_ip: str | None
    raw_line: str
    message: str


def _parse_timestamp(month: str, day: str, time_text: str, default_year: int) -> datetime | None:
    value = f"{default_year} {month} {day} {time_text}"
    try:
        return datetime.strptime(value, "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return None


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def parse_auth_log_line(line: str, default_year: int | None = None) -> ParsedAuthEvent | None:
    raw = line.rstrip("\n")
    if not raw or len(raw) > 10_000:
        return None

    match = SYSLOG_PREFIX.match(raw)
    if not match:
        return None

    process = match.group("process")
    if process != "sshd":
        return None

    year = default_year or datetime.now(UTC).year
    timestamp = _parse_timestamp(match.group("month"), match.group("day"), match.group("time"), year)
    if timestamp is None:
        return None

    message = match.group("message")
    hostname = match.group("host")

    for pattern, outcome in (
        (FAILED_PASSWORD, EventOutcome.failed),
        (INVALID_USER, EventOutcome.failed),
        (ACCEPTED, EventOutcome.success),
    ):
        event_match = pattern.search(message)
        if event_match:
            source_ip = _valid_ip(event_match.group("ip"))
            if source_ip is None:
                return None
            return ParsedAuthEvent(
                timestamp=timestamp,
                hostname=hostname,
                service=process,
                outcome=outcome,
                username=event_match.group("user"),
                source_ip=source_ip,
                raw_line=raw,
                message=message,
            )
    return None


def parse_auth_log_text(text: str, default_year: int | None = None) -> tuple[list[ParsedAuthEvent], int]:
    events: list[ParsedAuthEvent] = []
    ignored = 0
    for line in text.splitlines():
        parsed = parse_auth_log_line(line, default_year=default_year)
        if parsed is None:
            ignored += 1
            continue
        events.append(parsed)
    return events, ignored
