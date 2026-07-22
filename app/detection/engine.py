from datetime import timedelta

from app.config import Settings
from app.detection.brute_force import CandidateAlert, detect_brute_force
from app.detection.password_spray import detect_password_spray
from app.parsers.auth_log import ParsedAuthEvent


def suppress_duplicate_candidates(
    candidates: list[CandidateAlert],
    cooldown_seconds: int,
) -> list[CandidateAlert]:
    kept: list[CandidateAlert] = []
    last_seen_by_key: dict[tuple, object] = {}
    kept_index_by_key: dict[tuple, int] = {}
    for candidate in sorted(candidates, key=lambda item: (item.last_seen, item.alert_type)):
        similarity_key = (
            candidate.alert_type,
            candidate.source_ip,
            candidate.target_hostname,
            tuple(candidate.affected_usernames),
        )
        previous = last_seen_by_key.get(similarity_key)
        if previous and candidate.first_seen <= previous + timedelta(seconds=cooldown_seconds):
            kept_index = kept_index_by_key[similarity_key]
            if candidate.event_count > kept[kept_index].event_count:
                kept[kept_index] = candidate
                last_seen_by_key[similarity_key] = candidate.last_seen
            continue
        kept.append(candidate)
        kept_index_by_key[similarity_key] = len(kept) - 1
        last_seen_by_key[similarity_key] = candidate.last_seen
    return kept


def detect_alerts(events: list[ParsedAuthEvent], settings: Settings) -> list[CandidateAlert]:
    ordered = sorted(events, key=lambda item: item.timestamp)
    candidates = [
        *detect_password_spray(ordered, settings.detection_window_seconds, settings.spray_user_threshold),
        *detect_brute_force(ordered, settings.detection_window_seconds, settings.failure_threshold),
    ]
    return suppress_duplicate_candidates(candidates, settings.alert_cooldown_seconds)
