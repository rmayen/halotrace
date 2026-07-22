from app.models import AlertType, Severity

SEVERITY_RANK: dict[Severity, int] = {
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}


def max_severity(values: list[Severity]) -> Severity:
    return max(values, key=lambda value: SEVERITY_RANK[value])


def score_brute_force(event_count: int, unique_users: int, window_seconds: int) -> tuple[Severity, float]:
    concentration = event_count / max(window_seconds / 60, 1)
    confidence = 0.45 + min(event_count, 20) * 0.02 + min(concentration, 10) * 0.025
    if unique_users > 1:
        confidence += 0.05
    confidence = min(round(confidence, 2), 0.99)

    if event_count >= 20 or concentration >= 8:
        severity = Severity.critical
    elif event_count >= 10 or concentration >= 4:
        severity = Severity.high
    elif event_count >= 5:
        severity = Severity.medium
    else:
        severity = Severity.low
    return severity, confidence


def score_password_spray(event_count: int, unique_users: int, window_seconds: int) -> tuple[Severity, float]:
    concentration = event_count / max(window_seconds / 60, 1)
    confidence = 0.5 + min(unique_users, 25) * 0.025 + min(concentration, 10) * 0.015
    if event_count >= unique_users:
        confidence += 0.05
    confidence = min(round(confidence, 2), 0.99)

    if unique_users >= 20:
        severity = Severity.critical
    elif unique_users >= 10:
        severity = Severity.high
    elif unique_users >= 5:
        severity = Severity.medium
    else:
        severity = Severity.low
    return severity, confidence


def alert_type_label(alert_type: AlertType) -> str:
    return {
        AlertType.brute_force: "SSH brute-force activity",
        AlertType.password_spray: "Password-spraying activity",
        AlertType.repeated_failed_login: "Repeated failed-login activity",
    }[alert_type]
