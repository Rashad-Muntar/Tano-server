from datetime import UTC, datetime

RULE_ID = "100100"
MINIMUM_SEVERITY = 5
WINDOW_MINUTES = 5


def match_window(rule_id: str | None, severity: int, occurred_at: datetime) -> datetime | None:
    if rule_id != RULE_ID or severity < MINIMUM_SEVERITY:
        return None

    event_time = occurred_at.astimezone(UTC)
    return event_time.replace(
        minute=event_time.minute - event_time.minute % WINDOW_MINUTES,
        second=0,
        microsecond=0,
    )
