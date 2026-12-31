from datetime import UTC, datetime, timedelta, timezone

import pytest

from tano.modules.detection.domain.rules import match_window


@pytest.mark.parametrize(
    ("rule_id", "severity"),
    [("100100", 4), ("100101", 7), (None, 5)],
)
def test_rule_ignores_nonmatching_events(rule_id, severity):
    assert match_window(rule_id, severity, datetime(2026, 12, 31, tzinfo=UTC)) is None


def test_windows_are_fixed_in_utc():
    start = datetime(2026, 12, 31, 23, 55, tzinfo=UTC)
    before = start + timedelta(minutes=4, seconds=59, microseconds=999999)
    offset = timezone(timedelta(hours=-5))
    assert match_window("100100", 5, start) == start
    assert match_window("100100", 6, before.astimezone(offset)) == start
    assert match_window("100100", 5, start + timedelta(minutes=5)) == datetime(2027, 1, 1, tzinfo=UTC)
