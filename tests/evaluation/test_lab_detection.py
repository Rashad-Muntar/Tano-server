"""Labelled examples of detector policy and the UTC correlation boundary."""

from datetime import datetime

from tano.modules.detection.domain.rules import match_window


def test_labelled_detection_baseline():
    # A positive label means eligible lab telemetry, not confirmed compromise.
    scenarios = [
        ("minimum threshold", "100100", 5, True),
        ("near threshold", "100100", 6, True),
        ("mid-level alert", "100100", 8, True),
        ("elevated alert", "100100", 10, True),
        ("high alert", "100100", 12, True),
        ("maximum level", "100100", 16, True),
        ("informational", "100100", 0, False),
        ("low application notice", "100100", 2, False),
        ("below threshold", "100100", 4, False),
        ("different rule at threshold", "100101", 5, False),
        ("different high rule", "100101", 16, False),
        ("missing rule", None, 10, False),
        ("lookalike rule", "1001000", 10, False),
        ("empty rule", "", 16, False),
    ]
    outcomes = []
    for label, rule, severity, expected in scenarios:
        matched = match_window(rule, severity, datetime.fromisoformat("2027-01-01T12:04:59+00:00")) is not None
        outcomes.append((expected, matched))
        print(f"{label}: expected={expected} matched={matched}")

    tp = outcomes.count((True, True))
    fp = outcomes.count((False, True))
    tn = outcomes.count((False, False))
    fn = outcomes.count((True, False))
    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    assert (tp, fp, tn, fn) == (6, 0, 8, 0)
    print(f"precision={tp / (tp + fp):.2f} recall={tp / (tp + fn):.2f} false_positive_rate={fp / (fp + tn):.2f}")


def test_labelled_correlation_boundaries():
    cases = [
        ("2027-01-01T12:04:59.999999+00:00", "2027-01-01T12:00:00+00:00"),
        ("2027-01-01T12:05:00+00:00", "2027-01-01T12:05:00+00:00"),
        ("2027-01-01T07:05:01-05:00", "2027-01-01T12:05:00+00:00"),
        ("2027-01-02T00:00:00+00:00", "2027-01-02T00:00:00+00:00"),
    ]
    for timestamp, window in cases:
        assert match_window("100100", 5, datetime.fromisoformat(timestamp)) == datetime.fromisoformat(window)
