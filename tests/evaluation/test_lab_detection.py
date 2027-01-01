"""Small labelled evaluation of the currently supported detection rule."""

from datetime import UTC, datetime

from tano.modules.detection.domain.rules import match_window


def test_labelled_detection_baseline():
    # These labels describe lab rule eligibility, not evidence of compromise.
    scenarios = [
        ("minimum eligible severity", "100100", 5, True),
        ("higher eligible severity", "100100", 8, True),
        ("benign low severity", "100100", 4, False),
        ("unrelated rule", "100101", 8, False),
    ]
    outcomes = []
    for label, rule, severity, expected in scenarios:
        matched = match_window(rule, severity, datetime(2027, 1, 1, tzinfo=UTC)) is not None
        outcomes.append((expected, matched))
        print(f"{label}: expected={expected} matched={matched}")

    tp = outcomes.count((True, True))
    fp = outcomes.count((False, True))
    tn = outcomes.count((False, False))
    fn = outcomes.count((True, False))
    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"precision={tp / (tp + fp):.2f} recall={tp / (tp + fn):.2f} false_positive_rate={fp / (fp + tn):.2f}")
    assert (tp, fp, tn, fn) == (2, 0, 2, 0)
