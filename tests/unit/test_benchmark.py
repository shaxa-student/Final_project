import pytest

from services.analysis.benchmark import evaluate, wilson


def row(index, label, score=0, complete=True):
    return {
        "sha256": str(index),
        "family": str(index),
        "label": label,
        "score": score,
        "analysis_complete": complete,
        "split": "holdout",
    }


def test_abstentions_do_not_count_as_true_negatives_or_malware_detections():
    result = evaluate([row(1, "malware", None, False), row(2, "benign", None, False)])
    assert result["true_negatives"] == result["true_positives"] == 0
    assert result["abstentions"] == 2
    assert result["recall"] == 0
    assert result["specificity_including_abstentions"] == 0
    assert not result["target_90_percent_validated"]


def test_small_perfect_sample_is_not_a_reliability_certificate():
    result = evaluate([row(1, "malware", 100), row(2, "benign", 0)])
    assert result["recall"] == 1
    assert result["recall_95ci"][0] < 0.90
    assert not result["target_90_percent_validated"]
    with pytest.raises(ValueError, match="Duplicate"):
        evaluate([row(1, "malware"), row(1, "malware")])


def test_wilson_interval_is_not_raw_accuracy():
    lower, upper = wilson(95, 100)
    assert 0.88 < lower < 0.90 and 0.97 < upper < 0.99


def test_mislabeled_desktop_file_is_reported_as_rejected_not_an_apk_detection():
    invalid = {**row(1, "malware", 85), "input_valid": False}
    result = evaluate([invalid, row(2, "malware", 0), row(3, "benign", 0)])
    assert result["invalid_inputs_rejected"] == 1
    assert result["malware"] == 1 and result["true_positives"] == 0


def test_large_perfect_regression_still_cannot_certify_independent_reliability():
    rows = [
        {
            **row(i, "malware" if i < 100 else "benign", 100 if i < 100 else 0),
            "split": "regression",
            "independent_label_verified": True,
            "representative_recent_sample": True,
        }
        for i in range(200)
    ]
    result = evaluate(rows)
    assert result["recall"] == 1 and result["specificity_including_abstentions"] == 1
    assert not result["target_90_percent_validated"]
    assert any("regression" in reason for reason in result["gate_blockers"])
