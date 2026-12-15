from pathlib import Path

import pytest

from services.analysis import antivirus


@pytest.mark.parametrize("second_limit", [True, False])
def test_rescan_preserves_positive_evidence_and_original_gap(monkeypatch, second_limit):
    first = {
        "detections": ["first"],
        "coverage_warnings": ["Archive scan limits were reached"],
        "limits_hit": ["size"],
        "uninspected": [],
        "limitations": ["partial"],
    }
    second = {**first, "detections": ["second"], "limits_hit": ["depth"] if second_limit else []}
    monkeypatch.setattr(antivirus, "scan", lambda _: second)
    result = antivirus.rescan_without_padding(first, Path("view"))
    assert result["detections"] == ["first", "second"]
    assert result["status"] == "detected"
    assert result["coverage_warnings"] == first["coverage_warnings"]
    assert "size" in result["limits_hit"]
