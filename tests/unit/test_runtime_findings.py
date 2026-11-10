import copy

import pytest

from services.analysis.runtime_findings import assess_runtime

BEFORE = {"document.txt": "a" * 64, "report.pdf": "b" * 64, "photo.jpg": "c" * 64}


def phase(created_suffix=".encoded", content="changed", files=("document.txt", "report.pdf", "photo.jpg")):
    after = {k: v for k, v in BEFORE.items() if k not in files}
    for name in files:
        after[name + created_suffix] = BEFORE[name] if content == "same" else "f" * 63 + name[0]
    return {
        "file_changes": {
            "before": dict(BEFORE),
            "after": after,
            "removed": list(files),
            "created": [n + created_suffix for n in files],
            "changed": [],
        }
    }


def record(**phases):
    return {
        "scenarios": {
            "fresh_state_per_phase": True,
            "reset_verification": {name: True for name in phases},
            **phases,
        }
    }


def test_reproduced_file_replacement_is_scored():
    result = assess_runtime(record(baseline=phase(), instrumented=phase()))
    assert result["score"] == 75
    finding = result["findings"][0]
    assert finding["id"] == "android.runtime_file_encryption_replacement"
    assert {row["phase"] for row in finding["evidence"]} == {"baseline", "instrumented"}
    assert finding["evidence"][0]["files"][0]["replacement"].endswith(".encoded")


@pytest.mark.parametrize(
    "data",
    [
        record(baseline=phase()),  # one phase only: not reproduced
        record(
            baseline=phase(files=("document.txt",)), instrumented=phase(files=("document.txt",))
        ),  # one file
        record(baseline=phase(content="same"), instrumented=phase(content="same")),  # rename/move, same bytes
        record(
            baseline=phase(created_suffix=""), instrumented=phase(created_suffix="")
        ),  # rewritten in place
        record(
            baseline={
                "file_changes": {
                    "before": BEFORE,
                    "after": BEFORE,
                    "removed": [],
                    "created": [],
                    "changed": [],
                }
            },
            instrumented={
                "file_changes": {
                    "before": BEFORE,
                    "after": BEFORE,
                    "removed": [],
                    "created": [],
                    "changed": [],
                }
            },
        ),
        {},  # older runtime records without fixtures
        None,
    ],
)
def test_benign_or_insufficient_observations_are_not_scored(data):
    assert assess_runtime(data)["findings"] == []


def test_unverified_fresh_state_is_never_scored():
    data = record(baseline=phase(), instrumented=phase())
    unverified = copy.deepcopy(data)
    unverified["scenarios"]["reset_verification"]["instrumented"] = False
    result = assess_runtime(unverified)
    assert result["findings"] == []
    assert result["notes"]
    stale = copy.deepcopy(data)
    stale["scenarios"]["fresh_state_per_phase"] = False
    assert assess_runtime(stale)["findings"] == []


def test_unrelated_new_file_is_not_treated_as_replacement():
    p = phase()
    p["file_changes"]["created"] = ["cache.db", "other.txt"]
    p["file_changes"]["after"] = {"cache.db": "1" * 64, "other.txt": "2" * 64}
    assert assess_runtime(record(baseline=p, instrumented=copy.deepcopy(p)))["findings"] == []
