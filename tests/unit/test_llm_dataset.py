import copy
import json
from pathlib import Path

import pytest

from scripts.build_android_llm_dataset import audit
from scripts.evaluate_android_llm import grade


def dataset():
    return [
        json.loads(line) for line in Path("training/android_reverse/pilot.jsonl").read_text().splitlines()
    ]


def test_split_leakage_is_rejected():
    rows = dataset()
    assert audit(rows) == {"train": 22, "validation": 4, "test": 12}
    duplicate = copy.deepcopy(rows[0])
    duplicate.update(id="leaked-case", split="test")
    with pytest.raises(AssertionError, match="Lineage leakage"):
        audit([*rows, duplicate])
    duplicate["lineage"] = "changed-name-same-evidence"
    with pytest.raises(AssertionError, match="Exact evidence leakage"):
        audit([*rows, duplicate])


def test_invalid_and_fabricated_outputs_do_not_pass_empty_expected_case():
    row = next(r for r in dataset() if r["id"] == "test-multidex-library")
    assert grade({"reverse_hypotheses": []}, row)["category_match"]
    assert not grade({}, row)["category_match"]
    fabricated = {
        "reverse_hypotheses": [
            {
                "lead_id": "sms_sending@nonexistent",
                "reasoning": "x",
                "benign_alternative": "y",
                "verification": "z",
            }
        ]
    }
    checks = grade(fabricated, row)
    assert not checks["source_valid"]
    assert not checks["category_match"]


def test_training_provenance_is_not_in_model_messages():
    rows = dataset()
    for row in rows:
        assert row["messages"][-1]["role"] == "assistant"
        assert json.loads(row["messages"][-1]["content"]) == row["target"]
        text = json.dumps(row["messages"][:-1])
        sha = row["provenance"].get("sha256")
        assert not sha or sha not in text
        assert "label_basis" not in text
        assert "Codex-authored" not in text
    assert any(r["provenance"]["kind"] == "real_apk_excerpt" for r in rows if r["split"] == "train")
    assert any(r["provenance"]["kind"] == "synthetic" for r in rows if r["split"] == "train")
