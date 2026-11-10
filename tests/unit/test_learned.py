from pathlib import Path
from types import SimpleNamespace
from xml.etree.ElementTree import fromstring

import numpy as np

from services.analysis import learned
from services.analysis.extract import score


def features(requested=True):
    permission = '<uses-permission android:name="android.permission.READ_PHONE_STATE"/>' if requested else ""
    root = fromstring(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        + permission
        + '<uses-feature android:name="android.hardware.telephony"/>'
        '<application><receiver><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/>'
        "</intent-filter></receiver></application></manifest>"
    )
    return learned.SemanticFeatures(
        root, {"android.telephony.telephonymanager.getdeviceid": "android.permission.READ_PHONE_STATE"}
    )


def test_semantic_features_distinguish_requested_used_and_restricted_calls():
    for requested in (False, True):
        row = features(requested)
        row.instruction(
            "invoke-virtual", "v1, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;"
        )
        assert "SuspiciousApiList_Landroid/telephony/TelephonyManager.getDeviceId" in row.features
        assert ("UsedPermissionsList_android.permission.READ_PHONE_STATE" in row.features) is requested
        assert (
            "RestrictedApiList_android.telephony.TelephonyManager.getDeviceId" in row.features
        ) is not requested
        assert "IntentFilterList_android.intent.action.BOOT_COMPLETED" in row.features
        assert not any(f.startswith(("ActivityList_", "URLDomainList_")) for f in row.features)


def test_string_with_api_name_is_not_counted_as_an_invocation():
    row = features()
    row.instruction("const-string", "Landroid/telephony/TelephonyManager;->getDeviceId()")
    assert row.invocations == 0
    assert not any(f.startswith("UsedPermissionsList_") for f in row.features)
    row.instruction("invoke-static", "Ljava/lang/Runtime;->exec(Ljava/lang/String;)")
    assert "SuspiciousApiList_Ljava/lang/Runtime;->exec" in row.features


def test_recovered_manifest_permission_preserves_used_api_semantics():
    row = learned.SemanticFeatures(
        fromstring('<manifest><uses-permission name="android.permission.READ_PHONE_STATE"/></manifest>'),
        {"android.telephony.telephonymanager.getdeviceid": "android.permission.READ_PHONE_STATE"},
    )
    row.instruction("invoke-virtual", "Landroid/telephony/TelephonyManager;->getDeviceId()")
    assert "UsedPermissionsList_android.permission.READ_PHONE_STATE" in row.features
    assert not any(f.startswith("RestrictedApiList_") for f in row.features)


def test_model_integrity_failure_abstains_before_loading_weights(tmp_path):
    import json

    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema": "android-learned-model-1",
                "features": ["RequestedPermissionList_android.permission.INTERNET"],
                "threshold": 0.6,
                "model_sha256": "0" * 64,
                "mapping_sha256": "0" * 64,
            }
        )
    )
    (tmp_path / "model.txt").write_text("corrupted model")
    (tmp_path / "api-permissions.json").write_text("{}")
    result = learned.classify(features(), 1, folder=tmp_path)
    assert result["status"] == "unavailable"
    assert "integrity" in result["coverage_warnings"][0]


def test_missing_model_is_explicitly_unavailable(tmp_path):
    result = learned.classify(features(), 1, folder=tmp_path)
    assert result["status"] == "unavailable" and result["raw_score"] is None
    assert result["coverage_warnings"] and not result["detected"]


def test_no_dex_and_nonfinite_model_predictions_abstain(monkeypatch):
    row = features()
    manifest = {
        "features": sorted(row.features),
        "threshold": 0.6,
        "version": "test",
        "model_sha256": "a" * 64,
        "training_end_year": 2025,
        "limitations": [],
    }
    model = SimpleNamespace(predict=lambda *a, **k: np.array([float("nan")]))
    monkeypatch.setattr(learned, "load_bundle", lambda _: (manifest, {}, model))
    assert learned.classify(row, 0)["status"] == "unavailable"
    row.invocations = 3
    assert learned.classify(row, 1)["status"] == "unavailable"


def test_prediction_provenance_and_incomplete_inspection_are_preserved(monkeypatch):
    row = features()
    row.invocations = 3
    manifest = {
        "features": sorted(row.features),
        "threshold": 0.6,
        "version": "test",
        "model_sha256": "a" * 64,
        "training_end_year": 2025,
        "limitations": [],
    }
    model = SimpleNamespace(
        predict=lambda *a, **k: (
            np.array([[0.5, -0.3, 0.2, 0.1]]) if k.get("pred_contrib") else np.array([0.8])
        )
    )
    monkeypatch.setattr(learned, "load_bundle", lambda _: (manifest, {}, model))
    result = learned.classify(row, 1, inspection_incomplete=True)
    assert result["status"] == "limited" and result["detected"]
    assert result["model_sha256"] == "a" * 64 and result["coverage_warnings"]
    assert len(result["explanations"]) == 3
    assert score({}, {}, learned_result=result)["score"] == 75


def test_model_never_clears_positive_av_and_unavailable_cannot_add_points():
    result = score(
        {}, {}, {"detections": ["Example.Malware"]}, learned_result={"status": "completed", "detected": False}
    )
    assert result["score"] == 85
    assert score({}, {}, learned_result={"status": "unavailable", "detected": True})["score"] == 0


def _ensemble(monkeypatch, tmp_path, scores):
    """Two fake models with different thresholds; scores = {folder_name: raw score or None}."""
    from apps.api.aegis.config import settings

    row = features()
    row.invocations = 3
    roots = []
    for name in scores:
        (tmp_path / name).mkdir()
        roots.append(tmp_path / name)

    def bundle(folder):
        value = scores[Path(folder).name]
        manifest = {
            "features": sorted(row.features),
            "threshold": 0.5 if Path(folder).name == "primary" else 0.6,
            "version": Path(folder).name,
            "model_sha256": "b" * 64,
            "training_end_year": 2023 if Path(folder).name == "primary" else 2024,
            "limitations": [],
        }
        if value is None:
            raise ValueError("missing model")
        model = SimpleNamespace(
            predict=lambda *a, **k: (
                np.array([[0.1, 0.1, 0.1, 0.1]]) if k.get("pred_contrib") else np.array([value])
            )
        )
        return manifest, {}, model

    monkeypatch.setattr(learned, "load_bundle", bundle)
    monkeypatch.setattr(settings(), "android_model_root", roots[0])
    monkeypatch.setattr(settings(), "android_model_extra_roots", roots[1:])
    return learned.classify(row, 1)


def test_any_model_alert_raises_signal_and_reports_decider(monkeypatch, tmp_path):
    result = _ensemble(monkeypatch, tmp_path, {"primary": 0.2, "recent": 0.9})
    assert result["detected"] and result["verdict"] == "elevated"
    assert result["model_version"] == "recent" and result["raw_score"] >= result["threshold"]
    assert [m["detected"] for m in result["models"]] == [False, True]
    assert result["decision_rule"] == "alert if any model alerts"
    assert result["training_end_year"] == 2024
    assert score({}, {}, learned_result=result)["score"] == 75  # counted once


def test_no_alert_keeps_primary_view(monkeypatch, tmp_path):
    result = _ensemble(monkeypatch, tmp_path, {"primary": 0.2, "recent": 0.3})
    assert not result["detected"] and result["model_version"] == "primary"
    assert score({}, {}, learned_result=result)["score"] == 0


def test_unavailable_extra_model_does_not_block_or_clear(monkeypatch, tmp_path):
    result = _ensemble(monkeypatch, tmp_path, {"primary": 0.7, "recent": None})
    assert result["detected"] and result["model_version"] == "primary"
    assert any("unavailable" in w for w in result["coverage_warnings"])


def test_missing_extra_model_folder_falls_back_to_single_model(monkeypatch, tmp_path):
    from apps.api.aegis.config import settings

    real = settings().android_model_extra_roots
    monkeypatch.setattr(settings(), "android_model_extra_roots", real)
    (tmp_path / "primary").mkdir()
    row = features()
    row.invocations = 3
    manifest = {
        "features": sorted(row.features),
        "threshold": 0.5,
        "version": "primary",
        "model_sha256": "c" * 64,
        "training_end_year": 2023,
        "limitations": [],
    }
    model = SimpleNamespace(
        predict=lambda *a, **k: np.array([[0.1, 0.1, 0.1, 0.1]]) if k.get("pred_contrib") else np.array([0.7])
    )
    monkeypatch.setattr(learned, "load_bundle", lambda _: (manifest, {}, model))
    monkeypatch.setattr(settings(), "android_model_root", tmp_path / "primary")
    monkeypatch.setattr(settings(), "android_model_extra_roots", [tmp_path / "absent"])
    result = learned.classify(row, 1)
    assert result["detected"] and "models" not in result
