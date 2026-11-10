from types import SimpleNamespace

from services.analysis.assurance import REQUIRED, assess
from services.analysis.concealment import review


def complete(score=0):
    return {**{name: {} for name in REQUIRED}, "score": {"score": score}}


def test_no_detection_is_never_permission_to_install():
    runtime = SimpleNamespace(
        status="completed", data={"instrumentation": {"status": "completed"}}, diagnostic=""
    )
    result = assess(complete(), [], runtime)
    assert result["decision"] == "no_detection"
    assert result["safe_to_install"] is False
    assert result["reliability"]["percentage"] is None


def test_failed_and_missing_runtime_prevent_reassuring_verdict():
    for runtime in [
        None,
        SimpleNamespace(status="failed", diagnostic="install failed", data={}),
        SimpleNamespace(status="completed", data={}, diagnostic=""),
    ]:
        result = assess(complete(), [], runtime)
        assert result["decision"] == "inconclusive"
        assert result["coverage_gaps"]


def test_positive_detection_survives_missing_coverage():
    result = assess({"antivirus": {"detections": ["Test.Malware"]}, "score": {"score": 85}}, [])
    assert result["decision"] == "quarantine"
    assert result["coverage_gaps"]


def test_common_crypto_and_timers_alone_do_not_add_malware_points():
    for group in ["decryption", "delay", "reflection", "network"]:
        signals, findings = review([{"location": {}, "groups": {group: []}}], [])
        assert not findings
        assert not signals["review_signals"]


def test_decrypt_and_load_are_review_evidence_not_proven_taint():
    signals, findings = review(
        [
            {
                "location": {"method": "Landroidx/Disguised;->run"},
                "groups": {"decryption": [], "dynamic_loading": [], "delay": []},
            }
        ],
        [],
    )
    assert findings[0]["points"] == 35
    assert {s["id"] for s in signals["review_signals"]} == {
        "runtime_code",
        "decrypted_execution",
        "delayed_sensitive_code",
    }


def test_ciphertext_runtime_capture_recovers_only_observed_literals():
    from services.sandbox.instrumentation import inspect_payload

    result = inspect_payload(b"prefix https://probe.invalid/decoded suffix", "decrypted_bytes")
    assert result["url_literals"] == ["https://probe.invalid/decoded"]
    assert not result["is_dex"]
    assert len(result["sha256"]) == 64


def test_blocked_frida_operation_is_cancelled_instead_of_hanging():
    import frida
    import pytest

    from services.sandbox.instrumentation import timed_call

    with pytest.raises(frida.OperationCancelledError):
        timed_call(lambda: frida.get_device("aegis-nonexistent-validation-device", timeout=100000), 0.05)
