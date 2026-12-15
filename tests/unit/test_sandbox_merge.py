import copy

import pytest

from services.sandbox.android_guest import merge

FIXTURES = {"document.txt": "a" * 64, "report.pdf": "b" * 64, "photo.jpg": "c" * 64}
CTX = {"package": "org.example.app", "api_level": 28, "sha256": "f" * 64}
NO_CHANGE = {
    "before": FIXTURES,
    "after": FIXTURES,
    "removed": [],
    "created": [],
    "changed": [],
    "interpretation": "",
}


def parts(simulation="completed"):
    baseline = {
        "phase": "baseline",
        "reset_check": True,
        "fixture_hashes": dict(FIXTURES),
        "install": "Success",
        "start": "Events injected: 1",
        "guided": {"events": [], "coverage_warnings": []},
        "logs": "I ActivityManager: Start proc 1:org.example.app\nunrelated line",
        "file_changes": NO_CHANGE,
        "duration_seconds": 45.1,
        "coverage_warnings": ["baseline warning"],
        "observation_started": 1000.0,
        "ended": 1050.0,
        "artifacts": [{"name": "network-baseline.pcap", "size": 1, "sha256": "1" * 64}],
        "dns": ["time.android.com"],
        "connections": [{"destination": "10.0.2.3", "port": 53, "protocol": "udp"}],
        "context": CTX,
    }
    instrumented = {
        "phase": "instrumented",
        "reset_check": True,
        "fixture_hashes": dict(FIXTURES),
        "instrumentation": {
            "status": "completed",
            "duration_seconds": 90,
            "coverage_warnings": ["hook warning"],
            "events": [],
            "payloads": [],
        },
        "file_changes": NO_CHANGE,
        "logs": "W org.example.app: started",
        "process_tree": ["u0 1 org.example.app"],
        "services": "svc",
        "package_state": "pkg",
        "observation_started": 1001.0,
        "ended": 1110.0,
        "artifacts": [{"name": "network-instrumented.pcap", "size": 2, "sha256": "2" * 64}],
        "dns": ["time.android.com", "example.invalid"],
        "connections": [{"destination": "10.0.2.3", "port": 53, "protocol": "udp"}],
        "context": CTX,
    }
    result = {"baseline": baseline, "instrumented": instrumented}
    if simulation == "completed":
        result["synthetic-http"] = {
            "phase": "synthetic-http",
            "reset_check": True,
            "fixture_hashes": dict(FIXTURES),
            "simulation": {
                "status": "completed",
                "events": [],
                "duration_seconds": 36.0,
                "coverage_warnings": ["sim warning"],
            },
            "observation_started": 1002.0,
            "ended": 1060.0,
            "artifacts": [],
            "dns": ["api.invalid"],
            "connections": [],
            "context": CTX,
        }
    elif simulation == "not_selected":
        result["synthetic-http"] = {
            "phase": "synthetic-http",
            "context": CTX,
            "simulation": {"status": "not_selected", "reason": "No INTERNET permission"},
        }
    return result


# Keys of a real stored runtime record (before the broker adds container containment flags).
TOP = {
    "artifacts",
    "containment",
    "coverage_warnings",
    "events",
    "info",
    "instrumentation",
    "limitations",
    "network",
    "package",
    "process_tree",
    "provenance",
    "provider",
    "scenarios",
    "sha256",
    "signatures",
    "summary",
}
INFO = {
    "api_level",
    "duration_seconds",
    "final_process_snapshot_phase",
    "guest",
    "install",
    "launch",
    "launch_succeeded",
    "baseline_process_started",
    "instrumented_process_started",
    "post_observation_relaunch",
    "phases",
}
SCENARIOS = {
    "baseline",
    "fresh_state_per_phase",
    "instrumented",
    "network_simulation",
    "reset_method",
    "reset_verification",
    "synthetic_fixtures",
    "version",
}


def test_merge_keeps_the_stored_record_schema():
    out = merge(parts(), parallel=True)
    assert set(out) - {"app_launches"} == TOP  # documented addition
    assert set(out["info"]) - {"execution", "image_tag", "native_abis"} == INFO  # documented additions
    assert set(out["scenarios"]) == SCENARIOS
    assert out["provenance"] == "sandbox_observed"
    assert out["info"]["execution"] == "parallel_containers"


def test_merge_combines_phase_evidence():
    out = merge(parts())
    assert [p["name"] for p in out["info"]["phases"]] == [
        "baseline_ui",
        "synthetic_http",
        "instrumented_accelerated",
    ]
    assert out["info"]["duration_seconds"] == 110  # earliest start to latest end
    assert out["scenarios"]["reset_verification"] == {
        "baseline": True,
        "synthetic-http": True,
        "instrumented": True,
    }
    assert out["scenarios"]["fresh_state_per_phase"] is True
    assert [d["request"] for d in out["network"]["dns"]] == [
        "time.android.com",
        "api.invalid",
        "example.invalid",
    ]
    assert len(out["network"]["connections"]) == 1  # de-duplicated across phases
    assert [a["name"] for a in out["artifacts"]] == ["network-baseline.pcap", "network-instrumented.pcap"]
    assert out["coverage_warnings"] == ["baseline warning", "hook warning", "sim warning"]
    assert out["process_tree"] == ["u0 1 org.example.app"]
    assert all("org.example.app" in e["detail"] or "Start proc" in e["detail"] for e in out["events"])


def test_internet_free_app_has_no_simulation_phase():
    out = merge(parts("not_selected"))
    assert [p["name"] for p in out["info"]["phases"]] == ["baseline_ui", "instrumented_accelerated"]
    assert "synthetic-http" not in out["scenarios"]["reset_verification"]


def test_lost_simulation_container_is_inconclusive_not_clean():
    out = merge(parts(simulation=None))
    assert out["scenarios"]["network_simulation"]["status"] == "inconclusive"
    assert any("did not report" in w for w in out["coverage_warnings"])


def test_failed_simulation_reset_makes_freshness_false():
    p = parts()
    p["synthetic-http"]["reset_check"] = False
    out = merge(p)
    assert out["scenarios"]["fresh_state_per_phase"] is False


@pytest.mark.parametrize("missing", ["baseline", "instrumented"])
def test_required_phases_must_report(missing):
    p = parts()
    del p[missing]
    with pytest.raises(RuntimeError, match="required"):
        merge(p)


def test_fixture_mismatch_fails_like_sequential_mode():
    p = parts()
    p["instrumented"]["fixture_hashes"]["document.txt"] = "0" * 64
    with pytest.raises(RuntimeError, match="fixtures differ"):
        merge(p)


def test_phases_from_different_samples_are_rejected():
    p = parts()
    p["instrumented"]["context"] = {**CTX, "sha256": "e" * 64}
    with pytest.raises(RuntimeError, match="different samples"):
        merge(p)


def test_merge_does_not_mutate_inputs():
    p = parts()
    before = copy.deepcopy(p)
    merge(p)
    assert p == before


def test_arm_only_native_code_uses_translation_image():
    from services.sandbox.android_guest import native_abis, select_guest_profile

    assert native_abis(["lib/armeabi-v7a/libx.so", "lib/arm64-v8a/libx.so", "classes.dex"]) == {
        "armeabi-v7a",
        "arm64-v8a",
    }
    assert select_guest_profile(16, 22, {"armeabi"}) == (30, "google_apis")
    assert select_guest_profile(21, 34, {"arm64-v8a"}) == (30, "google_apis")
    # x86 builds present, or no native code: unchanged profiles
    assert select_guest_profile(21, 34, {"arm64-v8a", "x86_64"}) == (36, "default")
    assert select_guest_profile(21, 27, set()) == (28, "default")
    # requires a newer Android than the translation image: falls back honestly
    assert select_guest_profile(31, 34, {"arm64-v8a"}) == (36, "default")
    assert select_guest_profile(16, 22, {"armeabi"}, override="28") == (28, "default")


def test_app_launches_keep_only_screens_the_app_itself_started():
    from services.sandbox.android_guest import app_launches

    logs = "\n".join(
        [
            "11-18 10:00:01.000 512 530 I ActivityTaskManager: START u0 {act=android.settings.ACCESSIBILITY_SETTINGS flg=0x10000000} from uid 10153",
            "11-18 10:00:02.000 512 530 I ActivityTaskManager: START u0 {act=android.intent.action.MAIN cmp=com.android.launcher3/.Launcher} from uid 1000",
            "11-18 10:00:03.000 512 530 I ActivityTaskManager: START u0 {cmp=x/.A} from uid 101530 (BAL_ALLOW)",
            "11-18 10:00:04.000 512 530 I ActivityTaskManager: START u0 {act=android.app.action.ADD_DEVICE_ADMIN} from uid 10153 (BAL_ALLOW_VISIBLE_WINDOW)",
        ]
    )
    kept = app_launches(logs, 10153)
    assert len(kept) == 2 and "ACCESSIBILITY_SETTINGS" in kept[0] and "ADD_DEVICE_ADMIN" in kept[1]
    assert app_launches(logs, None) == []


def test_obfuscated_manifest_package_is_taken_from_androids_installer(monkeypatch):
    from services.sandbox import android_guest

    installed = {
        "before": "package:com.android.chrome\n",
        "after": "package:com.android.chrome\npackage:com.evil.app\n",
    }
    state = {"done": False}

    def fake_adb(*args, **_):
        if args[:2] == ("shell", "pm"):
            return installed["after" if state["done"] else "before"]
        if args[0] == "install":
            state["done"] = True
            return "Success"
        return ""

    monkeypatch.setattr(android_guest, "adb", fake_adb)
    assert android_guest.install_sample(None, "x") == ("com.evil.app", "Success")
    assert android_guest.install_sample("com.known", "x") == ("com.known", "Success")


def test_instrumented_start_cannot_hide_failed_baseline_launch():
    data = parts()
    data["baseline"]["start"] = "[LAUNCHER]\nNo activities found"
    data["instrumented"]["logs"] = "I ActivityManager: Start proc 1234:org.example.app/u0a123"
    info = merge(data)["info"]
    assert not info["launch_succeeded"]
    assert not info["baseline_process_started"]
    assert info["instrumented_process_started"]
