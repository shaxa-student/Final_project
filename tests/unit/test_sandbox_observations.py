from services.sandbox.observations import coverage


def test_ui_timeout_preserves_api_observation_and_stops_only_exerciser():
    import subprocess

    from services.sandbox.instrumentation import exercise_ui

    calls = []

    def adb(*args, **kwargs):
        calls.append(args)
        if "monkey" in args:
            raise subprocess.TimeoutExpired("adb", 30)
        return ""

    output, warnings = exercise_ui(adb, "example.app", 123)
    assert output == ""
    assert any("observation continued" in w for w in warnings)
    assert calls[-1] == ("shell", "pkill", "-f", "com.android.commands.monkey")
    assert not any("force-stop" in call for call in calls)


def test_observer_retries_stale_pid_after_waiting_for_target_stop(monkeypatch):
    import frida

    from services.sandbox import instrumentation as module

    monkeypatch.setattr(module, "timed_call", lambda fn: fn())
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    calls, events, warnings = [], [], []

    class Device:
        attempts = 0

        def spawn(self, packages):
            assert packages == ["example.app"]
            self.attempts += 1
            return self.attempts

        def attach(self, pid):
            if pid == 1:
                raise frida.ProcessNotFoundError("stale PID")
            return "session"

    def adb(*args, **kwargs):
        calls.append(args)
        return ""

    assert module.attach_target(Device(), adb, "example.app", events, warnings) == (2, "session", True)
    assert len(events) == 1 and events[0]["kind"] == "observer_start_retry"
    assert calls.count(("shell", "am", "force-stop", "example.app")) == 2
    assert calls.count(("shell", "pidof", "example.app")) == 2


def test_late_attachment_reports_missed_startup(monkeypatch):
    import frida

    from services.sandbox import instrumentation as module

    monkeypatch.setattr(module, "timed_call", lambda fn: fn())
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    launched = False

    class Device:
        def spawn(self, packages):
            raise frida.ProcessNotFoundError("restart")

        def attach(self, pid):
            assert pid == 42
            return "session"

    def adb(*args, **kwargs):
        nonlocal launched
        if "monkey" in args:
            launched = True
        return "42" if "pidof" in args and launched else ""

    warnings = []
    assert module.attach_target(Device(), adb, "example.app", [], warnings) == (42, "session", False)
    assert "Startup behavior" in warnings[0]


def test_restarting_launcher_uses_live_attachment_instead_of_failing(monkeypatch):
    from itertools import count
    from types import SimpleNamespace

    from services.sandbox import instrumentation as module

    ticks = count(0, 6)
    monkeypatch.setattr(module.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    monkeypatch.setattr(module, "timed_call", lambda fn: fn())
    device = SimpleNamespace(attach=lambda pid: ("session", pid))
    events, warnings = [], []
    result = module.attach_target(
        device, lambda *a, **kw: "42" if "pidof" in a else "", "example.app", events, warnings
    )
    assert result == (42, ("session", 42), False)
    assert events and "Startup behavior" in warnings[0]


def test_runtime_gaps_are_not_reported_as_successful_payload_execution():
    result = coverage(
        "Unable to start service com.example/a\nDex checksum does not match",
        "Events injected: 1",
        "123 com.example",
        "com.example",
    )
    assert len(result) == 2
    assert "service startup failure" in result[0]
    assert "checksum mismatch" in result[1]
    assert not coverage("", "Events injected: 1", "123 com.example", "com.example")


def test_android_guest_profile_selection_and_unsupported_versions():
    import pytest

    from services.sandbox.android_guest import select_guest_api

    assert select_guest_api(16, 24) == 28
    assert select_guest_api(23, 35) == 36
    assert select_guest_api(34, None) == 36
    assert select_guest_api(21, 24, "36") == 36
    with pytest.raises(ValueError, match="newer"):
        select_guest_api(37, 37)
    with pytest.raises(ValueError, match="incompatible"):
        select_guest_api(34, 35, "28")


def test_unrelated_android_service_failure_is_not_attributed_to_the_app():
    assert not coverage(
        "Start proc 123:com.example\nUnable to start service com.android.system/Service",
        "Events injected: 1",
        "123 com.example",
        "com.example",
    )


def test_launch_uses_only_declared_main_categories_and_stops_after_success():
    from services.sandbox.instrumentation import launch_app
    from services.sandbox.observations import launch_ok

    calls = []

    def adb(*args, **kwargs):
        assert args[:5] == ("shell", "monkey", "-p", "example.app", "-c")
        calls.append(args[5])
        return "No activities found to run, monkey aborted." if len(calls) == 1 else "Events injected: 1"

    result = launch_app(adb, "example.app")
    assert calls == ["android.intent.category.LAUNCHER", "android.intent.category.INFO"]
    assert launch_ok(result)
    assert not launch_ok("Events injected: 10")
    assert "[INFO]" in result


def test_standard_launcher_gets_one_attempt_and_no_activity_stays_incomplete():
    from services.sandbox.instrumentation import launch_app
    from services.sandbox.observations import launch_ok

    result = launch_app(lambda *a, **kw: "Events injected: 1", "example.app")
    assert "[INFO]" not in result
    assert "not confirmed" in coverage("", result, "", "example.app")[0]
    failed = launch_app(lambda *a, **kw: "No activities found", "example.app")
    assert "[LEANBACK_LAUNCHER]" in failed
    assert not launch_ok(failed)


def test_process_start_must_match_the_full_package():
    from services.sandbox.observations import process_started

    line = "12-15 05:00:00.000 123 456 I ActivityManager: Start proc 1234:example.app/u0a123 for activity"
    assert process_started(line, "example.app")
    assert not process_started(line, "example")
    assert not process_started(line, "exampleXapp")
    assert not process_started("Monkey: example.app", "example.app")
    assert process_started(line.replace("app/", "app:service/"), "example.app")
