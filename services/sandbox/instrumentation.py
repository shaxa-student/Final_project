"""Target-process observation inside the restricted emulator container only."""

import hashlib
import re
import subprocess
import threading
import time
from pathlib import Path

# Only system-advertised MAIN activities in the installed package are eligible.
# Keep phone launcher behavior unchanged for ordinary apps.
CATEGORIES = ("LAUNCHER", "INFO", "LEANBACK_LAUNCHER")


def launch_app(adb, package):
    attempts = []
    for category in CATEGORIES:
        output = adb(
            "shell", "monkey", "-p", package, "-c", "android.intent.category." + category, "1", required=False
        )
        attempts.append(f"[{category}]\n{output.strip()}")
        if "No activities found" not in output:
            break
    return "\n".join(attempts)


def exercise_ui(adb, package, seed):
    """A bounded interaction failure must not abort independent API observation."""
    warnings = []
    try:
        output = adb(
            "shell",
            "monkey",
            "-p",
            package,
            *(arg for category in CATEGORIES for arg in ("-c", "android.intent.category." + category)),
            "-s",
            str(seed),
            "--throttle",
            "500",
            "--pct-touch",
            "70",
            "--pct-motion",
            "20",
            "--pct-nav",
            "10",
            "--pct-syskeys",
            "0",
            "--pct-appswitch",
            "0",
            "--ignore-crashes",
            "--ignore-timeouts",
            "30",
            timeout=30,
            required=False,
        )
        if "Events injected:" not in output:
            warnings.append("UI exercise did not complete; interactive paths may be missing")
    except subprocess.TimeoutExpired:
        output = ""
        warnings.append("UI exercise reached its 30-second deadline; API observation continued")
        # The host adb client timing out does not stop the guest Monkey process.
        # Stop only that exerciser; never force-stop the observed APK here.
        try:
            adb("shell", "pkill", "-f", "com.android.commands.monkey", timeout=5, required=False)
        except (subprocess.TimeoutExpired, RuntimeError):
            warnings.append("Timed-out UI exerciser cleanup could not be confirmed")
    return output, warnings


def timed_call(operation, seconds=30):
    """Cancel blocked Frida transport/RPC operations without discarding the baseline."""
    import frida

    cancellation = frida.Cancellable()
    timer = threading.Timer(seconds, cancellation.cancel)
    timer.daemon = True
    with cancellation:
        timer.start()
        try:
            return operation()
        finally:
            timer.cancel()


def attach_target(device, adb, package, events, warnings):
    """Wait for ActivityManager stop completion and recover a stale spawn PID once."""
    import frida

    for attempt in range(2):
        adb("shell", "am", "force-stop", package)
        deadline = time.monotonic() + 5
        stopped = True
        while adb("shell", "pidof", package, required=False).strip():
            if time.monotonic() >= deadline:
                stopped = False
                events.append(
                    {
                        "kind": "observer_start_retry",
                        "detail": {
                            "attempt": attempt + 1,
                            "reason": "Target restarted during stop; switching to live attachment",
                        },
                    }
                )
                break
            time.sleep(0.2)
        if not stopped:
            break
        # am force-stop may return before pending starts are removed by ActivityManager.
        time.sleep(1)
        try:
            pid = timed_call(lambda: device.spawn([package]))
            session = timed_call(lambda: device.attach(pid))
            return pid, session, True
        except frida.ProcessNotFoundError as exc:
            events.append(
                {"kind": "observer_start_retry", "detail": {"attempt": attempt + 1, "reason": str(exc)[:200]}}
            )
    # A repeatedly restarted app can still be observed after ordinary launch.
    # Report the missed startup explicitly instead of treating this as full coverage.
    launch_app(adb, package)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pids = adb("shell", "pidof", package, required=False).split()
        if len(pids) == 1 and pids[0].isdigit():
            pid = int(pids[0])
            try:
                session = timed_call(lambda: device.attach(pid))
                warnings.append(
                    "Target restarted during stop/spawn; attached after normal launch. Startup behavior before attachment was missed."
                )
                return pid, session, False
            except frida.ProcessNotFoundError:
                pass
        time.sleep(0.2)
    raise RuntimeError("Target did not remain alive for observer attachment")


def inspect_payload(data, kind):
    """Recover bounded literals from observed plaintext/DEX, never execute the payload."""
    values = [
        m.decode("utf-8", errors="replace")
        for m in re.findall(rb'https?://[^\x00-\x20<>"\x7f]{4,2048}', data)
    ][:100]
    result = {
        "kind": kind,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "url_literals": values,
        "is_dex": data.startswith(b"dex\n"),
    }
    if result["is_dex"]:
        try:
            from loguru import logger

            logger.disable("androguard")
            from androguard.core.dex import DEX

            dex = DEX(data)
            result["parsed_dex"] = True
            result["class_count"] = len(dex.get_classes())
            result["url_literals"] = list(
                dict.fromkeys(
                    values
                    + [
                        s[:2048]
                        for s in dex.get_strings()[:50000]
                        if isinstance(s, str) and s.startswith(("http://", "https://"))
                    ]
                )
            )[:100]
        except Exception as exc:
            result["parsed_dex"] = False
            result["diagnostic"] = type(exc).__name__
    return result


def observe(adb, package, work: Path, seconds=90):
    import frida

    events: list[dict] = []
    payloads: list[dict] = []
    warnings: list[str] = []
    session, device, pid = None, None, None
    status = "failed"
    ready = False
    step = "preparing observer"
    diagnostics = ""
    observed_started = None
    detached_at = None
    finished = False
    byte_budget = 16 * 1024 * 1024
    transfers: dict[str, bytearray] = {}

    def message(value, data):
        nonlocal ready, byte_budget
        if value.get("type") != "send":
            warnings.append("Observer error: " + str(value.get("description", "unknown"))[:200])
            return
        event = value.get("payload", {})
        if event.get("kind") == "observation_limit":
            warnings.append("Runtime API observation count limit reached")
        if len(events) >= 1500:
            return
        events.append(event)
        if event.get("kind") == "observer_ready":
            ready = True
        if event.get("kind") in {"observer_error", "hook_unavailable"}:
            warnings.append("A runtime observation hook failed; some events may be missing")
        if data:
            detail = event.get("detail", {})
            kind = event.get("kind")
            if len(payloads) >= 8 or len(data) > byte_budget:
                warnings.append("Runtime payload count/byte budget reached")
                return
            byte_budget -= len(data)
            if kind == "payload_chunk":
                key = str(detail.get("transfer_id"))
                if key not in transfers:
                    if len(transfers) >= 8 or detail.get("offset") != 0:
                        warnings.append("Runtime payload transfer limit or sequence failure")
                        return
                    transfers[key] = bytearray()
                target = transfers[key]
                if detail.get("offset") != len(target) or len(target) + len(data) > 2097152:
                    warnings.append("Runtime payload transfer sequence/size failure")
                    return
                target.extend(data)
                if len(target) != detail.get("captured_length"):
                    return
                data = bytes(transfers.pop(key))
                kind = detail.get("payload_kind")
            payload = inspect_payload(data, kind)
            payload["truncated"] = bool(detail.get("truncated"))
            previous = next(
                (p for p in payloads if p["kind"] == payload["kind"] and p["sha256"] == payload["sha256"]),
                None,
            )
            if previous:
                previous["observations"] += 1
            else:
                payload["observations"] = 1
                payloads.append(payload)
            if payload["truncated"]:
                warnings.append("Runtime payload capture was truncated by the byte budget")

    try:
        server = Path("/sdk/instrumentation/frida-server")
        if not server.is_file():
            raise RuntimeError("Verified Frida server is not installed")
        adb("root", timeout=30)
        adb("wait-for-device", timeout=30)
        adb("shell", "setenforce", "0")
        if adb("shell", "getenforce").strip() != "Permissive":
            raise RuntimeError("Instrumented guest policy could not be prepared")
        adb("push", str(server), "/data/local/tmp/aegis-observer", timeout=60)
        adb("shell", "chmod", "755", "/data/local/tmp/aegis-observer")
        adb(
            "shell",
            "nohup /data/local/tmp/aegis-observer >/data/local/tmp/aegis-observer.log 2>&1 </dev/null &",
        )
        adb("forward", "tcp:27042", "tcp:27042")
        device = timed_call(lambda: frida.get_device_manager().add_remote_device("127.0.0.1:27042"))
        deadline = time.monotonic() + 20
        while True:
            try:
                timed_call(device.enumerate_processes, 5)
                break
            except (frida.ServerNotRunningError, frida.TransportError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(1)
        step = "spawning and attaching to target"
        pid, session, suspended = attach_target(device, adb, package, events, warnings)

        def detached(reason, crash):
            nonlocal detached_at
            events.append(
                {
                    "kind": "observer_detached",
                    "detail": {
                        "reason": str(reason),
                        "crash": str(crash)[:2000],
                        "crash_report": str(getattr(crash, "report", ""))[:12000],
                    },
                }
            )
            if not finished:
                detached_at = time.monotonic()
                warnings.append("Instrumented target detached before observation completed: " + str(reason))

        session.on("detached", detached)
        step = "loading observation hooks in bounded chunks"
        source = Path("/opt/observer.js").read_text()
        if len(source) > 2097152:
            raise ValueError("Observer source exceeds its transfer budget")
        source_loader = "let chunks=[];rpc.exports={append:function(s){if(s.length>60000||chunks.length>=36)throw Error('observer budget');chunks.push(s);},start:function(){(0,eval)(chunks.join(''));chunks=[];}};"
        script = timed_call(lambda: session.create_script(source_loader))
        script.on("message", message)
        timed_call(script.load)
        for offset in range(0, len(source), 60000):
            timed_call(lambda: script.exports_sync.append(source[offset : offset + 60000]))
        timed_call(script.exports_sync.start)
        if suspended:
            timed_call(lambda: device.resume(pid))
        started = time.monotonic()
        observed_started = started
        step = "exercising UI while observing APIs"
        exercise, exercise_warnings = exercise_ui(adb, package, 73421)
        warnings.extend(exercise_warnings)
        from services.sandbox.scenarios import explore

        guided = explore(adb, package)
        events.extend(guided["events"])
        warnings.extend(guided["coverage_warnings"])
        remaining = seconds - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)
        status = "completed" if ready else "failed"
        if not ready:
            warnings.append(
                "Java observer never became ready; instrumentation cannot count as a negative result"
            )
    except Exception as exc:
        time.sleep(1)
        warnings.append(
            "Instrumentation failed while " + step + ": " + type(exc).__name__ + ": " + str(exc)[:300]
        )
        try:
            diagnostics = adb("shell", "cat", "/data/local/tmp/aegis-observer.log", required=False)[-2000:]
            diagnostics += "\nGuest log tail:\n" + adb("logcat", "-d", "-v", "brief", required=False)[-12000:]
        except Exception:
            pass
    finally:
        finished = True
        if session:
            try:
                timed_call(session.detach, 10)
            except frida.OperationCancelledError:
                warnings.append("Observer detach deadline exceeded")
            except Exception:
                pass
        if device and pid:
            try:
                timed_call(lambda: device.kill(pid), 10)
            except frida.OperationCancelledError:
                warnings.append("Instrumented target cleanup deadline exceeded")
            except Exception:
                pass
    if transfers:
        warnings.append("Incomplete runtime payload transfer; bytes were not treated as a complete DEX")
    if warnings and status == "completed":
        status = "partial"
    return {
        "duration_seconds": max(0, round((detached_at or time.monotonic()) - observed_started))
        if observed_started
        else 0,
        "guest_policy": "SELinux relaxed only for the instrumented follow-up; baseline uses the normal guest policy",
        "diagnostics": diagnostics,
        "status": status,
        "engine": "Frida " + frida.__version__,
        "phase": "instrumented_accelerated",
        "events": events,
        "payloads": payloads,
        "coverage_warnings": sorted(set(warnings)),
        "interventions": [e for e in events if e.get("kind") == "delay_intervention"],
        "limitations": [
            "Primary app process and selected Java APIs only; native, child-process and unexecuted code remain unobserved.",
            "Byte-array decryption results and in-memory DEX captures are bounded; custom/native crypto may escape these hooks.",
            "Only selected Java delays are shortened, at most 20 times. Wall-clock gates, server triggers and login flows remain unresolved.",
            "Instrumented timing differs from baseline behavior; observations do not prove malicious intent.",
        ],
    }
