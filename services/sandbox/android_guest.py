"""Runs only inside the restricted emulator container. Input executes only in the Android VM.

Three independent phases each cold boot a fresh guest from the read-only system image:
``baseline`` (normal launch + UI), ``synthetic-http`` (offline HTTP responder, only for
apps declaring INTERNET) and ``instrumented`` (Frida follow-up). They share no guest
state, so they can run sequentially in one container (default) or in parallel, one
container per phase (``AEGIS_PHASE=<phase>``), after which ``AEGIS_PHASE=merge`` combines
the phase results read from stdin. Both modes use the same phase functions and merge().
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

SDK = Path("/sdk")
WORK = Path("/work")
ADB = str(SDK / "platform-tools/adb")
PHASES = ("baseline", "synthetic-http", "instrumented")
SAMPLE = Path("/input/sample.apk")
# Files to install; a split-APK bundle (.apks/.apkm/.xapk) installs base + chosen splits.
INSTALL_FILES: list[str] = [str(SAMPLE)]


def select_guest_api(minimum, target, override=None):
    minimum, target = int(minimum or 1), int(target or minimum or 1)
    if minimum > 36:
        raise ValueError("APK requires an Android version newer than the installed guest profiles")
    selected = int(override) if override else (36 if max(minimum, target) >= 29 else 28)
    if selected not in {28, 36} or minimum > selected:
        raise ValueError("Unsupported or incompatible Android guest profile")
    return selected


def native_abis(names):
    """ABIs with packaged native libraries (lib/<abi>/*.so)."""
    return {
        n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2 and n.endswith(".so")
    }


def select_guest_profile(minimum, target, abis, override=None):
    """(api_level, image_tag). ARM-only native code needs the image with ARM translation."""
    if not override and abis and not abis & {"x86", "x86_64"} and int(minimum or 1) <= 30:
        return 30, "google_apis"
    return select_guest_api(minimum, target, override), "default"


def adb(*args, timeout=30, required=True):
    result = subprocess.run([ADB, *args], capture_output=True, timeout=timeout)
    if required and result.returncode:
        raise RuntimeError((result.stdout + result.stderr).decode(errors="replace")[:1000])
    return result.stdout.decode(errors="replace")[:500000]


def launch(package):
    from services.sandbox.instrumentation import launch_app

    return launch_app(adb, package)


def third_party_packages():
    out = adb("shell", "pm", "list", "packages", "-3", required=False) or ""
    return {line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("package:")}


def install_sample(package, failure):
    """Install /input/sample.apk; returns (package, install output).

    When the manifest was too obfuscated to read statically (package is None), Android's own
    installer is the authority: the one new third-party package after install is the sample.
    """
    before = third_party_packages() if package is None else set()
    if len(INSTALL_FILES) > 1:
        install = adb("install-multiple", "-r", "-g", *INSTALL_FILES, timeout=180)
    else:
        install = adb("install", "-r", "-g", INSTALL_FILES[0], timeout=90)
    if "Success" not in install:
        raise RuntimeError(failure + install[:500])
    if package is None:
        new = third_party_packages() - before
        if len(new) != 1:
            raise RuntimeError("Installed package could not be identified")
        package = new.pop()
    return package, install


def app_uid(package):
    """Linux uid Android assigned to the installed app (screen-launch log lines carry only the uid)."""
    out = adb("shell", "cmd", "package", "list", "packages", "-U", package, required=False) or ""
    for line in out.splitlines():
        name, _, rest = line.partition(" uid:")
        if name.strip() == "package:" + package and rest.strip().split(",")[0].isdigit():
            return int(rest.strip().split(",")[0])
    return None


def app_launches(logs, uid, limit=60):
    """Activity starts requested by the app's own uid (settings pages, overlays, admin prompts)."""
    if uid is None:
        return []
    marker = f"from uid {uid}"
    return [
        line[:600]
        for line in logs.splitlines()
        if "START u0 {" in line and (marker + " " in line or line.rstrip().endswith(marker))
    ][:limit]


def capture_summary(pcap, started):
    """Hash one phase capture and extract DNS names/connections after that phase's install."""
    if not pcap.exists():
        return None, [], []
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import PcapReader

    artifact = {
        "name": pcap.name,
        "size": pcap.stat().st_size,
        "sha256": hashlib.sha256(pcap.read_bytes()).hexdigest(),
    }
    dns: list[str] = []
    connections: list[dict] = []
    with PcapReader(str(pcap)) as reader:
        for i, packet in enumerate(reader):
            if i >= 10000:
                break
            if float(packet.time) < started:
                continue
            if DNS in packet and DNSQR in packet and not packet[DNS].qr:
                name = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
                if name not in dns:
                    dns.append(name)
            if IP in packet and (TCP in packet or UDP in packet):
                layer = packet[TCP] if TCP in packet else packet[UDP]
                row = {
                    "destination": packet[IP].dst,
                    "port": layer.dport,
                    "protocol": "tcp" if TCP in packet else "udp",
                }
                if row not in connections and len(connections) < 200:
                    connections.append(row)
    return artifact, dns, connections


class Guest:
    """One disposable emulator at a time inside this container."""

    def __init__(self, api_level, image, package, log):
        self.api_level, self.image, self.package, self.log = api_level, image, package, log
        self.emulator = None
        self.avd = WORK / "avd/analysis.avd"

    def stop(self):
        if self.emulator is not None and self.emulator.poll() is None:
            self.emulator.terminate()
            try:
                self.emulator.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.emulator.kill()
                self.emulator.wait()

    def cold_start(self, phase):
        """Boot a fresh guest; returns (fixture_hashes, pcap). Raises if fresh state is unverified."""
        from services.sandbox import scenarios

        self.stop()
        adb("kill-server", timeout=10, required=False)
        if self.avd.exists():
            shutil.rmtree(self.avd)
        self.avd.mkdir(parents=True)
        api_level, image = self.api_level, self.image
        (WORK / "avd/analysis.ini").write_text(
            f"avd.ini.encoding=UTF-8\npath=/work/avd/analysis.avd\ntarget=android-{api_level}\n"
        )
        (self.avd / "config.ini").write_text(
            "AvdId=analysis\navd.ini.encoding=UTF-8\nabi.type=x86_64\nhw.cpu.arch=x86_64\n"
            "hw.cpu.ncore=2\nhw.ramSize=2048\nhw.gpu.enabled=yes\nhw.gpu.mode=swiftshader_indirect\n"
            "hw.lcd.width=480\nhw.lcd.height=800\nhw.lcd.density=160\nhw.keyboard=yes\n"
            f"disk.dataPartition.size={512 if api_level == 28 else 2048}M\nimage.sysdir.1={image}/\n"
            f"tag.id={image.parent.name}\ntag.display={image.parent.name}\nPlayStore.enabled=false\n"
        )
        if (image / "userdata.img").is_file():
            shutil.copy2(image / "userdata.img", self.avd / "userdata-qemu.img")
        pcap = WORK / ("network-" + phase + ".pcap")
        self.emulator = subprocess.Popen(
            [
                str(SDK / "emulator/emulator"),
                "-avd",
                "analysis",
                "-no-window",
                "-show-kernel",
                "-vendor",
                str(image / "vendor.img"),
                "-no-audio",
                "-no-boot-anim",
                "-no-snapshot",
                "-wipe-data",
                "-gpu",
                "swiftshader_indirect",
                "-accel",
                "on",
                "-no-metrics",
                "-tcpdump",
                str(pcap),
                "-dns-server",
                "192.0.2.53",
            ],
            stdout=self.log,
            stderr=self.log,
        )
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if self.emulator.poll() is not None:
                raise RuntimeError(
                    "Android VM exited: " + (WORK / "emulator.log").read_text(errors="replace")[-2000:]
                )
            if "1" == adb("shell", "getprop", "sys.boot_completed", required=False).strip():
                break
            time.sleep(2)
        else:
            raise TimeoutError(
                "Android VM boot deadline exceeded: "
                + (WORK / "emulator.log").read_text(errors="replace")[-4000:]
            )
        adb("shell", "settings", "put", "global", "verifier_verify_adb_installs", "0")
        fixture_hashes = scenarios.prepare(adb, WORK)
        scenarios.verify_fresh(adb, self.package, fixture_hashes)
        return fixture_hashes, pcap


def phase_baseline(guest, package):
    from services.sandbox import scenarios
    from services.sandbox.instrumentation import exercise_ui
    from services.sandbox.observations import coverage, process_started

    fixture_hashes, pcap = guest.cold_start("baseline")
    package, install = install_sample(package, "APK install failed: ")
    uid = app_uid(package)
    adb("logcat", "-c")
    observation_started = time.time()
    start = launch(package)
    baseline_start = time.monotonic()
    exercise, exercise_warnings = exercise_ui(adb, package, 81233)
    guided = scenarios.explore(adb, package)
    time.sleep(max(0, 45 - (time.monotonic() - baseline_start)))
    logs = adb("logcat", "-d", "-v", "threadtime", timeout=30)
    processes = adb("shell", "ps", "-A")
    files = scenarios.compare(fixture_hashes, scenarios.snapshot(adb))
    duration = round(time.monotonic() - baseline_start, 2)
    warnings = coverage(logs, start, processes, package) + exercise_warnings + guided["coverage_warnings"]
    if "Events injected:" not in exercise:
        warnings.append("Baseline UI exercise did not complete")
    artifact, dns, connections = capture_summary(pcap, observation_started)
    return {
        "phase": "baseline",
        "package": package,
        "reset_check": True,
        "app_launches": app_launches(logs, uid),
        "fixture_hashes": fixture_hashes,
        "install": install,
        "start": start,
        "process_started": process_started(logs, package),
        "guided": guided,
        "logs": logs,
        "file_changes": files,
        "duration_seconds": duration,
        "coverage_warnings": warnings,
        "observation_started": observation_started,
        "ended": time.time(),
        "artifacts": [artifact] if artifact else [],
        "dns": dns,
        "connections": connections,
    }


def phase_synthetic_http(guest, package, permissions):
    from services.sandbox import scenarios

    if permissions is not None and "android.permission.INTERNET" not in permissions:
        return {
            "phase": "synthetic-http",
            "simulation": {"status": "not_selected", "reason": "No INTERNET permission"},
        }
    from services.sandbox.network_simulation import Simulator

    part: dict = {"phase": "synthetic-http", "artifacts": [], "dns": [], "connections": []}
    simulation_started = time.monotonic()
    observation_started = time.time()
    pcap = None
    try:
        part["reset_check"] = False
        fixture_hashes, pcap = guest.cold_start("synthetic-http")
        part["reset_check"] = True
        part["fixture_hashes"] = fixture_hashes
        package, _ = install_sample(package, "Simulation install failed: ")
        observation_started = time.time()
        simulator = Simulator()
        simulator.start()
        try:
            adb("shell", "settings", "put", "global", "http_proxy", "10.0.2.2:8181")
            launch(package)
            simulation_ui = scenarios.explore(adb, package)
            time.sleep(10)
            simulation = simulator.result()
            simulation["guided_ui"] = simulation_ui
            simulation["file_changes"] = scenarios.compare(fixture_hashes, scenarios.snapshot(adb))
        finally:
            adb("shell", "settings", "put", "global", "http_proxy", ":0", required=False)
            simulator.close()
    except Exception as exc:
        simulation = {
            "status": "inconclusive",
            "coverage_warnings": ["Synthetic HTTP scenario failed: " + str(exc)[:500]],
        }
    simulation["duration_seconds"] = round(time.monotonic() - simulation_started, 2)
    if simulation["status"] == "inconclusive":
        log = WORK / "emulator.log"
        simulation["emulator_diagnostic"] = log.read_text(errors="replace")[-2500:] if log.exists() else ""
    part["simulation"] = simulation
    part["ended"] = time.time()
    if pcap is not None:
        artifact, part["dns"], part["connections"] = capture_summary(pcap, observation_started)
        part["artifacts"] = [artifact] if artifact else []
    return part


def phase_instrumented(guest, package):
    from services.sandbox import scenarios
    from services.sandbox.instrumentation import observe

    fixture_hashes, pcap = guest.cold_start("instrumented")
    package, _ = install_sample(package, "Fresh instrumented APK install failed: ")
    uid = app_uid(package)
    adb("logcat", "-c")
    observation_started = time.time()
    instrumentation = observe(adb, package, WORK)
    files = scenarios.compare(fixture_hashes, scenarios.snapshot(adb))
    logs = adb("logcat", "-d", "-v", "threadtime", timeout=30)
    # Relaunch after instrumentation so final process/service status is meaningful.
    adb("shell", "am", "force-stop", package, required=False)
    relaunch = launch(package)
    processes = adb("shell", "ps", "-A")
    services = adb("shell", "dumpsys", "activity", "services", package)
    permissions = adb("shell", "dumpsys", "package", package)
    artifact, dns, connections = capture_summary(pcap, observation_started)
    return {
        "phase": "instrumented",
        "relaunch": relaunch,
        "package": package,
        "reset_check": True,
        "app_launches": app_launches(logs, uid),
        "fixture_hashes": fixture_hashes,
        "instrumentation": instrumentation,
        "file_changes": files,
        "logs": logs,
        "process_tree": [line for line in processes.splitlines() if package in line],
        "services": services[:12000],
        "package_state": permissions[:12000],
        "observation_started": observation_started,
        "ended": time.time(),
        "artifacts": [artifact] if artifact else [],
        "dns": dns,
        "connections": connections,
    }


def valid_package(package):
    return bool(package) and all(c.isalnum() or c in "._" for c in package)


def tolerant_identity(path):
    """(package, files, min_sdk, target_sdk, permissions) from a malformed APK's recovered manifest."""
    from androguard.core.axml import AXMLPrinter

    from services.analysis.apk_repair import read_archive

    entries, _anomalies = read_archive(path, 256 * 1024 * 1024)
    content = dict(entries)
    root = AXMLPrinter(content.get("AndroidManifest.xml", b"")).get_xml_obj()
    if root is None:
        return None, [], None, None, []
    ns = "{http://schemas.android.com/apk/res/android}"
    sdk = root.find("uses-sdk")
    permissions = [p.get(ns + "name", "") for p in root.findall("uses-permission") if p.get(ns + "name")]
    return (
        root.get("package"),
        list(content),
        sdk.get(ns + "minSdkVersion") if sdk is not None else None,
        sdk.get(ns + "targetSdkVersion") if sdk is not None else None,
        permissions,
    )


def context():
    """Identity of the sample and the guest profile; identical in every phase container."""
    from androguard.core.apk import APK
    from loguru import logger

    logger.disable("androguard")
    from services.analysis.apk_bundle import bundle_abis, choose_install, extract, is_bundle

    bundle = None
    source = SAMPLE
    if is_bundle(SAMPLE):
        paths, base = extract(SAMPLE, WORK / "bundle")
        source, bundle = paths[base], (paths, base)
    apk = APK(str(source))
    package = apk.get_package()
    files, min_sdk, target_sdk, permissions = (
        apk.get_files() + [f"lib/{abi}/split.so" for abi in (bundle_abis(bundle[0]) if bundle else [])],
        apk.get_min_sdk_version(),
        apk.get_target_sdk_version(),
        apk.get_permissions(),
    )
    if not valid_package(package):
        # Deliberately malformed archives defeat Androguard but not Android's installer:
        # recover the manifest with the same tolerant reader static analysis uses.
        package, files, min_sdk, target_sdk, permissions = tolerant_identity(source)
        package = package if valid_package(package) else None  # resolved by Android at install
        if package is None:
            permissions = None  # unknown, not empty: phases that depend on them still run
    if package is not None and not valid_package(package):
        raise ValueError("Invalid APK package identifier")
    os.environ.update({"HOME": "/work", "ANDROID_SDK_ROOT": "/sdk", "ANDROID_AVD_HOME": "/work/avd"})
    abis = native_abis(files)
    api_level, tag = select_guest_profile(min_sdk, target_sdk, abis, os.environ.get("AEGIS_ANDROID_API"))
    image = SDK / f"system-images/android-{api_level}/{tag}/x86_64"
    if not image.is_dir():
        raise RuntimeError(f"Required Android API {api_level} {tag} guest is not installed")
    if bundle:
        paths, base = bundle
        INSTALL_FILES[:] = [str(paths[name]) for name in choose_install(list(paths), base, tag)]
    return {
        "package": package,
        "api_level": api_level,
        "image_tag": tag,
        "native_abis": sorted(abis),
        "image": image,
        "permissions": permissions,
        "sha256": hashlib.sha256(Path("/input/sample.apk").read_bytes()).hexdigest(),
    }


def run_phases(phases):
    ctx = context()
    parts = {}
    with (WORK / "emulator.log").open("wb") as log:
        guest = Guest(ctx["api_level"], ctx["image"], ctx["package"], log)
        try:
            for phase in phases:
                if phase == "baseline":
                    parts[phase] = phase_baseline(guest, ctx["package"])
                elif phase == "synthetic-http":
                    parts[phase] = phase_synthetic_http(guest, ctx["package"], ctx["permissions"])
                elif phase == "instrumented":
                    parts[phase] = phase_instrumented(guest, ctx["package"])
                else:
                    raise ValueError("Unknown sandbox phase")
        finally:
            guest.stop()
    meta = {k: ctx[k] for k in ("package", "api_level", "image_tag", "native_abis", "sha256")}
    for part in parts.values():
        part["context"] = meta
    return parts


def merge(parts, parallel=False):
    """Combine phase results into the stored runtime record (unchanged schema)."""
    from services.sandbox import scenarios
    from services.sandbox.observations import launch_ok, process_started

    baseline, instrumented = parts.get("baseline"), parts.get("instrumented")
    if not baseline or not instrumented:
        raise RuntimeError("Baseline and instrumented phase results are both required")
    simulation_part = parts.get("synthetic-http") or {
        "simulation": {"status": "inconclusive", "coverage_warnings": ["Synthetic HTTP phase did not report"]}
    }
    contexts = {json.dumps(p["context"], sort_keys=True) for p in parts.values() if "context" in p}
    if len(contexts) != 1:
        raise RuntimeError("Phase results describe different samples or guest profiles")
    ctx = json.loads(contexts.pop())
    if instrumented["fixture_hashes"] != baseline["fixture_hashes"]:
        raise RuntimeError("Fresh synthetic fixtures differ from baseline")
    simulation = dict(simulation_part["simulation"])
    if simulation_part.get("fixture_hashes") not in (None, baseline["fixture_hashes"]):
        simulation = {"status": "inconclusive", "coverage_warnings": ["Simulation fixture reset failed"]}
    package, api_level = ctx["package"] or baseline.get("package"), ctx["api_level"]
    if not valid_package(package) or instrumented.get("package", package) != package:
        raise RuntimeError("Phases installed different or unidentified packages")
    reset_checks = {"baseline": baseline["reset_check"]}
    if "reset_check" in simulation_part:
        reset_checks["synthetic-http"] = simulation_part["reset_check"]
    reset_checks["instrumented"] = instrumented["reset_check"]
    instrumentation = instrumented["instrumentation"]
    logs = baseline["logs"] + "\n" + instrumented["logs"]
    events = [
        {"category": "android_log", "detail": line[:1000]}
        for line in logs.splitlines()
        if package in line
        or any(t in line for t in ("Start proc", "FATAL EXCEPTION", "UnknownHostException", "avc: denied"))
    ][:250]
    ordered = [baseline, simulation_part, instrumented]
    dns: list[str] = []
    connections: list[dict] = []
    for part in ordered:
        for name in part.get("dns", []):
            if name not in dns:
                dns.append(name)
        for row in part.get("connections", []):
            if row not in connections and len(connections) < 200:
                connections.append(row)
    coverage_warnings = (
        list(baseline["coverage_warnings"])
        + instrumentation["coverage_warnings"]
        + simulation.get("coverage_warnings", [])
    )
    started = min(p["observation_started"] for p in ordered if "observation_started" in p)
    ended = max(p["ended"] for p in ordered if "ended" in p)
    return {
        "coverage_warnings": coverage_warnings,
        "provider": "Android isolated VM",
        "provenance": "sandbox_observed",
        "package": package,
        "sha256": ctx["sha256"],
        "info": {
            "guest": f"Android API {api_level} / x86_64"
            + (" / ARM translation" if ctx.get("image_tag") == "google_apis" else ""),
            "api_level": api_level,
            "image_tag": ctx.get("image_tag", "default"),
            "native_abis": ctx.get("native_abis", []),
            "duration_seconds": round(ended - started),
            "execution": "parallel_containers" if parallel else "sequential",
            "phases": [{"name": "baseline_ui", "duration_seconds": baseline["duration_seconds"]}]
            + (
                [
                    {
                        "name": "synthetic_http",
                        "duration_seconds": simulation.get("duration_seconds"),
                        "status": simulation["status"],
                    }
                ]
                if simulation["status"] != "not_selected"
                else []
            )
            + [
                {
                    "name": "instrumented_accelerated",
                    "duration_seconds": instrumentation["duration_seconds"],
                    "status": instrumentation["status"],
                }
            ],
            "final_process_snapshot_phase": "instrumented_post_relaunch",
            "launch": baseline["start"][:2000],
            "launch_succeeded": launch_ok(baseline["start"]) and baseline.get("process_started", True),
            "baseline_process_started": process_started(baseline["logs"], package),
            "instrumented_process_started": process_started(instrumented["logs"], package),
            "post_observation_relaunch": instrumented.get("relaunch", "")[:2000],
            "install": baseline["install"],
        },
        "process_tree": instrumented["process_tree"],
        "events": events,
        # Screens the app itself asked Android to open, per phase (e.g. Accessibility settings).
        "app_launches": {
            "baseline": baseline.get("app_launches", []),
            "instrumented": instrumented.get("app_launches", []),
        },
        "instrumentation": instrumentation,
        "scenarios": {
            "version": scenarios.VERSION,
            "fresh_state_per_phase": all(reset_checks.values()),
            "reset_verification": reset_checks,
            "reset_method": "cold_boot_from_read_only_system_image",
            "synthetic_fixtures": baseline["fixture_hashes"],
            "baseline": {"file_changes": baseline["file_changes"], "guided_ui": baseline["guided"]},
            "instrumented": {"file_changes": instrumented["file_changes"]},
            "network_simulation": simulation,
        },
        "network": {"dns": [{"request": name} for name in dns], "connections": connections},
        "summary": {"services": instrumented["services"], "package_state": instrumented["package_state"]},
        "artifacts": [a for p in ordered for a in p.get("artifacts", [])],
        "signatures": [],
        "containment": {
            "network": "none",
            "fresh_userdata": True,
            "apk_executed_only_in_guest": True,
        },
        "limitations": coverage_warnings
        + [
            f"Bounded multi-phase observation in an x86_64 Android API {api_level} guest; incompatible or emulator-aware apps may not exercise their payload.",
            "No internet/LAN access. Network packets include baseline, instrumentation and explicitly synthetic HTTP scenarios, plus Android background services; not automatically attributed C2.",
            "Only selected Java APIs in the instrumented primary process are hooked; this is not complete behavior coverage.",
        ],
    }


def run():
    """Sequential mode: all phases in this container, one fresh guest after another."""
    return merge(run_phases(PHASES))


if __name__ == "__main__":
    selected = os.environ.get("AEGIS_PHASE", "")
    if selected == "merge":
        print(json.dumps(merge(json.load(sys.stdin)["parts"], parallel=True)))
    elif selected:
        if selected not in PHASES:
            raise SystemExit("Unknown AEGIS_PHASE")
        print(json.dumps({"provenance": "sandbox_phase", "part": run_phases([selected])[selected]}))
    else:
        print(json.dumps(run()))
