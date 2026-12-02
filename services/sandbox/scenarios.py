"""Deterministic synthetic data and bounded UI scenarios inside the disposable guest."""

import hashlib
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

VERSION = "android-scenarios-v3"
FIXTURE_DIR = "/sdcard/Download/AegisFixtures"
FIXTURES = {
    "document.txt": b"Synthetic analysis document. No personal information.\n" * 20,
    "report.pdf": b"%PDF-1.1\n% Synthetic analysis document, no personal information.\n%%EOF\n",
    "photo.jpg": b"\xff\xd8\xff\xfe\x00\x20Synthetic analysis image fixture\xff\xd9",
}


def wait_for_storage(adb, seconds=30):
    # boot_completed can precede vold mounting shared storage in a fresh guest.
    # On Android 10+ (measured on the API 36 guest) mkdir succeeds ~5 s before file
    # creation is permitted through the storage FUSE layer, so readiness must be
    # proven by creating and removing a real file, exactly what fixture pushes need.
    # Fixed shell program only; APK-controlled strings never enter this probe.
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            ready = adb(
                "shell",
                "if [ -d /sdcard ] && mkdir -p /sdcard/Download/AegisFixtures"
                " && echo ready > /sdcard/Download/AegisFixtures/.aegis-probe"
                " && rm /sdcard/Download/AegisFixtures/.aegis-probe; then echo AEGIS_STORAGE_READY; fi",
                timeout=3,
                required=False,
            )
            if ready.strip() == "AEGIS_STORAGE_READY":
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise TimeoutError("Android shared storage did not become writable before fixture setup")


def prepare(adb, work):
    folder = Path(work) / "fixtures"
    folder.mkdir(exist_ok=True)
    wait_for_storage(adb)
    for name, content in FIXTURES.items():
        source = folder / name
        source.write_bytes(content)
        adb("push", str(source), FIXTURE_DIR + "/" + name)
    return {name: hashlib.sha256(data).hexdigest() for name, data in FIXTURES.items()}


def snapshot(adb):
    # Fixed directory and a fixed shell program, never interpolate APK-controlled paths.
    raw = adb(
        "shell",
        "find /sdcard/Download/AegisFixtures -maxdepth 1 -type f -exec sha256sum {} \\;",
        timeout=15,
    )
    files = {}
    for line in raw.splitlines()[:128]:
        match = re.fullmatch(r"([0-9a-f]{64})\s+(/sdcard/Download/AegisFixtures/[^/]+)", line)
        if match:
            files[match[2].rsplit("/", 1)[-1]] = match[1]
    return files


def compare(before, after):
    return {
        "before": before,
        "after": after,
        "removed": sorted(before.keys() - after.keys()),
        "created": sorted(after.keys() - before.keys()),
        "changed": sorted(k for k in before.keys() & after.keys() if before[k] != after[k]),
        "interpretation": "Changes to synthetic guest files during this phase; no malware intent or process attribution is inferred from file changes alone.",
    }


def candidates(xml, package):
    if len(xml) > 500000 or "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        return []
    root = ET.fromstring(xml)
    found = []
    for node in root.iter("node"):
        if node.get("package") != package or node.get("enabled") != "true":
            continue
        # Touch only the target's widgets; never accept unrelated system dialogs.
        if node.get("clickable") != "true" or node.get("password") == "true":
            continue
        bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if bounds:
            x1, y1, x2, y2 = map(int, bounds.groups())
            if 0 <= x1 < x2 <= 480 and 0 <= y1 < y2 <= 800:
                found.append(
                    {
                        "resource_id": node.get("resource-id", "")[:200],
                        "bounds": list(map(int, bounds.groups())),
                    }
                )
    return found[:40]


def explore(adb, package, seconds=15):
    events, warnings, visited = [], [], set()
    deadline = time.monotonic() + seconds
    for _ in range(4):
        if time.monotonic() >= deadline:
            break
        try:
            adb("shell", "uiautomator", "dump", "/data/local/tmp/aegis-ui.xml", timeout=5)
            xml = adb("shell", "cat", "/data/local/tmp/aegis-ui.xml", timeout=3)
            state = hashlib.sha256(xml.encode()).hexdigest()
            choices = candidates(xml[xml.find("<?xml") :], package)
            chosen = next((n for n in choices if (state, str(n)) not in visited), None)
            if not chosen:
                break
            visited.add((state, str(chosen)))
            x1, y1, x2, y2 = chosen["bounds"]
            adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2), timeout=3)
            events.append({"kind": "guided_ui_tap", "state_sha256": state, **chosen})
        except Exception as exc:
            warnings.append("Guided UI scenario incomplete: " + type(exc).__name__)
            break
    return {
        "version": VERSION,
        "events": events,
        "coverage_warnings": warnings,
        "limitations": [
            "At most four target-app widget taps; no credentials, automatic consent or complete UI coverage."
        ],
    }


def verify_fresh(adb, package, fixture_hashes):
    if package and "package:" + package in adb("shell", "pm", "list", "packages").splitlines():
        raise RuntimeError("Fresh guest unexpectedly contains the target package")
    if snapshot(adb) != fixture_hashes:
        raise RuntimeError("Synthetic guest fixture integrity check failed")
