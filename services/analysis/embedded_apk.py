"""Bounded recursive inspection of APK payloads, independent of member filename."""

import hashlib
import tempfile
from pathlib import Path

from services.analysis.apk_archive import open_member, read_member

MAX_PACKAGES = 4
MAX_BYTES = 64 * 1024 * 1024


def inspect(archive, members, depth, budget, analyze):
    records, findings, warnings = [], [], []
    for info in members:
        if info.is_dir() or info.file_size < 4:
            continue
        with open_member(archive, info) as stream:
            magic = stream.read(4)
        if magic != b"PK\x03\x04":
            continue
        if depth >= 2 or budget["packages"] >= MAX_PACKAGES or budget["bytes"] + info.file_size > MAX_BYTES:
            warnings.append("Embedded archive inspection budget reached: " + info.filename)
            continue
        data = read_member(archive, info)
        digest = hashlib.sha256(data).hexdigest()
        if digest in budget["seen"]:
            continue
        budget["seen"].add(digest)
        budget["bytes"] += len(data)
        with tempfile.TemporaryDirectory(prefix="aegis-nested-apk-") as folder:
            path = Path(folder) / "payload.apk"
            path.write_bytes(data)
            path.chmod(0o600)
            from services.analysis.android import is_apk

            if not is_apk(path):
                warnings.append("Embedded non-APK archive not recursively inspected: " + info.filename)
                continue
            budget["packages"] += 1
            try:
                child = analyze(path, _depth=depth + 1, _budget=budget)
            except Exception as exc:
                warnings.append(
                    f"Embedded APK inspection failed: {info.filename}: {type(exc).__name__}: {str(exc)[:160]}"
                )
                continue
        independent = child["behavior_findings"]
        learned = child["learned_classifier"]
        elevated = learned.get("detected") or any(f.get("points", 0) >= 70 for f in independent)
        record = {
            "member": info.filename,
            "sha256": digest,
            "bytes": len(data),
            "package": child["manifest"]["package"],
            "depth": depth + 1,
            "independent_elevated": bool(elevated),
            "behavior_findings": independent,
            "learned_classifier": learned,
            "embedded_packages": child.get("embedded_packages", []),
            "coverage_warnings": child["coverage_warnings"],
            "interpretation": "Packaged APK inspected as inert bytes; installation or execution is not established.",
        }
        records.append(record)
        warnings.extend("Embedded APK " + info.filename + ": " + w for w in child["coverage_warnings"])
        if elevated:
            findings.append(
                {
                    "id": "android.embedded_payload_risk",
                    "title": "An embedded APK has independently elevated code risk",
                    "points": 75,
                    "origin": "Recursive Android payload inspection",
                    "evidence": [record],
                    "interpretation": "An APK packaged inside this file triggers independent behavioral or learned-code checks. No antivirus, hash catalog, family label or reputation score contributes to this finding. Presence does not prove installation, execution or malicious intent.",
                }
            )
    return records, findings, warnings
