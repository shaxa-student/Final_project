"""Offline ClamAV signature scanning with bounded archive expansion; never executes input."""

import shutil
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from apps.api.aegis.config import settings
from services.analysis.process import Unavailable, run_tool


def database_status() -> dict:
    """Use the signed database's publication time, never the local copy/mtime."""
    database = settings().clamav_database
    versions = []
    daily_timestamp = None
    for source in sorted([*database.glob("*.cvd"), *database.glob("*.cld")]):
        try:
            with source.open("rb") as stream:
                header = stream.read(512).decode("ascii", errors="replace").strip()
            fields = header.split(":")
            timestamp = int(fields[8]) if len(fields) >= 9 and fields[0] == "ClamAV-VDB" else None
            published = datetime.fromtimestamp(timestamp, UTC).isoformat() if timestamp else None
            versions.append(
                {
                    "file": source.name,
                    "header": header,
                    "bytes": source.stat().st_size,
                    "published_at": published,
                    "version": fields[2] if timestamp else None,
                }
            )
            if source.stem == "daily":
                daily_timestamp = timestamp
        except (OSError, ValueError, OverflowError):
            versions.append({"file": source.name, "error": "Unreadable or invalid database header"})
    age = round((time.time() - daily_timestamp) / 3600, 2) if daily_timestamp else None
    freshness = (
        "missing"
        if not versions
        else "unknown"
        if age is None or age < -0.1
        else "stale"
        if age > settings().clamav_max_signature_age_hours
        else "current"
    )
    return {
        "installed": bool(shutil.which("clamscan")),
        "database_configured": bool(versions),
        "freshness": freshness,
        "age_hours": age,
        "databases": versions,
        "max_age_hours": settings().clamav_max_signature_age_hours,
    }


def scan(path: Path) -> dict:
    executable = shutil.which("clamscan")
    database = settings().clamav_database
    health = database_status()
    if not executable or not health["database_configured"]:
        raise Unavailable(
            "ClamAV or its signature database is missing. Install clamscan and run the documented signature update."
        )
    warnings = []
    if health["freshness"] != "current":
        warnings.append(
            "Antivirus signature freshness is " + health["freshness"] + "; current coverage is unconfirmed."
        )
    with tempfile.TemporaryDirectory(prefix="aegis-av-") as folder:
        root = Path(folder)
        version = run_tool([executable, "--version", "--database=" + str(database)], root, timeout=15).strip()
        output = run_tool(
            [
                executable,
                "--database=" + str(database),
                "--no-summary",
                "--stdout",
                "--allmatch=yes",
                "--alert-encrypted=yes",
                "--alert-broken=yes",
                "--alert-broken-media=yes",
                "--tempdir=" + folder,
                "--max-filesize=" + str(settings().max_upload_bytes),
                "--max-scansize=" + str(settings().max_apk_expanded_bytes),
                "--max-recursion=8",
                "--max-files=" + str(settings().max_apk_entries),
                "--alert-exceeds-max=yes",
                str(path),
            ],
            root,
            accepted_codes=(0, 1),
        )
    detections = list(
        dict.fromkeys(
            line.rsplit(": ", 1)[-1][:-6] for line in output.splitlines() if line.endswith(" FOUND")
        )
    )
    limited = [name for name in detections if name.startswith("Heuristics.Limits.Exceeded")]
    uninspected = [
        name for name in detections if name.startswith(("Heuristics.Encrypted", "Heuristics.Broken"))
    ]
    detections = [name for name in detections if name not in limited + uninspected]
    if limited:
        warnings.append("Archive scan limits were reached; contents were not fully inspected.")
    if uninspected:
        warnings.append(
            "Encrypted or damaged contents could not be fully inspected: " + ", ".join(uninspected)
        )
    return {
        "status": "detected" if detections else "incomplete" if warnings else "no_detection",
        "detections": detections,
        "engine_version": version,
        "databases": health["databases"],
        "signature_freshness": health["freshness"],
        "signature_age_hours": health["age_hours"],
        "coverage_warnings": warnings,
        "uninspected": uninspected,
        "limits_hit": limited,
        "limitations": [
            "Signature detection is an engine assertion, not observed execution. No match does not establish safety."
        ]
        + warnings,
    }


def rescan_without_padding(first: dict, view: Path) -> dict:
    """Preserve all positive evidence and limits across both archive views."""
    try:
        second = scan(view)
    except (Unavailable, OSError, RuntimeError, ValueError):
        return {**first, "padding_rescan": False}
    merged = {
        key: list(dict.fromkeys(first[key] + second[key]))
        for key in ("detections", "limits_hit", "uninspected", "coverage_warnings", "limitations")
    }
    return {
        **first,
        **merged,
        "status": "detected" if merged["detections"] else "incomplete",
        "padding_rescan": True,
    }
