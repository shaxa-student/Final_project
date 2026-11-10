"""Pinned APKiD protection fingerprints are visibility signals, never malware labels."""

import hashlib
import json
import sys
import tempfile
from pathlib import Path

from services.analysis.process import run_tool


def inspect(path):
    warnings: list[str] = []
    try:
        import apkid

        with tempfile.TemporaryDirectory(prefix="aegis-apkid-") as folder:
            output = run_tool(
                [
                    sys.executable,
                    "-c",
                    "from apkid.main import main; main()",
                    "-j",
                    "-t",
                    "10",
                    "--entry-max-scan-size",
                    "33554432",
                    "--scan-depth",
                    "2",
                    str(path.resolve()),
                ],
                Path(folder),
                timeout=45,
            )
        parsed = json.loads(output)
        matches = []
        for member in parsed.get("files", []):
            location = member["filename"].split("!", 1)[-1] if "!" in member["filename"] else "APK container"
            for category, names in member.get("matches", {}).items():
                if category in {
                    "packer",
                    "obfuscator",
                    "anti_debug",
                    "anti_vm",
                    "anti_hook",
                    "anti_disassembly",
                    "anti_root",
                }:
                    matches.append({"category": category, "names": names, "member": location})
        base = Path(apkid.__file__).parent
        rule_files = sorted(p for p in base.rglob("*") if p.suffix in {".yar", ".yara", ".yarc"})
        digest = hashlib.sha256(
            b"".join(p.relative_to(base).as_posix().encode() + p.read_bytes() for p in rule_files)
        ).hexdigest()
        return {
            "status": "completed",
            "engine": "APKiD",
            "version": parsed.get("apkid_version"),
            "rules_sha256": digest if rule_files else None,
            "matches": matches,
            "coverage_warnings": warnings,
            "interpretation": "Protection/anti-analysis fingerprints can occur in legitimate apps. They do not establish malware; they limit what a negative scan can establish.",
        }
    except Exception as exc:
        return {
            "status": "unavailable",
            "engine": "APKiD",
            "matches": [],
            "coverage_warnings": [
                "Protection fingerprinting unavailable: " + type(exc).__name__ + ": " + str(exc)[:200]
            ],
        }
