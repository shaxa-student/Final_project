import hashlib
import importlib.metadata
import ipaddress
import json
import math
import re
import tomllib
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import tldextract

from apps.api.aegis.config import ROOT, settings

DOMAIN_SUFFIX = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def version(package):
    if package == "droidlens":
        return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return "unavailable"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return round(-sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()), 4)


def metadata(path: Path) -> dict:
    data = path.read_bytes()
    base = {
        "size": len(data),
        "entropy": entropy(data),
        "format": "unsupported",
        "limitations": [],
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }
    from services.analysis.android import is_apk

    if not is_apk(path):
        raise ValueError("Only Android APK packages are supported")
    base.update(format="APK", limitations=["Manifest, DEX and assets are inspected in the Android stage."])

    return base


def strings(path: Path, limit: int = 10000) -> dict:
    data = path.read_bytes()
    result: list[dict] = []
    truncated = False
    for pattern, encoding in [(rb"[\x20-\x7e]{5,}", "ascii"), (rb"(?:[\x20-\x7e]\x00){5,}", "utf-16-le")]:
        for match in re.finditer(pattern, data):
            if len(result) >= limit:
                truncated = True
                break
            text = match.group().decode(encoding)
            result.append(
                {
                    "value": text[:2048],
                    "offset": match.start(),
                    "encoding": encoding,
                    "truncated": len(text) > 2048,
                }
            )
    for match in re.finditer(rb"[^\x00-\x1f\x7f]{5,}", data):
        if len(result) >= limit:
            truncated = True
            break
        try:
            value = match.group().decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not value.isascii() and all(c.isprintable() for c in value):
            result.append(
                {
                    "value": value[:2048],
                    "offset": match.start(),
                    "encoding": "utf-8",
                    "truncated": len(value) > 2048,
                }
            )
    return {"items": sorted(result, key=lambda x: x["offset"]), "truncated": truncated, "limit": limit}


def extract_indicators(items: list[dict]) -> list[dict]:
    from services.analysis.intel import SECRET_PATTERNS

    found = []
    seen = set()
    patterns = {
        **SECRET_PATTERNS,
        "url": r'https?://[^\s<>"\'\x00]+',
        "ip": r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
        "domain": r"(?<![\w@.-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?![\w.-])",
        "email": r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,63}",
        "ipv6": r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])",
        "user_agent_candidate": r"Mozilla/\d\.\d[^\r\n\x00]{0,200}",
    }
    for item in items:
        for kind, pattern in patterns.items():
            for match in re.finditer(pattern, item["value"]):
                # credential_assignment captures only the secret value, not the variable name
                value = (match.group(1) if match.re.groups else match.group()).rstrip(".,);]")
                context = {}
                if kind in {"ip", "ipv6"}:
                    try:
                        ip = ipaddress.ip_address(value)
                        value = ip.compressed
                        context = {
                            "private": ip.is_private,
                            "global": ip.is_global,
                            "reserved": ip.is_reserved,
                        }
                    except ValueError:
                        continue
                if kind == "domain":
                    value = value.lower().rstrip(".")
                    if value.endswith(
                        (
                            ".dll",
                            ".exe",
                            ".pdb",
                            ".obj",
                            ".sys",
                            ".xml",
                            ".png",
                            ".jpg",
                            ".dex",
                            ".arsc",
                            ".java",
                            ".kt",
                            ".smali",
                            ".class",
                            ".json",
                            ".properties",
                            ".gradle",
                        )
                    ):
                        continue
                    if not DOMAIN_SUFFIX(value).suffix and not value.endswith(
                        (".test", ".example", ".invalid", ".localhost", ".onion", ".local")
                    ):
                        continue
                    context = {
                        "reserved_example": value.endswith((".test", ".example", ".invalid", ".localhost"))
                        or value in {"example.com", "example.org", "example.net"}
                    }
                if kind == "url":
                    try:
                        parts = urlsplit(value)
                        if parts.hostname and parts.password:
                            # Hard-coded login inside a URL (e.g. ftp://user:pass@host): keep as a secret.
                            kind = "url_with_credentials"
                        elif not parts.hostname or parts.username:
                            continue
                        if kind == "url":
                            value = urlunsplit(
                                (parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, "")
                            )
                    except ValueError:
                        continue
                key = (kind, value, item.get("offset"))
                if key in seen:
                    continue
                seen.add(key)
                found.append(
                    {
                        "type": kind,
                        "value": value,
                        "offset": item.get("offset"),
                        "source_string": item["value"][:250],
                        "context": context,
                        "provenance": "extracted_candidate",
                    }
                )
                if len(found) >= 5000:
                    return found
    return found


def yara_rule_sources() -> list[tuple[Path, str]]:
    root = settings().yara_rules_root
    paths = sorted(p for p in root.rglob("*") if p.suffix in {".yar", ".yara"})
    if not paths or len(paths) > 1000:
        raise ValueError("YARA rules directory must contain 1–1000 source files")
    total = 0
    result = []
    for path in paths:
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("YARA rule symlinks are not permitted")
        total += path.stat().st_size
        if total > 16 * 1024 * 1024:
            raise ValueError("YARA rule source budget exceeded")
        result.append((path, path.read_text()))
    return result


def yara_manifest(sources=None) -> dict:
    sources = yara_rule_sources() if sources is None else sources
    files = [
        {
            "file": str(path.relative_to(settings().yara_rules_root)),
            "sha256": hashlib.sha256(source.encode()).hexdigest(),
        }
        for path, source in sources
    ]
    return {"files": files, "sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()}


def yara_scan(path: Path) -> dict:
    import yara_x

    sources = yara_rule_sources()
    manifest = yara_manifest(sources)
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    for index, (_, source) in enumerate(sources):
        compiler.new_namespace(f"pack_{index}")
        compiler.add_source(source)
    scanner = yara_x.Scanner(compiler.build())
    scanner.set_timeout(30)
    matches: list[dict] = []
    warnings: list[str] = []

    def scan_content(data, member):
        for r in scanner.scan(data).matching_rules:
            if len(matches) >= 500:
                warnings.append("YARA match budget reached")
                return
            matches.append(
                {
                    "rule": r.identifier,
                    "namespace": r.namespace,
                    "tags": list(r.tags),
                    "metadata": dict(r.metadata),
                    "member": member,
                    "matches": [
                        {"pattern": p.identifier, "offset": m.offset, "length": m.length}
                        for p in r.patterns
                        for m in p.matches
                    ][:200],
                }
            )

    scan_content(path.read_bytes(), None)
    total = 0
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        # Deliberately malformed archive the strict reader rejects: raw bytes were scanned above.
        warnings.append("Archive members not scanned individually: ZIP structure is malformed")
        archive = None
    if archive is not None:
        with archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if (
                    info.file_size > 32 * 1024 * 1024
                    or total + info.file_size > settings().max_apk_expanded_bytes
                ):
                    warnings.append("YARA member byte budget reached: " + info.filename)
                    continue
                if info.flag_bits & 1:
                    warnings.append("Encrypted member not inspected: " + info.filename)
                    continue
                with archive.open(info) as stream:
                    data = stream.read(32 * 1024 * 1024 + 1)
                total += len(data)
                scan_content(data, info.filename)
    return {
        "ruleset_sha256": manifest["sha256"],
        "rule_sources": manifest["files"],
        "matches": matches,
        "coverage_warnings": list(dict.fromkeys(warnings)),
        "limitations": [
            "Historical supplemental Android signatures; no match does not establish safety.",
            "Offsets identify uncompressed member content when member is set.",
        ],
    }


def machine_verdict(total):
    """Library label for a machine triage score; never 'malicious' (no attribution claim)."""
    return "high_risk" if total >= 70 else "suspicious" if total >= 20 else "no_detection"


def score(
    metadata_result,
    yara_result,
    antivirus_result=None,
    heuristic_result=None,
    reputation_result=None,
    learned_result=None,
):
    contributions = []
    learned = learned_result or {}
    if learned.get("status") in {"completed", "limited"} and learned.get("detected") is True:
        contributions.append(
            {
                "feature": "Learned Android code classification",
                "points": 75,
                "location": learned.get("model_version", "Android semantic model")
                + " — elevated statistical signal",
                "model_sha256": learned.get("model_sha256"),
            }
        )
    if (reputation_result or {}).get("match"):
        contributions.append(
            {
                "feature": "Public malware catalog hash match",
                "points": 85,
                "location": reputation_result["sha256"],
                "source": reputation_result["source"],
            }
        )
    for detection in (antivirus_result or {}).get("detections", [])[:1]:
        contributions.append(
            {"feature": "Antivirus signature detection", "points": 85, "location": detection}
        )
    seen_heuristics = set()
    for finding in (heuristic_result or {}).get("findings", []):
        if finding["id"] not in seen_heuristics:
            seen_heuristics.add(finding["id"])
            contributions.append(
                {
                    "feature": "Independent static correlation",
                    "points": finding["points"],
                    "location": finding["title"],
                }
            )
    seen_rules = set()
    for rule in yara_result.get("matches", []):
        if "fixture" not in rule.get("tags", []) and rule["rule"] not in seen_rules:
            seen_rules.add(rule["rule"])
            contributions.append({"feature": "YARA rule match", "points": 20, "location": rule["rule"]})
    total = min(100, sum(c["points"] for c in contributions))
    return {
        "score": total,
        "verdict": machine_verdict(total),
        "contributions": contributions,
        "heuristic_score": min(
            100,
            sum(
                c["points"]
                for c in contributions
                if c["feature"]
                not in {
                    "Antivirus signature detection",
                    "YARA rule match",
                    "Public malware catalog hash match",
                }
            ),
        ),
        "antivirus_detected": bool((antivirus_result or {}).get("detections")),
        "reputation_detected": bool((reputation_result or {}).get("match")),
        "learned_detected": any(c["feature"] == "Learned Android code classification" for c in contributions),
        "limitations": [
            "Deterministic triage score, not a probability. No detection does not establish safety.",
            "The limited validation corpus does not establish population-wide detection accuracy.",
        ],
        "formula_version": "6-android-learned",
    }
