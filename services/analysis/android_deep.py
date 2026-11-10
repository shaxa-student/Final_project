"""Bounded independent data-flow/native evidence. No generic leak-to-malware scoring."""

import hashlib
import json
import shutil
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from apps.api.aegis.config import ROOT, settings
from services.analysis.apk_archive import read_member
from services.analysis.process import run_tool

VERSION = "android-deep-v2"
SOURCES = ROOT / "rules/android-deep/SourcesAndSinks.txt"
FLOW_JAR = "flowdroid/soot-infoflow-cmd-2.15.1-jar-with-dependencies.jar"
FLOW_HASH = "51dadead47a173c494c2fa4855b1e8bd3b54e702a2c4b5ed58e60153009ae218"


def plan(android, sha):
    groups = {
        g for m in android.get("concealment", {}).get("method_signals", []) for g in m.get("groups", {})
    }
    established = any(f.get("points", 0) >= 70 for f in android.get("behavior_findings", []))
    audit = int(sha[:8], 16) % 20 == 0
    native = bool(android.get("native_libraries"))
    sensitive = bool(groups & {"sensitive_access", "credential_input", "sms_sending", "remote_message"})
    return {
        "version": VERSION,
        "flowdroid": (not established and sensitive) or audit,
        "native": native and (not established or audit),
        "audit_sample": audit,
        "reason": "Bounded follow-up for unresolved sensitive/native paths; deterministic 1-in-20 hash audit also checks routing omissions.",
        "score_effect": 0,
    }


def parse_flows(data):
    if len(data) > 8 * 1024 * 1024 or b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("Unsafe or oversized FlowDroid XML")
    root = ET.fromstring(data)
    if root.tag != "DataFlowResults":
        raise ValueError("Unexpected FlowDroid result root")
    flows: list[dict] = []
    count = 0
    for result in root.findall("./Results/Result"):
        sink = result.find("Sink")
        if sink is None:
            continue
        for source in result.findall("./Sources/Source"):
            count += 1
            if len(flows) >= 24:
                continue
            path = source.findall("./TaintPath/PathElement")
            flows.append(
                {
                    "source": {k: str(v)[:1800] for k, v in source.attrib.items()},
                    "sink": {k: str(v)[:1800] for k, v in sink.attrib.items()},
                    "path": [{k: str(v)[:1800] for k, v in p.attrib.items()} for p in path[:32]],
                    "omitted_path_elements": max(0, len(path) - 32),
                }
            )
    termination = root.get("TerminationState", "Unknown")
    warnings = [] if termination == "Success" else ["FlowDroid terminated with " + termination]
    if count > len(flows):
        warnings.append("FlowDroid evidence display count limit reached")
    return {
        "status": "completed" if termination == "Success" else "partial",
        "termination": termination,
        "flows": flows,
        "flow_count": count,
        "coverage_warnings": warnings,
    }


def parse_missing_summaries(data):
    if len(data) > 8 * 1024 * 1024 or b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("Unsafe or oversized missing-summary XML")
    root = ET.fromstring(data)
    if root.tag != "MissingSummaries" or root.find("Classes") is None:
        raise ValueError("Unexpected missing-summary result")
    return len(root.findall("./Classes/Class"))


def flowdroid(path, folder, tools, timeout):
    jar = tools / FLOW_JAR
    if not jar.is_file() or hashlib.sha256(jar.read_bytes()).hexdigest() != FLOW_HASH:
        raise ValueError("Pinned FlowDroid artifact unavailable or mismatched")
    apk = folder / "sample.apk"
    shutil.copyfile(path, apk)
    output = folder / "flows.xml"
    args = [
        "java",
        "-Dorg.slf4j.simpleLogger.logFile=System.out",
        "-Xmx1536m",
        "-XX:CompressedClassSpaceSize=128m",
        "-XX:ReservedCodeCacheSize=128m",
        "-jar",
        str(jar),
        "-a",
        str(apk),
        "-p",
        str(tools / "android-build"),
        "-s",
        str(SOURCES),
        "-o",
        str(output),
        "-ct",
        "25",
        "-dt",
        "60",
        "-rt",
        "15",
        "-mt",
        "2",
        "-cp",
        "-ms",
        str(folder / "missing-summaries.txt"),
    ]
    log = run_tool(args, folder, timeout=timeout, memory_mb=4096)
    if output.is_file():
        result = parse_flows(output.read_bytes())
    else:
        # FlowDroid can exit 0 after an analysis error or absent source/sink roots.
        result = {
            "status": "inconclusive",
            "flows": [],
            "flow_count": 0,
            "coverage_warnings": [
                "FlowDroid produced no structured result; this is not a negative detection"
            ],
        }
    if not output.is_file() and any(
        text in log for text in ["No sources found, aborting analysis", "No sinks found, aborting analysis"]
    ):
        # FlowDroid built the call graph and searched it for every configured source and
        # sink; with none on one side, no modeled source-to-sink flow can exist. That is a
        # completed negative for the modeled configuration, not missing coverage. Code that
        # FlowDroid cannot see (reflection, dynamic loading, native) is reported by separate
        # warnings, and missing library summaries below still mark the result partial.
        result = {
            "status": "completed",
            "flows": [],
            "flow_count": 0,
            "coverage_warnings": [],
            "notes": [
                "FlowDroid found no reachable configured sources or sinks, so no modeled source-to-sink flow exists; this is not proof that the app has no data flows."
            ],
        }
    missing = folder / "missing-summaries.txt"
    if missing.exists():
        try:
            with missing.open("rb") as stream:
                data = stream.read(8 * 1024 * 1024 + 1)
            count = parse_missing_summaries(data)
            result["missing_summary_classes"] = count
            if count:
                result["missing_summaries"] = data.decode(errors="replace")[:4000]
                result["coverage_warnings"].append(
                    "Unmodeled library summaries remain; see missing_summaries"
                )
        except (OSError, ValueError, ET.ParseError) as exc:
            result["coverage_warnings"].append("Missing-summary inspection failed: " + type(exc).__name__)
    if result["coverage_warnings"] and result["status"] == "completed":
        result["status"] = "partial"
    result.update(
        engine="FlowDroid 2.15.1 / default StubDroid",
        log_tail=log[-3500:],
        artifact_sha256=FLOW_HASH,
        interpretation="Possible static source-to-sink flows under configured models, not observed transfer or proof of malicious intent. Callback, alias, framework and native modeling may be incomplete.",
    )
    return result


def native(path, folder, tools):
    homes = sorted((tools / "ghidra").glob("ghidra_12.1.4_PUBLIC"))
    if not homes:
        raise ValueError("Pinned Ghidra installation unavailable")
    libraries: list[dict] = []
    warnings: list[str] = []
    with zipfile.ZipFile(path) as archive:
        members = [i for i in archive.infolist() if i.filename.endswith(".so")]
        # Prefer ARM64 when multiple ABI copies exist; no package namespace exemptions.
        members.sort(key=lambda i: ("/arm64-v8a/" not in i.filename, i.file_size, i.filename))
        seen = set()
        for member in members:
            name = member.filename.rsplit("/", 1)[-1]
            if name in seen:
                continue
            seen.add(name)
            if len(libraries) >= 2 or member.file_size > 8 * 1024 * 1024:
                warnings.append("Native library count/size budget reached")
                continue
            lib = folder / ("native-" + str(len(libraries)) + ".so")
            data = read_member(archive, member)
            if not data.startswith(b"\x7fELF"):
                warnings.append("Native member is not ELF: " + member.filename)
                continue
            lib.write_bytes(data)
            out = folder / (lib.stem + ".json")
            try:
                log = run_tool(
                    [
                        str(homes[0] / "support/analyzeHeadless"),
                        str(folder),
                        lib.stem,
                        "-import",
                        str(lib),
                        "-analysisTimeoutPerFile",
                        "30",
                        "-max-cpu",
                        "2",
                        "-scriptPath",
                        str(ROOT / "scripts/ghidra"),
                        "-postScript",
                        "AndroidNative.java",
                        str(out),
                        "-deleteProject",
                    ],
                    folder,
                    timeout=60,
                    memory_mb=4096,
                )
                if not out.exists() or out.stat().st_size > 1048576:
                    raise ValueError("No bounded native analysis result")
                result = json.loads(out.read_text())
                result["log_tail"] = log[-1000:]
                result["status"] = "partial" if result.get("analysis_timeout") else "completed"
                if result.get("analysis_timeout"):
                    warnings.append("Native automatic analysis timed out: " + member.filename)
            except Exception as exc:
                result = {"status": "inconclusive", "diagnostic": str(exc)[:1000]}
                warnings.append("Native analysis incomplete: " + member.filename)
            libraries.append(
                {"member": member.filename, "sha256": hashlib.sha256(data).hexdigest(), **result}
            )
    return {
        "engine": "Ghidra 12.1.4",
        "status": "partial" if warnings else "completed",
        "libraries": libraries,
        "coverage_warnings": sorted(set(warnings)),
        "interpretation": "Native exports, selected decompilation and direct call references. Indirect JNI registrations and execution remain unproved. No native result alone adds malware points.",
    }


def analyze(path, android):
    config = settings()
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    selection = plan(android, sha)
    result = {"version": VERSION, "plan": selection, "score_effect": 0, "coverage_warnings": []}
    if not config.android_deep_enabled:
        return {**result, "status": "disabled"}
    if path.stat().st_size > 40 * 1024 * 1024:
        return {
            **result,
            "status": "inconclusive",
            "coverage_warnings": ["Deep APK analysis size budget reached"],
        }
    tools = config.android_deep_tools.resolve()
    fingerprints = {
        "source": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "sources_sinks": hashlib.sha256(SOURCES.read_bytes()).hexdigest(),
        "native_script": hashlib.sha256(
            (ROOT / "scripts/ghidra/AndroidNative.java").read_bytes()
        ).hexdigest(),
    }
    for tool in ["flowdroid", "ghidra"]:
        manifest = tools / tool / "manifest.json"
        fingerprints[tool] = (
            hashlib.sha256(manifest.read_bytes()).hexdigest() if manifest.exists() else "missing"
        )
    platform = tools / "android-build/android-36/android.jar"
    fingerprints["platform"] = (
        hashlib.sha256(platform.read_bytes()).hexdigest() if platform.exists() else "missing"
    )
    key = hashlib.sha256(
        json.dumps([sha, selection, fingerprints, config.android_deep_timeout], sort_keys=True).encode()
    ).hexdigest()
    cache = config.android_deep_cache / (key + ".json")
    if cache.is_file() and cache.stat().st_size < 2 * 1024 * 1024:
        try:
            saved = json.loads(cache.read_text())
            if saved.get("cache_key") == key and saved.get("sha256") == sha:
                return {**saved, "cache_hit": True}
        except (ValueError, OSError):
            pass
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="aegis-deep-") as tmp:
        folder = Path(tmp)
        for name in ["flowdroid", "native"]:
            if not selection[name]:
                result[name] = {"status": "not_selected", "coverage_warnings": []}
                continue
            try:
                result[name] = (
                    flowdroid(path, folder, tools, config.android_deep_timeout)
                    if name == "flowdroid"
                    else native(path, folder, tools)
                )
            except Exception as exc:
                result[name] = {
                    "status": "inconclusive",
                    "coverage_warnings": [name + ": " + str(exc)[:1000]],
                }
            result["coverage_warnings"].extend(result[name].get("coverage_warnings", []))
    result.update(
        status="partial" if result["coverage_warnings"] else "completed",
        sha256=sha,
        seconds=round(time.monotonic() - started, 3),
        cache_key=key,
        cache_hit=False,
        fingerprints=fingerprints,
    )
    if all(result[name].get("status") in {"completed", "not_selected"} for name in ["flowdroid", "native"]):
        cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(mode="w", dir=cache.parent, delete=False) as f:
            json.dump(result, f)
        Path(f.name).replace(cache)
    return result
