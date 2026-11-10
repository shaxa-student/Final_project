"""Bounded upstream data-flow rules plus explicit cross-capability correlations; no AV input."""

import contextlib
import hashlib
import json
import sys
import tempfile
from pathlib import Path

from apps.api.aegis.config import settings

LIBRARIES = ("Landroid/", "Landroidx/", "Lcom/google/", "Lkotlin/", "Lorg/apache/")


def correlate(rows, manifest):
    # Full flow evidence is required. Namespace alone is never trusted: malware can impersonate SDKs.
    complete = []
    for row in rows:
        locations = [name for entry in row.get("register", []) for name in entry]
        if row.get("confidence") == "100%" and locations:
            complete.append(
                {
                    "rule": row["rule"],
                    "description": row["crime"],
                    "methods": locations[:5],
                    "library_namespace": all(name.startswith(LIBRARIES) for name in locations),
                    "apis": row.get("native_api", []),
                    "labels": row.get("label", []),
                }
            )

    def with_api(cls, names):
        return [
            r for r in complete if any(a.get("class") == cls and a.get("method") in names for a in r["apis"])
        ]

    groups = {
        "message_content": with_api(
            "Landroid/telephony/SmsMessage;", {"getMessageBody", "getDisplayMessageBody"}
        ),
        "recording": with_api("Landroid/media/MediaRecorder;", {"start"}),
        "message_sending": with_api(
            "Landroid/telephony/SmsManager;", {"sendTextMessage", "sendMultipartTextMessage"}
        ),
        "network": with_api("Ljava/net/HttpURLConnection;", {"connect", "getInputStream", "setRequestMethod"})
        + with_api("Ljava/net/URL;", {"openConnection"}),
        "background_service": with_api("Landroid/content/Context;", {"startService"}),
    }
    findings = []
    if all(groups.values()) and any(
        c["type"] == "receiver" and c["enabled"] for c in manifest.get("components", [])
    ):
        findings.append(
            {
                "id": "android.background_surveillance_controls",
                "title": "Background service combines message access, recording, SMS sending and network control",
                "points": 70,
                "origin": "Android DEX data-flow correlations",
                "evidence": [
                    {"capability": group, "rule": rows[0]["rule"], "methods": rows[0]["methods"]}
                    for group, rows in groups.items()
                ],
                "interpretation": "Multiple sensitive code capabilities have full rule-level flow matches and coexist with a declared receiver. This is a high-risk surveillance/control combination; cross-feature data exfiltration, execution and malicious intent are not proven. Legitimate management apps can also match.",
            }
        )
    # Score only complete sensitive source/sink rule matches, never isolated API references.
    flow_pairs = [
        (
            "android.sms_to_http_flow",
            "SMS content and an HTTP output stream share a matched code flow",
            65,
            ("Landroid/telephony/SmsMessage;", "getMessageBody"),
            ("Ljava/net/HttpURLConnection;", "getOutputStream"),
        ),
        (
            "android.sms_forward_flow",
            "Incoming SMS content feeds a matched SMS sending flow",
            50,
            ("Landroid/telephony/SmsMessage;", "getMessageBody"),
            ("Landroid/telephony/SmsManager;", "sendTextMessage"),
        ),
        (
            "android.remote_sms_control",
            "Network retrieval and SMS sending share a matched code flow",
            45,
            ("Ljava/net/URL;", "openConnection"),
            ("Landroid/telephony/SmsManager;", "sendTextMessage"),
        ),
    ]
    for identifier, title, points, source, sink in flow_pairs:
        matched = [
            r for r in complete if {source, sink} <= {(a.get("class"), a.get("method")) for a in r["apis"]}
        ]
        if matched:
            findings.append(
                {
                    "id": identifier,
                    "title": title,
                    "points": points,
                    "origin": "Android DEX data-flow correlation",
                    "evidence": matched[:3],
                    "interpretation": "A full static rule flow connects sensitive APIs. Intent, runtime execution and actual transmitted content remain unconfirmed; legitimate messaging tools may match.",
                }
            )
    return findings, complete


def analyze(path, context):
    from loguru import logger
    from quark.core.quark import Quark
    from quark.core.struct.ruleobject import RuleObject

    logger.disable("androguard")
    rules = sorted(settings().quark_rules.glob("*.json"))
    if not rules:
        raise ValueError("Quark behavior rule pack is missing")
    # DexTrace uses the filename extension to select its APK reader; quarantine keys have no suffix.
    with tempfile.TemporaryDirectory(prefix="aegis-quark-") as folder:
        apk = Path(folder) / "sample.apk"
        from services.analysis.apk_archive import analysis_view

        archive_view = analysis_view(path, apk)
        engine = Quark(str(apk), core_library="dextrace")
        rows, failures = [], []
        for rule in rules[:500]:
            try:
                obj = RuleObject(str(rule))
                engine.run(obj)
                if all(obj.check_item):
                    engine.generate_json_report(obj)
                    rows.append(engine.quark_analysis.json_report[-1])
            except Exception as exc:
                failures.append(rule.name + ": " + type(exc).__name__)
        findings, matched = correlate(rows, context["manifest"])
    return {
        "engine": "aegis-android-correlations / Quark",
        "version": "1 / 26.10.1",
        "antivirus_independent": True,
        "archive_view": archive_view,
        "findings": context.get("behavior_findings", []) + findings,
        "behavior_rules": matched[:100],
        "rule_count": len(rules[:500]),
        "rules_sha256": hashlib.sha256(
            b"".join(r.name.encode() + r.read_bytes() for r in rules[:500])
        ).hexdigest(),
        "coverage_warnings": context.get("behavior_coverage_warnings", [])
        + (["Behavior rules failed: " + "; ".join(failures[:10])] if failures else []),
        "limitations": [
            "Rule confidence means matched analysis stages, not probability of malware.",
            "Only documented sensitive flow pairs and the cross-capability correlation add risk; ordinary SDK/library matches and the upstream aggregate threat label do not.",
            "Static call/data-flow evidence; no runtime execution, full cross-feature taint analysis or proof of intent.",
        ],
    }


if __name__ == "__main__":
    with contextlib.redirect_stdout(sys.stderr):
        result = analyze(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text()))
    print(json.dumps(result))
