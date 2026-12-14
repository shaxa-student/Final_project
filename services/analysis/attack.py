"""MITRE ATT&CK (Mobile) techniques for one result, derived from our own findings.

Every technique comes from a fixed table below: a detection rule, a requested permission or an
observed sandbox result maps to technique IDs. The local model never chooses techniques (small
models invent IDs). Names, tactics and links come from MITRE's official dataset, stored in
services/analysis/data/attack_mobile.json (scripts/build_attack_data.py). A finding with no
clear technique is left unmapped rather than guessed.

Each technique carries its basis, because they differ in strength:
    observed    - seen while the app ran in the isolated test phone
    code        - a detection rule found the behaviour in the app's code or file
    permission  - the app asks for an Android permission that allows it (capability only)
"""

import json
import re
from functools import cache
from pathlib import Path

DATA = Path(__file__).with_name("data") / "attack_mobile.json"
DISGUISE = re.compile(r"\.(jpe?g|png|gif|pdf|docx?|xlsx?|mp4|mp3|txt|zip|rar)\.apk$", re.I)

# Detection rules (services/analysis/*) -> techniques.
RULES = {
    "android.remote_control_stack": ["T1453", "T1516"],
    "android.network_accessibility_control": ["T1453", "T1516"],
    "android.accessibility_network_control": ["T1453", "T1516"],
    "android.loaded_ransom_file_encryption": ["T1471"],
    "android.sms_device_takeover": ["T1644", "T1629.002"],
    "android.push_clipboard_credential_upload": ["T1414", "T1437.001"],
    "android.embedded_payload_risk": ["T1406"],
    "android.background_surveillance_controls": ["T1636.004", "T1429", "T1582"],
    "android.concealed_background_surveillance": ["T1628.001", "T1429"],
    "android.concealed_private_collection": ["T1628.001", "T1636"],
    "android.background_multisource_collection": ["T1429", "T1636"],
    "android.concealed_ad_touch_injection": ["T1516", "T1643", "T1628.001"],
    "android.decrypted_execution": ["T1406"],
    "android.malformed_archive": ["T1406"],
    "script.download_execute": ["T1407"],
    "script.decoded_eval": ["T1406"],
}
# Requested permissions (manifest) -> techniques. Capability only.
PERMISSIONS = {
    "READ_SMS": ["T1636.004"],
    "RECEIVE_SMS": ["T1636.004"],
    "SEND_SMS": ["T1582"],
    "SYSTEM_ALERT_WINDOW": ["T1417.002"],
    "READ_CONTACTS": ["T1636.003"],
    "READ_CALL_LOG": ["T1636.002"],
    "RECORD_AUDIO": ["T1429"],
    "CAMERA": ["T1512"],
    "ACCESS_FINE_LOCATION": ["T1430"],
    "ACCESS_BACKGROUND_LOCATION": ["T1430"],
    "RECEIVE_BOOT_COMPLETED": ["T1624.001"],
}
# Services an app declares (component permission) -> techniques.
SERVICES = {
    "BIND_ACCESSIBILITY_SERVICE": ["T1453"],
    "BIND_NOTIFICATION_LISTENER_SERVICE": ["T1517"],
    "BIND_DEVICE_ADMIN": ["T1626.001"],
}
BASIS_ORDER = {"observed": 0, "code": 1, "permission": 2}


@cache
def dataset():
    return json.loads(DATA.read_text(encoding="utf-8"))


def _short(name):
    return str(name).rsplit(".", 1)[-1]


def techniques(android, heuristics, filename="", runtime_findings=None, intel=None):
    """[{id, name, tactics, url, basis, evidence: [str]}], strongest basis first."""
    found: dict[str, dict] = {}

    def add(ids, basis, evidence):
        for tid in ids:
            row = found.setdefault(tid, {"id": tid, "basis": basis, "evidence": []})
            if BASIS_ORDER[basis] < BASIS_ORDER[row["basis"]]:
                row["basis"] = basis
            if evidence not in row["evidence"]:
                row["evidence"].append(evidence)

    android = android or {}
    if runtime_findings and runtime_findings.get("findings"):
        for finding in runtime_findings["findings"]:
            add(["T1471"], "observed", finding.get("title", "Files encrypted during the test run"))
    rules = list((heuristics or {}).get("findings", [])) + list(android.get("behavior_findings", []))
    for finding in rules:
        ids = RULES.get(finding.get("id"))
        if ids:
            add(ids, "code", finding.get("title") or finding["id"])
    if filename and DISGUISE.search(filename):
        add(["T1655"], "code", f"File name disguised as a document or picture: {filename}")
    for row in (intel or {}).get("secrets", []):
        if row.get("type") in {"telegram_bot_token", "discord_webhook"}:
            add(["T1481"], "code", f"Embedded secret: {row.get('label', row['type'])}")
    manifest = android.get("manifest") or {}
    for permission in manifest.get("permissions", []):
        ids = PERMISSIONS.get(_short(permission))
        if ids:
            add(ids, "permission", _short(permission))
    for component in manifest.get("components", []):
        ids = SERVICES.get(_short(component.get("permission", "")))
        if ids:
            add(ids, "permission", _short(component["permission"]))
    known = dataset()["techniques"]
    out = []
    for tid, row in found.items():
        if tid not in known:  # a mapping to an ID missing from the dataset is never shown
            continue
        out.append({**row, **known[tid]})
    out.sort(key=lambda r: (BASIS_ORDER[r["basis"]], r["id"]))
    return out


def summary(android, heuristics, filename="", runtime_findings=None, intel=None):
    data = dataset()
    return {
        "version": data["version"],
        "source": data["source"],
        "techniques": techniques(android, heuristics, filename, runtime_findings, intel),
    }
