"""Manifest remote-control capability stack rule."""

import xml.etree.ElementTree as ET

from services.analysis.android_capabilities import findings

A = "http://schemas.android.com/apk/res/android"


def manifest(permissions, accessibility=True, admin=False):
    root = ET.Element("manifest", {"package": "com.example"})
    for p in permissions:
        ET.SubElement(root, "uses-permission", {f"{{{A}}}name": "android.permission." + p})
    app = ET.SubElement(root, "application")
    if accessibility:
        ET.SubElement(
            app,
            "service",
            {f"{{{A}}}name": ".Acc", f"{{{A}}}permission": "android.permission.BIND_ACCESSIBILITY_SERVICE"},
        )
    if admin:
        receiver = ET.SubElement(app, "receiver", {f"{{{A}}}name": ".Admin"})
        ET.SubElement(
            ET.SubElement(receiver, "intent-filter"),
            "action",
            {f"{{{A}}}name": "android.app.action.DEVICE_ADMIN_ENABLED"},
        )
    return root


def test_full_stack_is_high_risk_and_explains_each_capability():
    result, caps = findings(
        manifest(["REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES", "SYSTEM_ALERT_WINDOW"], admin=True)
    )
    assert result[0]["points"] == 75 and len(caps["stack"]) == 4
    assert "Device administrator" in result[0]["interpretation"]


def test_three_capabilities_ask_for_review_only():
    result, _ = findings(
        manifest(["REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "READ_SMS", "SEND_SMS"])
    )
    assert result[0]["points"] == 50  # SMS permissions count as one capability


def test_without_accessibility_or_with_a_small_stack_nothing_is_scored():
    many = ["REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES", "SYSTEM_ALERT_WINDOW", "DISABLE_KEYGUARD"]
    assert findings(manifest(many, accessibility=False))[0] == []
    # Typical password manager / automation app: Accessibility + overlay only.
    assert findings(manifest(["SYSTEM_ALERT_WINDOW", "INTERNET"]))[0] == []
