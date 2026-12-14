"""MITRE ATT&CK (Mobile) techniques come from a fixed table and MITRE's official dataset."""

from services.analysis import attack
from services.analysis.attack import dataset, techniques

P = "android.permission."


def ids(rows):
    return {r["id"]: r["basis"] for r in rows}


def test_every_mapped_id_exists_in_the_official_dataset():
    known = dataset()["techniques"]
    mapped = {
        tid
        for table in (attack.RULES, attack.PERMISSIONS, attack.SERVICES)
        for v in table.values()
        for tid in v
    }
    mapped |= {"T1471", "T1655", "T1481"}
    assert sorted(mapped - set(known)) == []
    assert dataset()["version"]


def test_banking_stealer_techniques_with_basis_and_evidence():
    android = {
        "manifest": {
            "permissions": [P + "READ_SMS", P + "SYSTEM_ALERT_WINDOW", P + "INTERNET"],
            "components": [{"permission": P + "BIND_ACCESSIBILITY_SERVICE"}],
        },
        "behavior_findings": [{"id": "android.remote_control_stack", "title": "Remote control stack"}],
    }
    rows = techniques(android, {}, "photo.jpg.apk")
    found = ids(rows)
    assert found["T1636.004"] == "permission"  # SMS Messages
    assert found["T1417.002"] == "permission"  # GUI Input Capture
    assert found["T1453"] == "code"  # the rule is stronger than the declared service
    assert found["T1516"] == "code"
    assert found["T1655"] == "code"  # disguised file name
    accessibility = next(r for r in rows if r["id"] == "T1453")
    assert accessibility["name"] == "Abuse Accessibility Features"
    assert accessibility["url"] == "https://attack.mitre.org/techniques/T1453"
    assert set(accessibility["evidence"]) == {"Remote control stack", "BIND_ACCESSIBILITY_SERVICE"}
    # Code findings come before permission-only capabilities.
    assert [r["basis"] for r in rows] == sorted((r["basis"] for r in rows), key=attack.BASIS_ORDER.get)


def test_observed_ransomware_and_exfiltration_channel():
    rows = techniques(
        {},
        {},
        runtime_findings={"findings": [{"title": "User files were destroyed"}]},
        intel={"secrets": [{"type": "telegram_bot_token", "label": "Telegram bot token"}]},
    )
    assert ids(rows) == {"T1471": "observed", "T1481": "code"}


def test_unmapped_findings_and_ordinary_permissions_add_nothing():
    android = {
        "manifest": {"permissions": [P + "INTERNET", P + "VIBRATE"], "components": []},
        "behavior_findings": [{"id": "android.some_future_rule"}],
    }
    assert techniques(android, {"findings": []}) == []
