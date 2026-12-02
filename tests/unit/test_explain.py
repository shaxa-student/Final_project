"""Plain-language explanation for ordinary users (services/ai/explain.py)."""

import importlib.util
import re
from pathlib import Path

from services.ai import explain
from services.ai.automatic import render
from services.ai.explain import explanation, facts, reassurances

ROOT = Path(__file__).resolve().parents[2]
P = "android.permission."


def table():
    spec = importlib.util.spec_from_file_location("i18n_table", ROOT / "scripts/i18n_table.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.T


def android(permissions=(), components=(), **extra):
    return {
        "manifest": {
            "package": "uz.example.app",
            "permissions": [P + name for name in permissions],
            "components": [{"permission": P + name} for name in components],
        },
        **extra,
    }


def text(explained):
    return {
        "headline": render(explained["headline"]),
        "reasons": [render(r) for r in explained["reasons"]],
        "meaning": render(explained["meaning"]),
        "advice": render(explained["advice"]),
    }


def all_templates():
    out = set(explain.HEADLINES.values()) | set(explain.ADVICE.values()) | set(explain.REASONS_TITLE.values())
    out |= {sentence for _, _, sentence in explain.MEANINGS}
    out |= {template for _, _, template, _ in explain.PERMISSION_FACTS}
    out |= {label for _, label, _ in explain.PRIVACY_ITEMS}
    out |= {template for _, _, template in explain.BEHAVIOUR.values()}
    out |= {explain.GENERAL_BEHAVIOUR[2], explain.REVIEW_MEANING}
    source = (ROOT / "services/ai/explain.py").read_text()
    # Sentences written inline in facts()/reassurances(): add("id", severity, "template") and part("...").
    out |= set(re.findall(r'add\(\s*"\w+",\s*\d+,\s*"([^"]+)"', source))
    out |= set(re.findall(r'part\(\s*"([^"]+)"', source))
    return out


def test_banking_stealer_is_explained_as_money_theft():
    app = android(["READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW"], ["BIND_ACCESSIBILITY_SERVICE"])
    out = text(explanation("quarantine", facts(app, {}, {}, None, None, "app.apk")))
    assert out["headline"] == "This app is dangerous. Do not install it."
    assert any(r.startswith("It can read your SMS messages") for r in out["reasons"][:2])
    assert "steal money from bank cards" in out["meaning"]
    assert "block your bank card" in out["advice"]


def test_decisive_facts_lead_then_model_choice_then_severity():
    app = android(["READ_CONTACTS", "SEND_SMS", "READ_SMS"], known_malware={"match": True})
    candidates = facts(app, {}, {"detections": ["Android.Spy.Agent"]}, None, None, "photo.jpg.apk")
    result = explanation("quarantine", candidates, chosen=["privacy", "unknown_id"])
    ids = result["reason_ids"]
    assert set(ids[:3]) == {"antivirus", "known_hash", "disguised_name"}
    assert ids[3] == "privacy"  # the model's choice comes before the rest
    assert result["chosen_by_model"] is True
    assert len(ids) == 4


def test_personal_data_is_one_sentence_not_a_list_of_alarms():
    app = android(["READ_CONTACTS", "CAMERA", "ACCESS_FINE_LOCATION"])
    reasons = facts(app, {}, {}, None, None, "")
    assert [f["id"] for f in reasons] == ["privacy"]
    assert render(reasons[0]["parts"]) == "It can access your contacts, the camera, your location."


def test_runtime_ransomware_and_exfiltration_channel():
    intel = {
        "servers": [
            {"host": "evil.example", "value": "https://evil.example/a", "ai_role": "attacker_server"}
        ],
        "secrets": [{"type": "telegram_bot_token", "label": "Telegram bot token"}],
    }
    candidates = facts(android(), {}, {}, {}, intel, "", {"findings": [{"id": "x"}]})
    out = text(explanation("quarantine", candidates))
    assert out["reasons"][0].startswith("During our test it encrypted and deleted files")
    assert "hidden Telegram channel" in " ".join(out["reasons"])
    assert "evil.example" in " ".join(out["reasons"])
    assert "ransom programs" in out["meaning"]
    # No money-related capability: generic advice without the bank-card step.
    assert "bank card" not in out["advice"]


def test_calm_result_uses_reassurances_and_no_scary_summary():
    app = android(["INTERNET", "READ_CONTACTS"])
    calm = reassurances(app, {"status": "no_detection"}, {"info": {"duration_seconds": 170}})
    out = text(explanation("no_detection", facts(app, {}, {}, None, None, ""), calm=calm))
    assert out["headline"].startswith("No serious danger signs")
    # Contacts alone is ordinary: not listed as a danger on a calm result.
    assert out["reasons"] == [
        "The antivirus did not recognise it as a known harmful program.",
        "We ran it on a separate test phone for 3 min and it did not damage or delete files there.",
    ]
    assert out["meaning"] == ""
    assert explanation("no_detection", [], calm=calm)["reasons_title"] == "What we checked"


def test_reassurances_never_contradict_the_evidence():
    risky = android(["READ_SMS"])
    calm = reassurances(
        risky, {"detections": ["X"]}, {"info": {"duration_seconds": 60}}, {"findings": [1]}, ["sandbox"]
    )
    texts = [render([p]) for p in calm]
    assert texts == ["Some of our checks could not be finished, so this result is less certain."]


def test_unknown_decision_falls_back_to_inconclusive():
    result = explanation("something_else", [], calm=[])
    assert render(result["headline"]) == "There is not enough information for a reliable conclusion."
    # An inconclusive verdict always says why first: some checks did not finish.
    assert [render(r) for r in result["reasons"]] == [explain.GAPS]
    assert result["meaning"] == []


def test_wording_avoids_analyst_vocabulary():
    banned = re.compile(
        r"\b(apk|c2|dex|yara|heuristic\w*|static|trojan\w*|payload|exfiltrat\w*|classifier|signature|"
        r"manifest|permission\w*|malware|indicator\w*|sandbox|runtime|hash|api|ioc)\b",
        re.I,
    )
    offenders = [t for t in all_templates() if banned.search(t.replace("Android app", ""))]
    assert offenders == []


def test_every_sentence_has_uzbek_and_russian_translation():
    translations = table()
    missing = [t for t in all_templates() if t not in translations]
    assert missing == []
    for template in all_templates():
        uz, ru = translations[template]
        assert re.findall(r"\{\w+\}", uz) == re.findall(r"\{\w+\}", template), template
        assert re.findall(r"\{\w+\}", ru) == re.findall(r"\{\w+\}", template), template


def test_report_shows_plain_explanation_in_uzbek():
    from services.reports.render import render_html

    app = android(["READ_SMS", "SYSTEM_ALERT_WINDOW"])
    plain = explanation("quarantine", facts(app, {}, {}, None, None, ""))
    data = {
        "language": "uz",
        "briefing": {"ai": {"status": "completed", "result": {"explanation": plain}}, "assurance": {}},
        "included_sections": ["ai"],
        "sample": {"filename": "a.apk", "sha256": "0" * 64},
        "analysis": {},
        "coverage": [],
        "evidence": [],
        "notes": [],
        "provider_assertions": [],
        "dynamic_analysis": [],
        "ai_narratives": [],
        "cited_evidence": [],
        "limitations": [],
    }
    html = render_html(data)
    assert "Bu ilova xavfli. Uni oʻrnatmang." in html
    assert "SMS xabarlaringizni" in html
    assert "Nima qilish kerak" in html


def test_every_scoring_rule_gets_a_plain_reason():
    heuristics = {"findings": [{"id": "android.decrypted_execution"}, {"id": "android.some_future_rule"}]}
    ids = [f["id"] for f in facts(android(), heuristics, {}, None, None, "")]
    assert ids == ["suspicious_code", "hidden_code"]
    surveillance = {
        "behavior_findings": [
            {"id": "android.concealed_private_collection"},
            {"id": "android.background_multisource_collection"},
        ]
    }
    candidates = facts(android(**surveillance), {}, {}, None, None, "")
    assert [f["id"] for f in candidates] == ["surveillance"]  # one sentence, not two
    out = text(explanation("quarantine", candidates))
    assert "spy apps" in out["meaning"]


def test_suspicious_verdict_does_not_accuse_an_honest_app():
    remote_help = android(["READ_SMS", "SYSTEM_ALERT_WINDOW"], ["BIND_ACCESSIBILITY_SERVICE"])
    out = text(explanation("review", facts(remote_help, {}, {}, None, None, "")))
    assert out["meaning"].startswith(
        "Harmful apps use the same abilities, but some honest apps need them too."
    )
    assert "steal money" not in out["meaning"]


def test_antivirus_engine_label_is_not_shown_to_users():
    candidates = facts(android(), {}, {"detections": ["Andr.Malware.Agent-1534052"]}, None, None, "")
    assert "Agent" not in render(candidates[0]["parts"])


def test_repeated_model_choice_is_said_once():
    candidates = facts(android(["REQUEST_INSTALL_PACKAGES", "CAMERA"]), {}, {}, None, None, "")
    result = explanation("review", candidates, chosen=["installs_apps", "installs_apps", "installs_apps"])
    assert result["reason_ids"] == ["installs_apps", "privacy"]
