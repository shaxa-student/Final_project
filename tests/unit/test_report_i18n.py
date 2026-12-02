"""Uzbek/Russian PDF/HTML report wording."""

import json
import re
from pathlib import Path

from services.reports.i18n import Translator
from services.reports.render import render_html

TEMPLATE = Path("services/reports/report.html").read_text()


def test_every_fixed_report_string_has_uzbek_and_russian():
    keys = set(re.findall(r'\bt\(\s*"((?:[^"\\]|\\.)*)"\s*\)', TEMPLATE))
    keys |= set(re.findall(r"\bt\(\s*'((?:[^'\\]|\\.)*)'\s*\)", TEMPLATE))
    assert len(keys) > 150
    for lang in ("uz", "ru"):
        words = json.loads(Path(f"services/reports/i18n/{lang}.json").read_text())
        assert sorted(k for k in keys if k not in words) == []


def test_content_and_assessment_parts_translate_like_the_interface():
    uz = Translator("uz")
    assert uz.content(
        "Independent static correlation: APK archive was deliberately malformed to hinder analysis"
    ) == ("Mustaqil statik korrelyatsiya: Tahlilga toʻsqinlik qilish uchun APK arxivi atayin buzilgan")
    parts = [{"t": "The heuristic risk score is {score}/100.", "p": {"score": 75}}]
    assert uz.parts(parts) == "Evristik xavf balli: 75/100."
    assert Translator("en").parts(parts) == "The heuristic risk score is 75/100."
    assert Translator("ru").content("Some unknown sentence") == "Some unknown sentence"


def minimal_report(language):
    return {
        "language": language,
        "generated_at": "2026-11-18T00:00:00",
        "included_sections": ["rules"],
        "briefing": {
            "risk_score": 75,
            "risk_level": "High",
            "assurance": {"decision": "quarantine", "coverage_gaps": []},
            "findings": [
                {
                    "text": "Independent static correlation: APK archive was deliberately malformed to hinder analysis",
                    "points": 75,
                    "evidence_id": "e1",
                }
            ],
        },
        "sample": {
            "filename": "x.apk",
            "sha256": "a" * 64,
            "size": 1,
            "mime": "apk",
            "verdict": "high_risk",
            "human_reviewed": False,
            "sha1": "",
            "md5": "",
        },
        "analysis": {"id": "r1"},
        "coverage": [{"name": "heuristics", "status": "completed", "tool_version": "1", "diagnostic": ""}],
        "evidence": [],
        "limitations": ["No detection is not proof of safety. Unavailable stages were not performed."],
    }


def test_rendered_report_uses_the_requested_language():
    uz, ru, en = (render_html(minimal_report(lang)) for lang in ("uz", "ru", "en"))
    assert 'lang="uz"' in uz and "Zararli — oʻrnatmang" in uz and "Muhim topilmalar" in uz
    assert "Вредоносное — не устанавливайте" in ru and "xavf balli" not in ru
    assert "Malicious — do not install" in en and "Important findings" in en
    assert "Tahdid topilmagani xavfsizlik isboti emas" in uz
