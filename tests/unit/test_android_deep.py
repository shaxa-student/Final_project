import json
from types import SimpleNamespace

import pytest

from services.analysis.android_deep import parse_flows, parse_missing_summaries, plan


def test_empty_summary_document_is_not_missing_library_coverage():
    assert parse_missing_summaries(b"<MissingSummaries><Classes/></MissingSummaries>") == 0
    assert (
        parse_missing_summaries(
            b'<MissingSummaries><Classes><Class Name="android.content.Context" Count="1"/></Classes></MissingSummaries>'
        )
        == 1
    )


@pytest.mark.parametrize("data", [b"<wrong/>", b"<MissingSummaries/>", b"<!DOCTYPE a><MissingSummaries/>"])
def test_invalid_summary_document_is_not_treated_as_complete(data):
    with pytest.raises(ValueError):
        parse_missing_summaries(data)


def test_no_source_sink_roots_is_a_completed_negative_with_a_note(tmp_path, monkeypatch):
    import hashlib

    from services.analysis import android_deep as module

    jar = tmp_path / module.FLOW_JAR
    jar.parent.mkdir()
    jar.write_bytes(b"test artifact")
    monkeypatch.setattr(module, "FLOW_HASH", hashlib.sha256(jar.read_bytes()).hexdigest())
    apk = tmp_path / "input.apk"
    apk.write_bytes(b"inert")
    work = tmp_path / "work"
    work.mkdir()

    def run(*args, **kwargs):
        (work / "missing-summaries.txt").write_text("<MissingSummaries><Classes/></MissingSummaries>")
        return "No sources found, aborting analysis"

    monkeypatch.setattr(module, "run_tool", run)
    result = module.flowdroid(apk, work, tmp_path, 120)
    # No configured source/sink roots is a completed negative for the modeled configuration,
    # recorded as a note rather than a coverage gap (other gaps are reported separately).
    assert result["status"] == "completed"
    assert result["missing_summary_classes"] == 0
    assert result["coverage_warnings"] == []
    assert "not proof" in result["notes"][0]
    assert result["log_tail"]


def test_flow_result_retains_model_path_and_failure_state():
    xml = b'<DataFlowResults TerminationState="DataFlowTimeout"><Results><Result><Sink Method="sink" Statement="upload(x)"/><Sources><Source Method="source" Statement="read()"><TaintPath><PathElement Method="helper" Statement="x = y"/></TaintPath></Source></Sources></Result></Results></DataFlowResults>'
    result = parse_flows(xml)
    assert result["status"] == "partial" and result["coverage_warnings"]
    assert result["flows"][0]["path"][0]["Method"] == "helper"
    assert result["flows"][0]["sink"]["Statement"] == "upload(x)"


@pytest.mark.parametrize(
    "data", [b"<!DOCTYPE a><DataFlowResults/>", b"<wrong/>", b'<!ENTITY x "x"><DataFlowResults/>']
)
def test_untrusted_xml_is_rejected(data):
    with pytest.raises(ValueError):
        parse_flows(data)


def test_routing_audits_ordinary_apps_without_scoring_the_selection():
    assert plan({}, "0" * 64)["flowdroid"]
    assert not plan({}, "00000001" + "0" * 56)["flowdroid"]
    row = {
        "native_libraries": ["lib.so"],
        "concealment": {"method_signals": [{"groups": {"sensitive_access": []}}]},
    }
    p = plan(row, "00000001" + "0" * 56)
    assert p["flowdroid"] and p["native"] and p["score_effect"] == 0


def test_cache_invalidates_when_source_sink_configuration_changes(tmp_path, monkeypatch):
    from services.analysis import android_deep as module

    tools = tmp_path / "tools"
    tools.mkdir()
    source = tmp_path / "sources.txt"
    source.write_text("first")
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"inert test input")
    config = SimpleNamespace(
        android_deep_enabled=True,
        android_deep_tools=tools,
        android_deep_cache=tmp_path / "cache",
        android_deep_timeout=120,
    )
    monkeypatch.setattr(module, "settings", lambda: config)
    monkeypatch.setattr(module, "SOURCES", source)
    monkeypatch.setattr(module, "plan", lambda *args: {"flowdroid": True, "native": False})
    calls = []

    def flow(*args):
        calls.append(True)
        return {"status": "completed", "flows": [], "coverage_warnings": []}

    monkeypatch.setattr(module, "flowdroid", flow)
    first = module.analyze(apk, {})
    assert not first["cache_hit"]
    assert module.analyze(apk, {})["cache_hit"]
    source.write_text("second")
    assert not module.analyze(apk, {})["cache_hit"]
    assert len(calls) == 2


def test_new_flow_evidence_reaches_ai_without_numeric_score_authority():
    from services.ai.reverse import dossier, validate

    record = SimpleNamespace(
        id="flow-proof",
        kind="heuristics",
        fact={
            "deep_analysis": {
                "flowdroid": {
                    "flows": [{"source": {"Method": "read"}, "sink": {"Method": "send"}, "path": []}]
                }
            }
        },
    )
    context = dossier([record])
    lead = next(item for item in context["eligible_leads"] if item["category"] == "static_data_flow")
    result = validate(
        [
            {
                "lead_id": lead["lead_id"],
                "reasoning": "Possible transfer",
                "benign_alternative": "Authorized synchronization",
                "verification": "Check consent and exact data",
            }
        ],
        context,
    )
    assert result["review_required"] and result["score_effect"] == 0
    assert result["hypotheses"][0]["evidence_ids"] == ["flow-proof"]
    assert "execution" in json.dumps(result).lower()


def test_independent_deep_analysis_survives_quark_failure(tmp_path, monkeypatch):
    from services.analysis import android_deep
    from services.worker import tasks

    apk = tmp_path / "app.apk"
    apk.write_bytes(b"inert")

    def unavailable(*args, **kwargs):
        raise TimeoutError("Quark timeout")

    monkeypatch.setattr(tasks, "json_tool", unavailable)
    monkeypatch.setattr(
        android_deep, "analyze", lambda *args: {"status": "completed", "coverage_warnings": []}
    )
    result = tasks.compute(
        "heuristics",
        apk,
        {"metadata": {"format": "APK"}, "android": {"behavior_findings": [{"id": "existing"}]}},
    )
    assert result["findings"] == [{"id": "existing"}]
    assert result["deep_analysis"]["status"] == "completed"
    assert "Quark timeout" in result["coverage_warnings"][0]
    monkeypatch.setattr(android_deep, "analyze", unavailable)
    result = tasks.compute(
        "heuristics",
        apk,
        {"metadata": {"format": "APK"}, "android": {"behavior_findings": [{"id": "existing"}]}},
    )
    assert result["findings"] == [{"id": "existing"}]
    assert result["deep_analysis"]["status"] == "inconclusive"
    assert len(result["coverage_warnings"]) == 2


def test_ai_flow_budget_retains_distinct_source_apis():
    from services.ai.reverse import dossier

    flows = [
        {"source": {"Statement": text}, "sink": {"Method": "send"}, "path": []}
        for text in [
            "r1 = invoke r0.<Widget: Text getText()>()",
            "r2 = invoke r3.<Widget: Text getText()>()",
            "r4 = invoke r5.<Notification: Object getNotification()>()",
        ]
    ]
    record = SimpleNamespace(
        id="e1", kind="heuristics", fact={"deep_analysis": {"flowdroid": {"flows": flows}}}
    )
    result = dossier([record])
    rendered = json.dumps(result)
    assert "getNotification" in rendered
    assert "r2 = invoke r3" not in rendered


def test_no_roots_with_missing_summaries_remains_partial(tmp_path, monkeypatch):
    import hashlib

    from services.analysis import android_deep as module

    jar = tmp_path / module.FLOW_JAR
    jar.parent.mkdir()
    jar.write_bytes(b"test artifact")
    monkeypatch.setattr(module, "FLOW_HASH", hashlib.sha256(jar.read_bytes()).hexdigest())
    apk, work = tmp_path / "a.apk", tmp_path / "work"
    apk.write_bytes(b"inert")
    work.mkdir()

    def run(*args, **kwargs):
        (work / "missing-summaries.txt").write_text(
            "<MissingSummaries><Classes><Class Name='com.example.Lib'/></Classes></MissingSummaries>"
        )
        return "No sinks found, aborting analysis"

    monkeypatch.setattr(module, "run_tool", run)
    result = module.flowdroid(apk, work, tmp_path, 120)
    assert result["status"] == "partial"
    assert any("Unmodeled library summaries" in w for w in result["coverage_warnings"])
