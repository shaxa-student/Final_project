from pathlib import Path

from sqlalchemy import select

from apps.api.aegis.db import SessionLocal
from apps.api.aegis.models import Analysis, Evidence, Investigation, Stage
from services.analysis.briefing import automatic_id
from services.worker import tasks


def test_initial_ai_waits_for_automatic_runtime(sample, monkeypatch):
    from uuid import NAMESPACE_URL, uuid5

    from apps.api.aegis.config import settings
    from apps.api.aegis.models import SandboxTask

    queued = []
    monkeypatch.setattr(tasks.investigate, "delay", queued.append)
    # Default behaviour, independent of a developer's local .env.
    monkeypatch.setattr(settings(), "early_static_ai", False)
    run_id = sample["analysis_id"]
    key = str(uuid5(NAMESPACE_URL, "automatic-android-runtime/" + run_id))
    with SessionLocal() as db:
        db.get(Analysis, run_id).status = "completed"
        db.add(
            SandboxTask(
                id=key, sample_id=sample["sample"]["id"], status="running", data={"analysis_id": run_id}
            )
        )
        db.commit()
    tasks.schedule_summary(run_id)
    assert queued == []
    with SessionLocal() as db:
        assert db.get(Investigation, automatic_id(run_id)) is None
        db.get(SandboxTask, key).status = "failed"
        db.commit()
    tasks.schedule_summary(run_id)
    assert queued == [automatic_id(run_id)]


def test_automatic_summary_is_once_per_finished_run(sample, monkeypatch):
    queued = []
    monkeypatch.setattr(tasks.investigate, "delay", queued.append)
    run_id = sample["analysis_id"]
    tasks.schedule_summary(run_id)
    assert queued == []
    with SessionLocal() as db:
        db.get(Analysis, run_id).status = "completed"
        db.commit()
    tasks.schedule_summary(run_id)
    tasks.schedule_summary(run_id)
    with SessionLocal() as db:
        rows = list(db.scalars(select(Investigation)))
        assert len(rows) == 1
        assert rows[0].id == automatic_id(run_id)
        assert rows[0].result["analysis_id"] == run_id
        assert rows[0].user_id
        rows[0].status = "completed"
        db.commit()
    tasks.schedule_summary(run_id)
    assert len(queued) == 2  # queued redeliveries are atomically claimed by the worker


def test_briefing_unknown_score_and_connector_blockers(client, sample):
    sid = sample["sample"]["id"]
    data = client.get(f"/api/v1/samples/{sid}/briefing").json()
    assert data["risk_score"] is None
    assert data["ai"]["status"] == "waiting_for_analysis"
    setup = client.get("/api/v1/settings/connectors").json()
    assert not setup["reputation"]["available"]
    assert setup["reputation"]["blockers"]
    assert not setup["sandbox"]["available"]
    client.post("/api/v1/auth/logout")
    client.post(
        "/api/v1/auth/register", json={"email": "other@example.test", "password": "different-password-1234"}
    )
    assert client.get(f"/api/v1/samples/{sid}/briefing").status_code == 404


def test_automatic_ai_uses_bound_run_without_planner(sample, monkeypatch):
    from apps.api.aegis.config import settings
    from services.ai.agent import run_investigation
    from services.ai.ollama import Ollama

    run_id = sample["analysis_id"]
    monkeypatch.setattr(tasks.investigate, "delay", lambda _: None)
    with SessionLocal() as db:
        db.get(Analysis, run_id).status = "completed"
        fact = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=run_id,
            kind="score",
            source_tool="score",
            tool_version="2",
            fact={"score": 20, "verdict": "suspicious"},
        )
        db.add(fact)
        db.commit()
        eid = fact.id
    tasks.schedule_summary(run_id)
    monkeypatch.setattr(Ollama, "models", lambda _: [{"name": settings().ollama_model}])
    calls = []

    def response(self, messages, schema, **kwargs):
        calls.append(schema)
        return {"evidence_ids": [eid], "assessment": "suspicious"}, {}

    monkeypatch.setattr(Ollama, "structured", response)
    run_investigation(automatic_id(run_id))
    run_investigation(automatic_id(run_id))
    with SessionLocal() as db:
        row = db.get(Investigation, automatic_id(run_id))
        assert row.status == "completed", row.result
        assert row.result["automatic"] is True
        assert row.result["analysis_id"] == run_id
        assert row.result["assessment"]["verdict"] == "suspicious"
        assert len(row.result["claims"]) == 1
    assert len(calls) == 1
    assert "evidence_ids" in calls[0]["properties"]


def test_score_uses_run_evidence_not_manual_verdict(client, sample):
    with SessionLocal() as db:
        stage = db.scalar(
            select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == "score")
        )
        stage.status = "completed"
        stage.output = {"score": 80, "contributions": []}
        db.commit()
    data = client.get("/api/v1/samples/" + sample["sample"]["id"] + "/briefing").json()
    assert data["risk_score"] == 80
    assert data["risk_level"] == "High"


def test_automatic_report_scheduled_once(client, user, monkeypatch):
    from pathlib import Path

    sample = client.post(
        "/api/v1/samples/upload?language=uz", content=Path("fixtures/ingestion.apk").read_bytes()
    ).json()
    from apps.api.aegis.models import Report
    from services.analysis.briefing import automatic_report_id

    queued = []
    monkeypatch.setattr(tasks.investigate, "delay", lambda _: None)
    monkeypatch.setattr(tasks.generate_report, "delay", queued.append)
    run_id = sample["analysis_id"]
    with SessionLocal() as db:
        db.get(Analysis, run_id).status = "completed"
        db.commit()
    tasks.schedule_summary(run_id)
    with SessionLocal() as db:
        db.get(Investigation, automatic_id(run_id)).status = "completed"
        db.commit()
    tasks.schedule_automatic_report(run_id)
    tasks.schedule_automatic_report(run_id)
    assert queued == [automatic_report_id(run_id)]
    with SessionLocal() as db:
        assert db.get(Report, queued[0]).analysis_id == run_id
        assert db.get(Report, queued[0]).data["language"] == "uz"


def test_reupload_rescans_finished_file_but_reuses_active_run(client, sample):
    def upload():
        response = client.post(
            "/api/v1/samples/upload",
            content=Path("fixtures/ingestion.apk").read_bytes(),
            headers={"X-Filename": "repeat.apk"},
        )
        assert response.status_code == 202
        return response.json()

    assert upload()["analysis_id"] == sample["analysis_id"]
    with SessionLocal() as db:
        db.get(Analysis, sample["analysis_id"]).status = "completed"
        db.commit()
    fresh = upload()
    assert fresh["sample"]["id"] == sample["sample"]["id"]
    assert fresh["analysis_id"] != sample["analysis_id"]
    assert upload()["analysis_id"] == fresh["analysis_id"]


def test_incomplete_antivirus_cannot_be_low_risk(client, sample):
    with SessionLocal() as db:
        for stage in db.scalars(select(Stage).where(Stage.analysis_id == sample["analysis_id"])):
            stage.status = "completed"
            if stage.name == "score":
                stage.output = {"score": 0}
            if stage.name == "antivirus":
                stage.diagnostic = "Limited coverage: encrypted contents"
        db.commit()
    data = client.get(f"/api/v1/samples/{sample['sample']['id']}/briefing").json()
    assert data["risk_level"] == "Uncertain"


def test_antivirus_detection_is_visible_before_slow_engines_finish(client, sample):
    with SessionLocal() as db:
        stage = db.scalar(
            select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == "antivirus")
        )
        stage.status = "completed"
        stage.output = {"detections": ["Test.Detection"], "status": "detected"}
        db.commit()
    data = client.get(f"/api/v1/samples/{sample['sample']['id']}/briefing").json()
    assert data["risk_score"] == 85
    assert data["preliminary"] is True
    assert data["detection_label"] == "Malware signature detected"


def test_progress_tracks_static_ai_and_report_phases(client, sample, monkeypatch):
    from apps.api.aegis.models import Report
    from services.analysis.briefing import automatic_report_id

    sid = sample["sample"]["id"]
    run_id = sample["analysis_id"]
    endpoint = f"/api/v1/samples/{sid}/briefing"
    assert client.get(endpoint).json()["progress"]["phase"] == "Identifying file"
    with SessionLocal() as db:
        for stage in db.scalars(select(Stage).where(Stage.analysis_id == run_id)):
            stage.status = "completed"
        db.get(Analysis, run_id).status = "completed"
        db.commit()
    monkeypatch.setattr(tasks.investigate, "delay", lambda _: None)
    tasks.schedule_summary(run_id)
    data = client.get(endpoint).json()["progress"]
    assert data["active"] and data["phase"] == "AI analysis" and data["percent"] == 90
    with SessionLocal() as db:
        db.get(Investigation, automatic_id(run_id)).status = "completed"
        db.commit()
    monkeypatch.setattr(tasks.generate_report, "delay", lambda _: None)
    tasks.schedule_automatic_report(run_id)
    assert client.get(endpoint).json()["progress"]["phase"] == "Preparing report"
    with SessionLocal() as db:
        db.get(Report, automatic_report_id(run_id)).status = "completed"
        db.commit()
    data = client.get(endpoint).json()["progress"]
    assert not data["active"] and data["percent"] == 100


def test_android_summary_separates_security_from_malware(sample, monkeypatch):
    from services.ai.automatic import summarize

    run_id = sample["analysis_id"]
    with SessionLocal() as db:
        score = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=run_id,
            kind="score",
            source_tool="score",
            tool_version="3",
            fact={"score": 0, "verdict": "no_detection"},
        )
        android = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=run_id,
            kind="android",
            source_tool="android",
            tool_version="4",
            fact={
                "manifest": {"package": "org.example.control"},
                "url_count": 2,
                "security_findings": [{"title": "Application is debuggable"}],
            },
        )
        db.add_all([score, android])
        db.commit()
        score_id, android_id = score.id, android.id

    class Model:
        def structured(self, messages, schema, **kwargs):
            assert "security_review" in schema["properties"]["assessment"]["enum"]
            assert "likely_malicious" not in schema["properties"]["assessment"]["enum"]
            return {"assessment": "security_review", "evidence_ids": [score_id]}, {}

    result, _ = summarize(Model(), run_id, lambda: False)
    assert android_id in result["assessment"]["evidence_ids"]
    assert "not proof of malware or C2" in result["assessment"]["text"]
    assert result["assessment"]["verdict"] == "security_review"
    # Translatable parts render to exactly the stored English text.
    from services.ai.automatic import render

    assert render(result["assessment"]["parts"]) == result["assessment"]["text"]
    for claim in result["claims"]:
        assert render(result["claim_parts"][claim["evidence_ids"][0]]) == claim["text"]
    assert render(result["unknown_parts"]) == " ".join(result["unknowns"])


def test_missing_android_stage_cannot_produce_low_risk(client, sample):
    with SessionLocal() as db:
        for name, output in [
            ("metadata", {"format": "APK"}),
            ("antivirus", {}),
            ("yara", {}),
            ("heuristics", {}),
            ("score", {"score": 0, "contributions": []}),
        ]:
            stage = db.scalar(
                select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == name)
            )
            stage.status = "completed"
            stage.output = output
        db.commit()
    result = client.get("/api/v1/samples/" + sample["sample"]["id"] + "/briefing").json()
    assert result["risk_level"] == "Uncertain"


def test_automatic_reverse_review_receives_code_and_escalates_without_score_change(client, sample):
    from services.ai.automatic import summarize

    run_id = sample["analysis_id"]
    with SessionLocal() as db:
        android = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=run_id,
            kind="android",
            source_tool="android",
            tool_version="3",
            fact={
                "manifest": {"package": "test.app"},
                "concealment": {
                    "method_signals": [
                        {
                            "location": {"member": "classes.dex", "method": "Ltest;->load()V"},
                            "groups": {
                                "dynamic_loading": [
                                    {"offset": 40, "api": "Ldalvik/system/DexClassLoader;-><init>"}
                                ]
                            },
                        }
                    ]
                },
            },
        )
        scoring = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=run_id,
            kind="score",
            source_tool="score",
            tool_version="6",
            fact={"score": 0, "verdict": "no_detection"},
        )
        db.add_all([android, scoring])
        db.commit()
        eid = android.id

    class Model:
        def structured(self, messages, schema, **kwargs):
            assert "Ldalvik/system/DexClassLoader;" in messages[-1]["content"]
            assert "reverse_hypotheses" in schema["required"]
            return {
                "assessment": "inconclusive",
                "evidence_ids": [eid],
                "reverse_hypotheses": [
                    {
                        "lead_id": "dynamic_payload@r2",
                        "reasoning": "The loader may introduce code absent from static inspection.",
                        "benign_alternative": "An authorized plugin loader.",
                        "verification": "Inspect the source of the loader path in an isolated guest.",
                    }
                ],
            }, {}

    result, trace = summarize(Model(), run_id, lambda: False)
    assert result["reverse_review"]["review_required"]
    assert result["assurance"]["decision"] == "review"
    assert result["reverse_review"]["score_effect"] == 0
    assert trace[0]["reverse_context"]["atoms"][1]["evidence_id"] == eid
    with SessionLocal() as db:
        assert (
            db.scalar(select(Evidence).where(Evidence.analysis_id == run_id, Evidence.kind == "score")).fact[
                "score"
            ]
            == 0
        )


def test_failed_runtime_refreshes_ai_and_report(sample, monkeypatch):
    from apps.api.aegis.models import SandboxTask
    from services.sandbox.local import LocalSandbox

    with SessionLocal() as db:
        task = SandboxTask(sample_id=sample["sample"]["id"], remote_id="remote", status="running")
        db.add(task)
        db.commit()
        tid = task.id
    monkeypatch.setattr(LocalSandbox, "__init__", lambda self: None)
    monkeypatch.setattr(LocalSandbox, "close", lambda self: None)
    monkeypatch.setattr(
        LocalSandbox, "status", lambda self, remote: {"status": "failed", "reason": "APK install failed"}
    )
    calls = []
    monkeypatch.setattr(tasks, "schedule_runtime_summary", lambda sid, tid: calls.append((sid, tid)))
    tasks.sandbox.run(tid)
    assert calls == [(sample["sample"]["id"], tid)]
    with SessionLocal() as db:
        assert db.get(SandboxTask, tid).status == "failed"


def test_completed_runtime_keeps_original_run_when_sample_is_reanalyzed(sample, monkeypatch):
    from apps.api.aegis.models import SandboxTask
    from services.sandbox.local import LocalSandbox

    sid, original = sample["sample"]["id"], sample["analysis_id"]
    with SessionLocal() as db:
        task = SandboxTask(
            sample_id=sid, remote_id="remote", status="running", data={"analysis_id": original}
        )
        db.add(task)
        db.add(Analysis(sample_id=sid, status="running"))
        db.commit()
        tid = task.id
    monkeypatch.setattr(LocalSandbox, "__init__", lambda self: None)
    monkeypatch.setattr(LocalSandbox, "close", lambda self: None)
    monkeypatch.setattr(
        LocalSandbox,
        "status",
        lambda self, remote: {"status": "completed", "data": {"package": "org.example.control"}},
    )
    queued = []
    monkeypatch.setattr(tasks.investigate, "delay", queued.append)
    tasks.sandbox.run(tid)
    with SessionLocal() as db:
        assert db.get(SandboxTask, tid).data["analysis_id"] == original
        summary = db.get(Investigation, queued[0])
        assert summary.result["analysis_id"] == original
        assert summary.result["runtime_task_id"] == tid


def test_ai_cannot_hide_latest_runtime_failure_behind_older_success(sample):
    from apps.api.aegis.models import SandboxTask
    from services.ai.automatic import summarize

    with SessionLocal() as db:
        fact = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=sample["analysis_id"],
            kind="score",
            source_tool="score",
            tool_version="1",
            fact={"score": 0, "verdict": "no_detection"},
        )
        failed = SandboxTask(
            sample_id=sample["sample"]["id"], status="failed", diagnostic="installation failed", data={}
        )
        db.add_all([fact, failed])
        db.commit()
        eid, tid = fact.id, failed.id

    class Model:
        def structured(self, messages, schema, **kwargs):
            assert schema["properties"]["assessment"]["enum"] == ["inconclusive"]
            return {"assessment": "inconclusive", "evidence_ids": [eid]}, {}

    result, _ = summarize(Model(), sample["analysis_id"], lambda: False, tid)
    assert "sandbox:" + tid in result["assessment"]["evidence_ids"]
    assert "failed" in result["assessment"]["text"]
    assert result["assurance"]["safe_to_install"] is False


def test_automatic_runtime_is_opt_in_and_once_per_run(sample, monkeypatch):
    from apps.api.aegis.config import settings
    from apps.api.aegis.models import SandboxTask

    config = settings()
    monkeypatch.setattr(config, "automatic_android_sandbox", True)
    monkeypatch.setattr(config, "local_sandbox_url", "http://example.invalid")
    monkeypatch.setattr(config, "local_sandbox_token", "test")
    queued = []
    monkeypatch.setattr(tasks.sandbox, "delay", queued.append)
    with SessionLocal() as db:
        db.get(Analysis, sample["analysis_id"]).status = "completed"
        stage = db.scalar(
            select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == "metadata")
        )
        stage.output = {"format": "APK"}
        db.commit()
    tasks.schedule_automatic_sandbox(sample["analysis_id"])
    tasks.schedule_automatic_sandbox(sample["analysis_id"])
    assert len(queued) == 1
    with SessionLocal() as db:
        assert db.get(SandboxTask, queued[0]).sample_id == sample["sample"]["id"]


def test_automatic_ai_failure_remains_visible_and_bound_to_run(client, sample, monkeypatch):
    import httpx

    from services.ai.agent import run_investigation
    from services.ai.ollama import Ollama

    run_id = sample["analysis_id"]
    monkeypatch.setattr(tasks.investigate, "delay", lambda _: None)
    with SessionLocal() as db:
        db.get(Analysis, run_id).status = "completed"
        db.commit()
    tasks.schedule_summary(run_id)
    with SessionLocal() as db:
        row = db.get(Investigation, automatic_id(run_id))
        row.result = {**row.result, "runtime_task_id": "original-runtime-reference"}
        db.commit()

    def unavailable(self):
        raise httpx.ReadTimeout("local model timed out")

    monkeypatch.setattr(Ollama, "models", unavailable)
    run_investigation(automatic_id(run_id))
    data = client.get("/api/v1/samples/" + sample["sample"]["id"] + "/briefing").json()
    assert data["ai"]["status"] == "failed"
    assert data["ai"]["result"]["analysis_id"] == run_id
    assert data["ai"]["result"]["runtime_task_id"] == "original-runtime-reference"
    assert data["ai"]["result"]["error"] == "ReadTimeout"


def test_early_static_ai_runs_while_runtime_is_in_progress(sample, monkeypatch):
    from uuid import NAMESPACE_URL, uuid5

    from apps.api.aegis.config import settings
    from apps.api.aegis.models import SandboxTask

    queued = []
    monkeypatch.setattr(tasks.investigate, "delay", queued.append)
    monkeypatch.setattr(settings(), "early_static_ai", True)
    run_id = sample["analysis_id"]
    key = str(uuid5(NAMESPACE_URL, "automatic-android-runtime/" + run_id))
    with SessionLocal() as db:
        db.get(Analysis, run_id).status = "completed"
        db.add(
            SandboxTask(
                id=key, sample_id=sample["sample"]["id"], status="running", data={"analysis_id": run_id}
            )
        )
        db.commit()
    tasks.schedule_summary(run_id)
    assert queued == [automatic_id(run_id)]
    with SessionLocal() as db:
        row = db.get(Investigation, automatic_id(run_id))
        # The early summary is bound to the static run only, not the unfinished VM task.
        assert "runtime_task_id" not in row.result


def test_early_summary_ignores_unfinished_runtime_and_says_so(sample):
    from apps.api.aegis.models import SandboxTask
    from services.ai.automatic import summarize

    run_id = sample["analysis_id"]
    with SessionLocal() as db:
        score = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=run_id,
            kind="score",
            source_tool="score",
            tool_version="3",
            fact={"score": 0, "verdict": "no_detection"},
        )
        db.add(score)
        db.add(SandboxTask(id="vm-running", sample_id=sample["sample"]["id"], status="running", data={}))
        db.commit()
        score_id = score.id

    class Model:
        def structured(self, messages, schema, **kwargs):
            return {"assessment": "inconclusive", "evidence_ids": [score_id]}, {}

    result, _ = summarize(Model(), run_id, lambda: False)
    assert "sandbox:vm-running" not in result["assessment"]["evidence_ids"]
    assert "coverage failure" not in result["assessment"]["text"]
    assert "still in progress" in result["assessment"]["basis"]
    assert result.get("runtime_task_id") is None


def _failed_summary(sample, error, retries=0):
    run_id = sample["analysis_id"]
    with SessionLocal() as db:
        db.add(
            Investigation(
                id=automatic_id(run_id),
                sample_id=sample["sample"]["id"],
                user_id=db.scalar(select(tasks.Submission.user_id)),
                question=tasks_auto_question(),
                model="qwen3:4b",
                status="failed",
                result={
                    "analysis_id": run_id,
                    "runtime_task_id": "vm-1",
                    "error": error,
                    "reason": "device lost",
                    **({"transient_retries": retries} if retries else {}),
                },
            )
        )
        db.commit()
    return automatic_id(run_id)


def tasks_auto_question():
    from services.analysis.briefing import AUTO_QUESTION

    return AUTO_QUESTION


def test_transient_model_failure_is_retried_with_binding(sample, monkeypatch):
    scheduled = []
    monkeypatch.setattr(tasks.investigate, "apply_async", lambda **kw: scheduled.append(kw))
    key = _failed_summary(sample, "JSONDecodeError")
    assert tasks.retry_transient_failure(key) is True
    assert scheduled == [{"args": [key], "countdown": 30}]
    with SessionLocal() as db:
        row = db.get(Investigation, key)
        assert row.status == "queued"
        assert row.result["analysis_id"] == sample["analysis_id"]
        assert row.result["runtime_task_id"] == "vm-1"
        assert row.result["transient_retries"] == 1
        assert "error" not in row.result


def test_retries_are_bounded(sample, monkeypatch):
    monkeypatch.setattr(tasks.investigate, "apply_async", lambda **kw: None)
    key = _failed_summary(sample, "ReadTimeout", retries=tasks.MAX_AI_RETRIES)
    assert tasks.retry_transient_failure(key) is False
    with SessionLocal() as db:
        assert db.get(Investigation, key).status == "failed"


def test_validation_failure_is_not_retried(sample, monkeypatch):
    monkeypatch.setattr(tasks.investigate, "apply_async", lambda **kw: None)
    key = _failed_summary(sample, "ValueError")
    assert tasks.retry_transient_failure(key) is False


def test_no_report_while_a_retry_is_pending(sample, monkeypatch):
    reports = []
    monkeypatch.setattr(tasks.investigate, "apply_async", lambda **kw: None)
    monkeypatch.setattr(tasks, "schedule_automatic_report", lambda *a, **k: reports.append(a))
    key = _failed_summary(sample, "RemoteProtocolError")
    monkeypatch.setattr("services.ai.agent.run_investigation", lambda _id: None)
    tasks.investigate(key)
    assert reports == []


def test_ai_waits_while_a_sandbox_job_runs(sample, monkeypatch):
    import celery.exceptions
    import pytest

    from apps.api.aegis.config import settings
    from apps.api.aegis.models import SandboxTask

    ran = []
    monkeypatch.setattr(settings(), "ai_defer_during_sandbox", True)
    monkeypatch.setattr("services.ai.agent.run_investigation", ran.append)
    with SessionLocal() as db:
        db.add(SandboxTask(id="vm-busy", sample_id=sample["sample"]["id"], status="running", data={}))
        db.commit()
    with pytest.raises(celery.exceptions.Retry):
        tasks.investigate.apply(args=["any"], throw=True)
    assert ran == []
    with SessionLocal() as db:
        db.get(SandboxTask, "vm-busy").status = "completed"
        db.commit()
    tasks.investigate.apply(args=["any"], throw=True)
    assert ran == ["any"]


def test_ai_gate_is_off_by_default(sample, monkeypatch):
    from apps.api.aegis.config import settings
    from apps.api.aegis.models import SandboxTask

    ran = []
    monkeypatch.setattr(settings(), "ai_defer_during_sandbox", False)
    monkeypatch.setattr("services.ai.agent.run_investigation", ran.append)
    with SessionLocal() as db:
        db.add(SandboxTask(id="vm-busy2", sample_id=sample["sample"]["id"], status="running", data={}))
        db.commit()
    tasks.investigate.apply(args=["any"], throw=True)
    assert ran == ["any"]


def test_late_runtime_cannot_modify_new_analysis_or_mix_reports(sample, user, monkeypatch):
    from apps.api.aegis.models import Report, Sample, SandboxTask
    from services.analysis import runtime_findings
    from services.reports.render import snapshot

    sid, original = sample["sample"]["id"], sample["analysis_id"]
    monkeypatch.setattr(runtime_findings, "assess_runtime", lambda _: {"score": 90, "findings": [{}]})
    with SessionLocal() as db:
        new = Analysis(sample_id=sid, status="completed")
        db.add(new)
        db.flush()
        late = SandboxTask(sample_id=sid, status="failed", data={"analysis_id": original})
        current = SandboxTask(sample_id=sid, status="failed", data={"analysis_id": new.id})
        old_ai = Investigation(
            sample_id=sid,
            user_id=user["id"],
            model="test",
            question="test",
            status="completed",
            result={"analysis_id": original},
        )
        db.add_all([late, current, old_ai])
        db.flush()
        saved = db.get(Sample, sid)
        before = saved.score
        tasks.apply_runtime_score(db, late)
        assert saved.score == before
        data = snapshot(db, Report(sample_id=sid, analysis_id=new.id, data={"sections": ["dynamic", "ai"]}))
        assert data["briefing"]["dynamic"]["id"] == current.id
        assert [r["id"] for r in data["dynamic_analysis"]] == [current.id]
        assert not data["ai_narratives"]
        old = snapshot(db, Report(sample_id=sid, analysis_id=original, data={"sections": ["dynamic", "ai"]}))
        assert old["briefing"]["dynamic"]["id"] == late.id
        assert [r["id"] for r in old["ai_narratives"]] == [old_ai.id]
