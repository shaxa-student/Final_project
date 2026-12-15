from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from apps.api.aegis.api import app
from apps.api.aegis.db import SessionLocal
from apps.api.aegis.models import Analysis, Evidence, Membership, Report, Stage


def test_auth_csrf_and_logout(client, user):
    assert client.get("/api/v1/auth/me").json()["email"] == user["email"]
    token = client.headers.pop("X-CSRF-Token")
    assert client.post("/api/v1/workspaces", json={"name": "bad"}).status_code == 403
    client.headers["X-CSRF-Token"] = token
    assert client.post("/api/v1/auth/logout").status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_upload_hash_dedup_and_scope(client, sample):
    sha = sample["sample"]["sha256"]
    sid = sample["sample"]["id"]
    assert len(sha) == 64
    assert client.get("/api/v1/intelligence/hash/" + sha.upper()).json()["sample"]["id"] == sid
    assert client.get("/api/v1/intelligence/hash/" + "a" * 64).json()["status"] == "unknown"
    assert client.get("/api/v1/samples/" + sid).status_code == 200
    assert "object_key" not in client.get("/api/v1/samples/" + sid).json()
    second = client.post(
        "/api/v1/samples/upload",
        content=Path("fixtures/ingestion.apk").read_bytes(),
        headers={"X-Filename": "other.apk"},
    ).json()
    assert second["deduplicated"] and second["sample"]["id"] == sid
    with TestClient(app) as other:
        r = other.post(
            "/api/v1/auth/register",
            json={"email": "other@example.test", "password": "other-long-test-password"},
        )
        other.headers["X-CSRF-Token"] = r.json()["csrf"]
        assert other.get("/api/v1/samples/" + sid).status_code == 404
        assert other.get("/api/v1/analyses/" + sample["analysis_id"]).status_code == 404
        assert other.get("/api/v1/intelligence/hash/" + sha).json()["status"] == "unknown"
        assert other.post("/api/v1/reports", json={"sample_id": sid}).status_code == 404


def test_cancel(client, sample):
    r = client.post("/api/v1/analyses/" + sample["analysis_id"] + "/cancel")
    assert r.json()["status"] == "cancelled"
    assert all(
        x["status"] == "cancelled"
        for x in client.get("/api/v1/analyses/" + sample["analysis_id"]).json()["stages"]
    )


def test_offline_and_sandbox_truthful(client, sample):
    sid = sample["sample"]["id"]
    assert (
        client.post(f"/api/v1/samples/{sid}/intelligence/refresh", json={"consent": True}).status_code == 403
    )
    assert client.post(f"/api/v1/samples/{sid}/sandbox/submit", json={"consent": True}).status_code == 503


def test_viewer_cannot_write(client, sample, user):
    with SessionLocal() as db:
        m = db.get(Membership, (user["id"], user["workspace_id"]))
        m.role = "viewer"
        db.commit()
    assert client.get("/api/v1/samples").status_code == 200
    assert client.post("/api/v1/samples/upload", content=b"test").status_code == 403
    assert client.get("/api/v1/admin/audit-events").status_code == 403


def test_upload_limits(client, user, monkeypatch):
    from apps.api.aegis.config import settings

    monkeypatch.setattr(settings(), "max_upload_bytes", 10)
    assert client.post("/api/v1/samples/upload", content=b"x" * 11).status_code == 413
    assert client.post("/api/v1/samples/upload", content=b"").status_code == 422


def test_queue_backpressure(client, sample, monkeypatch):
    from apps.api.aegis.config import settings

    monkeypatch.setattr(settings(), "max_pending_jobs", 1)
    assert client.post("/api/v1/samples/" + sample["sample"]["id"] + "/analyses", json={}).status_code == 429


def test_worker_stage_idempotent(sample, monkeypatch):
    from services.worker.tasks import execute_stage

    with SessionLocal() as db:
        stage = db.scalar(
            select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == "yara")
        )
        sid = stage.id
    execute_stage.run(sid)
    execute_stage.run(sid)
    with SessionLocal() as db:
        stage = db.get(Stage, sid)
        assert stage.status == "completed", stage.diagnostic
        assert stage.attempts == 1
        assert (
            len(
                list(
                    db.scalars(
                        select(Evidence).where(
                            Evidence.analysis_id == sample["analysis_id"], Evidence.kind == "yara"
                        )
                    )
                )
            )
            == 1
        )


def test_report_real_pdf_and_xss(client, sample):
    import io

    from pypdf import PdfReader

    from services.reports.render import generate

    sid = sample["sample"]["id"]
    rid = sample["analysis_id"]
    client.post(
        f"/api/v1/samples/{sid}/notes",
        json={"text": '<script>alert(1)</script><img src="http://127.0.0.1/secret">'},
    )
    with SessionLocal() as db:
        db.get(Analysis, rid).status = "completed"
        report = Report(sample_id=sid, analysis_id=rid)
        db.add(report)
        db.commit()
        report_id = report.id
    generate(report_id)
    r = client.get("/api/v1/reports/" + report_id + "/download?format=pdf")
    assert r.status_code == 200
    assert len(PdfReader(io.BytesIO(r.content)).pages) > 0
    html = client.get("/api/v1/reports/" + report_id + "/download?format=html").text
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert client.get("/api/v1/reports/" + report_id + "/download?format=exe").status_code == 422


def test_rejected_quota_leaves_no_object(client, user, monkeypatch):
    import hashlib

    from apps.api.aegis.config import settings
    from services.analysis.storage import object_path

    monkeypatch.setattr(settings(), "workspace_quota_bytes", 5)
    content = Path("fixtures/ingestion.apk").read_bytes() + b"UNIQUE_QUOTA_REJECTED_FIXTURE"
    sha = hashlib.sha256(content).hexdigest()
    response = client.post("/api/v1/samples/upload", content=content)
    assert response.status_code == 413
    assert not object_path(sha[:2] + "/" + sha).exists()
    assert not list(settings().storage_root.glob("upload-*"))


def test_comparison_persists_and_history_is_scoped(client, sample, user, monkeypatch):
    from services.worker import tasks

    monkeypatch.setattr(tasks.investigate, "delay", lambda _: None)
    second = client.post(
        "/api/v1/samples/upload",
        content=Path("fixtures/ingestion.apk").read_bytes() + b"Second fixture",
        headers={"X-Filename": "second.apk"},
    ).json()["sample"]
    response = client.post(
        "/api/v1/ai/investigations",
        json={
            "sample_id": sample["sample"]["id"],
            "compare_sample_id": second["id"],
            "question": "Compare these files",
        },
    )
    assert response.status_code == 202, response.text
    assert response.json()["compare_sample_id"] == second["id"]
    history = client.get("/api/v1/samples/" + sample["sample"]["id"] + "/investigations").json()
    assert history[0]["id"] == response.json()["id"]
    from fastapi.testclient import TestClient

    from apps.api.aegis.api import app

    with TestClient(app) as other:
        r = other.post(
            "/api/v1/auth/register",
            json={"email": "other-history@example.test", "password": "long-other-password"},
        )
        other.headers["X-CSRF-Token"] = r.json()["csrf"]
        assert other.get("/api/v1/samples/" + sample["sample"]["id"] + "/investigations").status_code == 404
        assert (
            other.post(
                "/api/v1/ai/investigations",
                json={
                    "sample_id": sample["sample"]["id"],
                    "compare_sample_id": second["id"],
                    "question": "Compare private files",
                },
            ).status_code
            == 404
        )


def test_exact_evidence_citation_is_scoped(client, sample, monkeypatch):
    from sqlalchemy import select

    from apps.api.aegis.db import SessionLocal
    from apps.api.aegis.models import Evidence, Stage
    from services.worker import tasks

    monkeypatch.setattr(tasks, "dispatch", lambda _: None)
    with SessionLocal() as db:
        stage = db.scalar(
            select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == "yara")
        )
        sid = stage.id
    tasks.execute_stage(sid)
    with SessionLocal() as db:
        eid = db.scalar(select(Evidence.id).where(Evidence.analysis_id == sample["analysis_id"]))
    assert client.get("/api/v1/evidence/" + eid).json()["kind"] == "yara"
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/evidence/" + eid).status_code == 401


def test_unknown_external_hash_requires_policy_and_consent(client, user):
    response = client.post("/api/v1/intelligence/hash/" + "a" * 64 + "/lookup", json={"consent": True})
    assert response.status_code == 403
    assert client.get("/api/v1/intelligence/hash/" + "a" * 64).json()["status"] == "unknown"


def test_external_hash_lookup_without_sample(client, user, monkeypatch):
    from apps.api.aegis.api import s
    from apps.api.aegis.db import SessionLocal
    from apps.api.aegis.models import Workspace
    from services.threat_intel import providers

    monkeypatch.setattr(s, "offline_mode", False)
    # Keyless configuration, independent of a developer's local .env API keys.
    monkeypatch.setattr(s, "malwarebazaar_api_key", "")
    monkeypatch.setattr(s, "vt_api_key", "")
    with SessionLocal() as db:
        db.get(Workspace, user["workspace_id"]).external_lookups = True
        db.commit()
    calls = []

    def query(provider, value):
        calls.append((provider, value))
        return {"provider": provider, "status": "not_found"}

    monkeypatch.setattr(providers, "query", query)
    endpoint = "/api/v1/intelligence/hash/" + "a" * 64 + "/lookup"
    assert client.post(endpoint, json={"consent": False}).status_code == 403
    assert not calls
    response = client.post(endpoint, json={"consent": True})
    assert response.status_code == 200
    assert len(calls) == 2
    assert all(r["status"] == "not_found" for r in response.json()["observations"])
    assert client.get("/api/v1/samples").json()["total"] == 0


def test_worker_recovery_has_attempt_ceiling(sample, monkeypatch):
    from datetime import timedelta

    from sqlalchemy import select

    from apps.api.aegis.db import SessionLocal
    from apps.api.aegis.models import Stage, now
    from services.worker import tasks

    monkeypatch.setattr(tasks, "dispatch", lambda _: None)
    with SessionLocal() as db:
        stage = db.scalar(
            select(Stage).where(Stage.analysis_id == sample["analysis_id"], Stage.name == "yara")
        )
        stage.status = "running"
        stage.attempts = 3
        stage.started_at = now() - timedelta(minutes=25)
        sid = stage.id
        db.commit()
    tasks.recover()
    with SessionLocal() as db:
        stage = db.get(Stage, sid)
        assert stage.status == "failed"
        assert "three attempts" in stage.diagnostic


def test_report_freezes_citations_from_older_runs(sample, user):
    from apps.api.aegis.db import SessionLocal
    from apps.api.aegis.models import Analysis, Evidence, Investigation, Report
    from services.reports.render import snapshot

    with SessionLocal() as db:
        evidence = Evidence(
            sample_id=sample["sample"]["id"],
            analysis_id=sample["analysis_id"],
            kind="indicator",
            source_tool="fixture",
            tool_version="1",
            fact={"value": "https://example.test"},
        )
        db.add(evidence)
        db.flush()
        db.add(
            Investigation(
                sample_id=sample["sample"]["id"],
                user_id=user["id"],
                question="Explain the candidate",
                model="fixture-only",
                status="completed",
                result={"claims": [{"evidence_ids": [evidence.id]}]},
            )
        )
        newer = Analysis(sample_id=sample["sample"]["id"], status="completed")
        db.add(newer)
        db.flush()
        report = Report(sample_id=sample["sample"]["id"], analysis_id=newer.id)
        db.add(report)
        db.flush()
        data = snapshot(db, report)
        assert data["evidence"] == []
        assert data["cited_evidence"][0]["id"] == evidence.id
        assert data["cited_evidence"][0]["analysis_id"] == sample["analysis_id"]


def test_profile_changes_revoke_sessions(client, user):
    body = {
        "email": "renamed@example.test",
        "current_password": "long-secure-test-password",
        "password": "new-long-secure-password",
    }
    response = client.patch("/api/v1/auth/profile", json={**body, "current_password": "wrong"})
    assert response.status_code in {401, 403}
    response = client.patch("/api/v1/auth/profile", json=body)
    assert response.status_code == 200, response.text
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.post(
            "/api/v1/auth/login", json={"email": body["email"], "password": body["password"]}
        ).status_code
        == 200
    )


def test_sort_and_batch_review_are_scoped(client, sample, user):
    second = client.post(
        "/api/v1/samples/upload",
        content=Path("fixtures/ingestion.apk").read_bytes() + b"small",
        headers={"X-Filename": "a.apk"},
    ).json()["sample"]
    rows = client.get("/api/v1/samples?sort=name").json()["items"]
    assert rows[0]["id"] == second["id"]
    assert client.get("/api/v1/samples?sort=arbitrary_sql").status_code == 422
    assert (
        client.post(
            "/api/v1/samples/batch-review",
            json={"sample_ids": [second["id"], "missing-foreign-id"], "verdict": "suspicious"},
        ).status_code
        == 404
    )
    assert client.get("/api/v1/samples/" + second["id"]).json()["verdict"] == "unknown"
    response = client.post(
        "/api/v1/samples/batch-review",
        json={"sample_ids": [second["id"], sample["sample"]["id"]], "verdict": "suspicious"},
    )
    assert response.json()["updated"] == 2
    assert client.get("/api/v1/samples?verdict=suspicious").json()["total"] == 2


def test_report_section_selection_excludes_content(sample):
    from apps.api.aegis.db import SessionLocal
    from apps.api.aegis.models import Evidence, Report
    from services.reports.render import render_html, snapshot

    with SessionLocal() as db:
        db.add(
            Evidence(
                sample_id=sample["sample"]["id"],
                analysis_id=sample["analysis_id"],
                kind="heuristics",
                source_tool="fixture",
                tool_version="1",
                fact={"marker": "OMITTED_BEHAVIOR_MARKER"},
            )
        )
        report = Report(
            sample_id=sample["sample"]["id"], analysis_id=sample["analysis_id"], data={"sections": []}
        )
        db.add(report)
        db.flush()
        data = snapshot(db, report)
        assert data["evidence"] == []
        assert data["included_sections"] == []
        html = render_html(data)
        assert "Independent static checks" not in html
        assert "OMITTED_BEHAVIOR_MARKER" not in html
        assert "Analysis coverage" in html


def test_external_observations_have_scoped_reportable_citations(client, sample, user):
    from datetime import timedelta

    from apps.api.aegis.db import SessionLocal
    from apps.api.aegis.models import Investigation, Observation, Report, Sample, SandboxTask, now
    from packages.shared_schemas.contracts import AgentAction
    from services.ai.agent import retrieve, validate_conclusion
    from services.reports.render import snapshot

    with SessionLocal() as db:
        observation = Observation(
            sample_id=sample["sample"]["id"],
            provider="fixture-provider",
            status="completed",
            data={"family_label": "FIXTURE_ONLY"},
            expires_at=now() + timedelta(hours=1),
        )
        task = SandboxTask(
            sample_id=sample["sample"]["id"],
            remote_id="fixture-job-42",
            status="completed",
            data={"provenance": "sandbox_observed", "network": {"dns": [{"request": "example.test"}]}},
        )
        db.add_all([observation, task])
        db.flush()
        pid = "provider:" + observation.id
        sid = "sandbox:" + task.id
        rows = retrieve(db, db.get(Sample, sample["sample"]["id"]), AgentAction(tool="intelligence"))
        assert rows[0]["evidence_id"] == pid
        result = {
            "claims": [
                {
                    "text": "The fixture provider asserts a label",
                    "supporting_fact": "FIXTURE_ONLY",
                    "evidence_ids": [pid],
                    "confidence": "low",
                }
            ],
            "alternatives": [],
            "unknowns": [],
            "next_steps": [],
        }
        validate_conclusion(result, {pid: rows[0]})
        db.add(
            Investigation(
                sample_id=sample["sample"]["id"],
                user_id=user["id"],
                question="Attribute the provider claim",
                model="fixture-only",
                status="completed",
                result=result,
            )
        )
        report = Report(sample_id=sample["sample"]["id"], analysis_id=sample["analysis_id"])
        db.add(report)
        db.flush()
        assert snapshot(db, report)["cited_evidence"][0]["id"] == pid
        db.commit()
    assert client.get("/api/v1/evidence/" + pid).json()["kind"] == "provider_assertion"
    assert client.get("/api/v1/evidence/" + sid).json()["location"]["remote_task_id"] == "fixture-job-42"
    client.post(
        "/api/v1/auth/register",
        json={"email": "other-citation@example.test", "password": "long-other-password"},
    )
    assert client.get("/api/v1/evidence/" + pid).status_code == 404
    assert client.get("/api/v1/evidence/" + sid).status_code == 404


def test_sandbox_retry_reuses_uuid_and_schedules_runtime_summary(sample, monkeypatch):
    from apps.api.aegis.models import SandboxTask
    from services.sandbox import local
    from services.worker import tasks

    calls, summaries = [], []

    class FakeSandbox:
        def submit(self, path, key):
            calls.append(key)

        def status(self, key):
            return {
                "status": "completed",
                "data": {"provenance": "sandbox_observed", "package": "org.example"},
            }

        def close(self):
            pass

    monkeypatch.setattr(local, "LocalSandbox", FakeSandbox)
    monkeypatch.setattr(tasks, "schedule_runtime_summary", lambda sid, tid: summaries.append((sid, tid)))
    with SessionLocal() as db:
        task = SandboxTask(sample_id=sample["sample"]["id"], status="submitting")
        db.add(task)
        db.commit()
        tid = task.id
    tasks.sandbox(tid)
    tasks.sandbox(tid)
    with SessionLocal() as db:
        task = db.get(SandboxTask, tid)
        assert task.status == "completed"
        assert task.remote_id == tid
    assert calls == [tid]
    assert summaries == [(sample["sample"]["id"], tid)]


def test_desktop_files_and_desktop_stages_are_rejected(client, sample):
    for data in [b"MZ" + bytes(100), b"\x7fELF" + bytes(100), b"echo hello", b"%PDF-1.4"]:
        assert (
            client.post(
                "/api/v1/samples/upload", content=data, headers={"X-Filename": "disguised.apk"}
            ).status_code
            == 422
        )
    sid = sample["sample"]["id"]
    assert client.post(f"/api/v1/samples/{sid}/analyses", json={"stages": ["ghidra"]}).status_code == 422
    assert client.get(f"/api/v1/samples/{sid}/functions").status_code == 404
    assert set(client.get("/api/v1/system/capabilities").json()["formats"]) == {"APK"}


def test_android_resource_heavy_archive_is_accepted_with_bounded_entry_limit(client, user, monkeypatch):
    import io
    import zipfile

    from apps.api.aegis.config import settings

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest package='org.example.resources'/>")
        for i in range(1200):
            archive.writestr(f"res/raw/r{i}.txt", "small")
    body = buffer.getvalue()
    assert (
        client.post(
            "/api/v1/samples/upload", content=body, headers={"X-Filename": "resources.apk"}
        ).status_code
        == 202
    )
    monkeypatch.setattr(settings(), "max_apk_entries", 1000)
    assert (
        client.post(
            "/api/v1/samples/upload", content=body, headers={"X-Filename": "resources.apk"}
        ).status_code
        == 422
    )


def test_password_needs_eight_characters():
    with TestClient(app) as anon:
        short = anon.post(
            "/api/v1/auth/register", json={"email": "short@example.test", "password": "abc1234"}
        )
        assert short.status_code == 422
        assert "abc1234" not in short.text
        assert short.json()["detail"] == "Use a password with 8 to 256 characters."
        ok = anon.post("/api/v1/auth/register", json={"email": "eight@example.test", "password": "abcd1234"})
        assert ok.status_code == 201
        anon.headers["X-CSRF-Token"] = ok.json()["csrf"]
        assert (
            anon.post(
                "/api/v1/auth/login", json={"email": "eight@example.test", "password": "abcd1234"}
            ).status_code
            == 200
        )
