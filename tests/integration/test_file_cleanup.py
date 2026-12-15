"""APK files are deleted after their check; results stay and a new upload restores the file."""

from datetime import timedelta
from pathlib import Path

from apps.api.aegis.config import settings
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import Analysis, Investigation, Sample, SandboxTask, Submission, now
from services.analysis.file_cleanup import purge
from services.analysis.storage import object_path

APK = Path("fixtures/ingestion.apk")


def finish(sample_id, ago=timedelta(minutes=20), uploaded_ago=timedelta(minutes=30)):
    with session_scope() as db:
        for run in db.query(Analysis).filter(Analysis.sample_id == sample_id):
            run.status = "completed"
            run.finished_at = now() - ago
        for row in db.query(Submission).filter(Submission.sample_id == sample_id):
            row.created_at = now() - uploaded_ago


def stored(sample_id):
    with session_scope() as db:
        sample = db.get(Sample, sample_id)
        return object_path(sample.object_key).exists(), sample.file_deleted_at


def test_finished_check_deletes_file_but_keeps_result(client, sample, monkeypatch):
    sid = sample["sample"]["id"]
    with session_scope() as db:
        assert purge(db) == 0  # still being checked
    finish(sid)
    with session_scope() as db:
        assert purge(db) == 1
    exists, deleted_at = stored(sid)
    assert not exists and deleted_at is not None
    # The result is still there; actions that need the file explain how to restore it.
    assert client.get("/api/v1/samples/" + sid).status_code == 200
    r = client.post(f"/api/v1/samples/{sid}/download", json={"consent": True})
    assert r.status_code == 410 and "upload it again" in r.json()["detail"]
    assert client.post(f"/api/v1/samples/{sid}/analyses", json={}).status_code == 410
    assert client.get("/api/v1/dashboard").json()["storage_bytes"] == 0
    with monkeypatch.context() as patch:
        patch.setattr(settings(), "workspace_quota_bytes", APK.stat().st_size - 1)
        assert client.post("/api/v1/samples/upload", content=APK.read_bytes()).status_code == 413
    # Uploading the same file again stores it again and clears the mark.
    again = client.post("/api/v1/samples/upload", content=APK.read_bytes(), headers={"X-Filename": "a.apk"})
    assert again.status_code == 202 and again.json()["sample"]["id"] == sid
    assert stored(sid) == (True, None)
    assert client.get("/api/v1/dashboard").json()["storage_bytes"] == APK.stat().st_size


def test_pending_sandbox_or_ai_keeps_file(sample):
    sid = sample["sample"]["id"]
    finish(sid)
    with session_scope() as db:
        db.add(SandboxTask(sample_id=sid, status="running"))
    with session_scope() as db:
        assert purge(db) == 0
        db.query(SandboxTask).update({"status": "completed"})
        db.add(
            Investigation(
                sample_id=sid, user_id=db.query(Submission).first().user_id, question="q", model="m"
            )
        )
    with session_scope() as db:
        assert purge(db) == 0  # AI summary still queued
        db.query(Investigation).update({"status": "completed"})
    with session_scope() as db:
        assert purge(db) == 1


def test_recent_finish_waits_for_quiet_period(sample):
    sid = sample["sample"]["id"]
    finish(sid, ago=timedelta(minutes=2))
    with session_scope() as db:
        assert purge(db) == 0


def test_file_is_deleted_after_24_hours_even_if_stuck(sample):
    sid = sample["sample"]["id"]
    with session_scope() as db:
        db.add(SandboxTask(sample_id=sid, status="running"))
    finish(sid, uploaded_ago=timedelta(hours=25))
    with session_scope() as db:
        assert purge(db) == 1
    assert stored(sid)[0] is False


def test_disabled_keeps_files(sample, monkeypatch):

    monkeypatch.setattr(settings(), "sample_file_hours", 0)
    finish(sample["sample"]["id"], uploaded_ago=timedelta(days=5))
    with session_scope() as db:
        assert purge(db) == 0


def test_files_uploaded_before_cleanup_existed_are_kept(sample):
    sid = sample["sample"]["id"]
    with session_scope() as db:
        db.get(Sample, sid).keep_file = True
    finish(sid, uploaded_ago=timedelta(days=5))
    with session_scope() as db:
        assert purge(db) == 0
    assert stored(sid)[0] is True


def test_older_active_analysis_keeps_file_after_newer_check_finishes(sample):
    sid = sample["sample"]["id"]
    finish(sid)
    with session_scope() as db:
        db.get(Analysis, sample["analysis_id"]).status = "running"
        db.add(Analysis(sample_id=sid, status="completed", finished_at=now() - timedelta(minutes=20)))
    with session_scope() as db:
        assert purge(db) == 0
    assert stored(sid) == (True, None)
