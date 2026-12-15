"""Delete uploaded APK files once they are no longer needed; keep hashes, results and reports.

A file is needed only while it is being checked (static analysis, the sandbox run, the AI
summary). It is deleted when every check of it is finished and nothing has happened for a
short quiet period, and in any case `sample_file_hours` after its newest upload. Stored
live malware is a risk and fills the disk; the stored result still answers a repeated file
by its hash, and uploading the same file again restores it (services/analysis/storage.py
stores files by SHA-256).

One stored file can belong to several samples (the same APK uploaded in different
workspaces), so a file is deleted only when all of them are finished.
"""

from datetime import timedelta, timezone
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import func, select, update

from apps.api.aegis.config import settings
from apps.api.aegis.models import Analysis, Investigation, Sample, SandboxTask, Stage, Submission, now
from services.analysis.storage import object_path

QUIET = timedelta(minutes=15)
ACTIVE = {"queued", "submitted", "running", "waiting_for_analysis"}
FILE_DELETED = "File deleted. To re-check it, upload it again."


def _aware(value):
    """SQLite returns naive timestamps; PostgreSQL returns aware ones (both are UTC)."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _finished(db, sample, moment):
    """True when nothing will read this sample's file again on its own."""
    run = db.scalar(
        select(Analysis).where(Analysis.sample_id == sample.id).order_by(Analysis.created_at.desc()).limit(1)
    )
    if run is None or run.status in {"queued", "running"} or not run.finished_at:
        return False
    # A newer check can finish while an earlier run is still using the APK.
    if db.scalar(
        select(Analysis.id).where(Analysis.sample_id == sample.id, Analysis.status.in_(ACTIVE)).limit(1)
    ):
        return False
    if _aware(run.finished_at) > moment - QUIET:
        return False
    if db.scalar(
        select(SandboxTask.id)
        .where(SandboxTask.sample_id == sample.id, SandboxTask.status.in_(ACTIVE))
        .limit(1)
    ):
        return False
    if db.scalar(
        select(Investigation.id)
        .where(Investigation.sample_id == sample.id, Investigation.status.in_(ACTIVE))
        .limit(1)
    ):
        return False
    config = settings()
    automatic_sandbox = (
        config.automatic_android_sandbox and config.local_sandbox_url and config.local_sandbox_token
    )
    if automatic_sandbox and run.status in {"completed", "partial"} and not run.cancelled:
        # The VM run is created right after the static check; wait for it if it should exist.
        metadata = db.scalar(select(Stage).where(Stage.analysis_id == run.id, Stage.name == "metadata"))
        key = str(uuid5(NAMESPACE_URL, "automatic-android-runtime/" + run.id))
        if metadata and metadata.output.get("format") == "APK" and not db.get(SandboxTask, key):
            return False
    return True


def purge(db, moment=None):
    """Delete files that are no longer needed. Returns the number of files deleted."""
    hours = settings().sample_file_hours
    if hours <= 0:
        return 0
    moment = moment or now()
    keys = db.scalars(select(Sample.object_key).where(Sample.file_deleted_at.is_(None)).distinct()).all()
    deleted = 0
    for key in keys:
        samples = list(db.scalars(select(Sample).where(Sample.object_key == key)))
        if any(s.keep_file for s in samples):
            continue
        newest = db.scalar(
            select(func.max(Submission.created_at)).where(Submission.sample_id.in_([s.id for s in samples]))
        ) or max(s.created_at for s in samples)
        newest = _aware(newest)
        expired = newest < moment - timedelta(hours=hours)
        # A new upload of the same file within the quiet period may still be starting its check.
        if not expired and (newest > moment - QUIET or not all(_finished(db, s, moment) for s in samples)):
            continue
        object_path(key).unlink(missing_ok=True)
        db.execute(update(Sample).where(Sample.object_key == key).values(file_deleted_at=moment))
        deleted += 1
    return deleted


def file_available(sample):
    return sample.file_deleted_at is None and object_path(sample.object_key).exists()
