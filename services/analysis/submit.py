"""Register an uploaded file and start its check: shared by the website and the Telegram bot."""

from sqlalchemy import select

from apps.api.aegis.models import Analysis, Sample, Submission
from packages.shared_schemas.contracts import AnalysisRequest


def register_upload(db, workspace_id, user_id, values, language="en"):
    """values: store_file() result. Returns (sample, run, deduplicated); the caller commits and
    dispatches the run when it is queued."""
    from services.worker import tasks

    sample = db.scalar(
        select(Sample).where(Sample.workspace_id == workspace_id, Sample.sha256 == values["sha256"])
    )
    deduplicated = sample is not None
    if not sample:
        sample = Sample(workspace_id=workspace_id, **values)
        db.add(sample)
        db.flush()
    sample.mime = values["mime"]
    sample.file_deleted_at = None  # the upload stored the file again under its hash
    db.add(Submission(sample_id=sample.id, user_id=user_id, filename=values["filename"]))
    run = (
        db.scalar(
            select(Analysis).where(Analysis.sample_id == sample.id).order_by(Analysis.created_at.desc())
        )
        if deduplicated
        else None
    )
    if not run or run.status not in {"queued", "running"}:
        run = tasks.enqueue_analysis(db, sample, AnalysisRequest().stages, language)
    return sample, run, deduplicated
