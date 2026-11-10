"""Explicit retention purge. Run with workers stopped to prevent races with in-flight writes."""

import argparse
import shutil
from datetime import timedelta

from sqlalchemy import delete, select, update

from apps.api.aegis.config import settings
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import (
    Analysis,
    ArchivedFunction,
    Evidence,
    Indicator,
    Investigation,
    Note,
    Observation,
    Report,
    Sample,
    SandboxTask,
    Stage,
    Submission,
    Workspace,
    now,
)
from services.analysis.storage import object_path

p = argparse.ArgumentParser()
p.add_argument("--confirm", action="store_true")
p.add_argument("--fixtures-only", action="store_true")
args = p.parse_args()
with session_scope() as db:
    victims = []
    for w in db.scalars(select(Workspace)):
        query = select(Sample).where(Sample.workspace_id == w.id)
        if args.fixtures_only:
            query = query.where(Sample.tags.contains(["fixture"]))
        else:
            query = query.where(Sample.created_at < now() - timedelta(days=w.retention_days))
        victims.extend(db.scalars(query))
    print("Eligible samples:", len(victims))
    if not args.confirm:
        raise SystemExit("Dry run. Stop workers and pass --confirm to purge eligible samples.")
    keys = []
    reports = []
    for sample in victims:
        keys.append(sample.object_key)
        reports.extend(db.scalars(select(Report.id).where(Report.sample_id == sample.id)))
        db.execute(
            update(Investigation)
            .where(Investigation.compare_sample_id == sample.id)
            .values(compare_sample_id=None)
        )
        run_ids = select(Analysis.id).where(Analysis.sample_id == sample.id)
        for model in [
            Indicator,
            ArchivedFunction,
            Observation,
            SandboxTask,
            Investigation,
            Note,
            Report,
            Submission,
            Evidence,
        ]:
            db.execute(delete(model).where(model.sample_id == sample.id))
        db.execute(delete(Stage).where(Stage.analysis_id.in_(run_ids)))
        db.execute(delete(Analysis).where(Analysis.sample_id == sample.id))
        db.delete(sample)
    db.flush()
    unreferenced = [
        key for key in keys if not db.scalar(select(Sample.id).where(Sample.object_key == key).limit(1))
    ]
# DB commit precedes physical deletion; a later run can clean remaining orphan objects.
for key in unreferenced:
    object_path(key).unlink(missing_ok=True)
for rid in reports:
    shutil.rmtree(settings().report_root / rid, ignore_errors=False) if (
        settings().report_root / rid
    ).exists() else None
print("Purged", len(victims), "sample records")
