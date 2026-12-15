import hashlib
import json
import logging
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import select, update

from apps.api.aegis.config import ROOT, settings
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import (
    Analysis,
    Evidence,
    Indicator,
    Investigation,
    Report,
    Sample,
    Stage,
    Submission,
    now,
)
from services.analysis.extract import extract_indicators, score, version
from services.analysis.process import Unavailable, Unsupported, json_tool
from services.analysis.storage import object_path

from .celery_app import celery

ORDER = [
    "metadata",
    "antivirus",
    "android",
    "strings",
    "indicators",
    "yara",
    "heuristics",
    "score",
]
TERMINAL = {"completed", "failed", "skipped", "unavailable", "cancelled"}
logger = logging.getLogger(__name__)


def queue_for(name):
    return "static"


def enqueue_analysis(db, sample, requested, language="en"):
    run = Analysis(sample_id=sample.id, language=language)
    db.add(run)
    db.flush()
    requested = set(requested) | {
        "metadata",
        "antivirus",
        "strings",
        "indicators",
        "yara",
        "heuristics",
        "score",
    }
    from services.analysis.android import is_apk

    apk = is_apk(object_path(sample.object_key))
    if not apk:
        raise ValueError("Only Android APK packages are supported")
    requested.add("android")
    for name in ORDER:
        if name == "android" and not apk:
            continue
        db.add(
            Stage(
                analysis_id=run.id,
                name=name,
                status="queued" if name in requested else "skipped",
                diagnostic="" if name in requested else "Not requested",
            )
        )
    db.flush()
    return run


def dispatch(run_id):
    with session_scope() as db:
        stages = list(db.scalars(select(Stage).where(Stage.analysis_id == run_id)))
        for name in ORDER:
            stage = next((x for x in stages if x.name == name), None)
            if stage is None:
                continue
            if stage.status in ("queued", "running"):
                if stage.status == "queued":
                    execute_stage.apply_async(args=[stage.id], queue=queue_for(name))
                return
        run = db.get(Analysis, run_id)
        run.status = (
            "cancelled"
            if run.cancelled
            else ("partial" if any(s.status in {"failed", "unavailable"} for s in stages) else "completed")
        )
        run.finished_at = now()
    if not run.cancelled:
        schedule_automatic_sandbox(run_id)
        schedule_summary(run_id)


def schedule_automatic_sandbox(run_id):
    from apps.api.aegis.models import SandboxTask

    config = settings()
    if not config.automatic_android_sandbox or not config.local_sandbox_url or not config.local_sandbox_token:
        return
    key = str(uuid5(NAMESPACE_URL, "automatic-android-runtime/" + run_id))
    with session_scope() as db:
        run = db.get(Analysis, run_id, with_for_update=True)
        if not run or run.cancelled or run.status not in {"completed", "partial"} or db.get(SandboxTask, key):
            return
        metadata = db.scalar(select(Stage).where(Stage.analysis_id == run_id, Stage.name == "metadata"))
        if not metadata or metadata.output.get("format") != "APK":
            return
        db.add(SandboxTask(id=key, sample_id=run.sample_id, data={"analysis_id": run_id}))
    sandbox.delay(key)


def schedule_summary(run_id):
    from services.analysis.briefing import AUTO_QUESTION, automatic_id

    if not settings().automatic_ai:
        return
    with session_scope() as db:
        run = db.get(Analysis, run_id, with_for_update=True)
        if not run or run.cancelled or run.status not in {"completed", "partial"}:
            return
        # A runtime job schedules its own evidence-bound assessment on completion
        # or failure. By default the static assessment waits for it; with
        # EARLY_STATIC_AI it runs immediately (static-only) so the analyst gets an
        # AI opinion while the VM is still observing the app.
        from apps.api.aegis.models import SandboxTask

        runtime_key = str(uuid5(NAMESPACE_URL, "automatic-android-runtime/" + run_id))
        runtime = db.get(SandboxTask, runtime_key)
        if (
            runtime
            and runtime.status in {"queued", "submitted", "running"}
            and not settings().early_static_ai
        ):
            return
        key = automatic_id(run_id)
        row = db.get(Investigation, key)
        if row is None:
            submitter = db.scalar(
                select(Submission.user_id)
                .where(Submission.sample_id == run.sample_id)
                .order_by(Submission.created_at)
                .limit(1)
            )
            if not submitter:
                return
            row = Investigation(
                id=key,
                sample_id=run.sample_id,
                user_id=submitter,
                question=AUTO_QUESTION,
                model=settings().ollama_model,
                result={"analysis_id": run_id},
            )
            db.add(row)
        queued = row.status in {None, "queued"}
    if queued:
        investigate.delay(key)


def evidence(db, run, stage, kind, fact, location=None, index=0):
    key = str(uuid5(NAMESPACE_URL, f"{run.id}/{stage.name}/{kind}/{index}"))
    e = Evidence(
        id=key,
        sample_id=run.sample_id,
        analysis_id=run.id,
        kind=kind,
        source_tool=stage.name,
        tool_version=stage.tool_version,
        fact=fact,
        location=location or {},
        limitations=fact.get("limitations", []),
    )
    db.merge(e)
    db.flush()
    return key


# Expected, by-design limits of static analysis. They describe how the file was read, not a
# check that failed, so they are kept as notes and do not mark the stage as limited coverage:
# Unresolved runtime code remains a gap even if the VM ran successfully.
EXPECTED_LIMITS = (
    "Embedded native strings inspected; native code is not decompiled",
    "Highly compressible padding entries were skipped",
)


def split_notes(warnings):
    """(real coverage gaps, expected-limit notes)."""
    notes = [w for w in warnings if w.startswith(EXPECTED_LIMITS)]
    return [w for w in warnings if w not in notes], notes


def analysis_view(path):
    """Path the APK parsers should read, plus the archive repair report for malformed APKs.

    Clean APKs are analysed unchanged. Deliberately malformed archives are read the way
    Android reads them (see services/analysis/apk_repair.py); hashing and antivirus still
    use the original file.
    """
    from services.analysis.apk_repair import analysis_view_for

    return analysis_view_for(Path(path), settings().max_apk_expanded_bytes)


def compute(name, path, previous):
    apk = previous.get("metadata", {}).get("format") == "APK"
    if name in {"android", "heuristics", "yara"} and apk:
        view, repair = analysis_view(path)
    else:
        view, repair = path, None
    if name == "android":
        if view is None:
            raise Unavailable(repair["coverage_warning"])
        result = json_tool([sys.executable, "-m", "services.analysis.android", str(view)], ROOT)
        if repair:
            result["archive_repair"] = repair
            result["behavior_findings"] = repair["findings"] + result.get("behavior_findings", [])
            result.setdefault("behavior_coverage_warnings", []).extend(repair["notes"])
        return result
    if apk and name in {"strings", "indicators"}:
        android = previous.get("android")
        if not android:
            raise Unavailable(
                "Android content inspection failed; compressed ZIP bytes are not valid fallback evidence"
            )
        return {
            "items": android["strings" if name == "strings" else "indicators"],
            "source": "Android structured content",
        }
    if apk and name == "heuristics":
        android = previous.get("android")
        if not android and repair and repair.get("findings"):
            # Unrecoverable but demonstrably tampered archive: keep the tampering evidence.
            return {
                "engine": "Tolerant APK archive reader",
                "findings": repair["findings"],
                "coverage_warnings": [repair["coverage_warning"]],
                "archive_repair": repair,
            }
        if not android:
            raise Unavailable("Android content inspection failed; embedded scripts were not assessed")
        path = view or path
        with tempfile.TemporaryDirectory(prefix="aegis-android-context-") as folder:
            context = Path(folder) / "context.json"
            context.write_text(
                json.dumps(
                    {
                        key: android.get(key, {} if key == "manifest" else [])
                        for key in ("manifest", "behavior_findings", "behavior_coverage_warnings")
                    }
                )
            )
            try:
                result = json_tool(
                    [
                        sys.executable,
                        "-m",
                        "services.analysis.android_behavior",
                        str(path.resolve()),
                        str(context),
                    ],
                    Path(folder),
                )
            except Exception as exc:
                result = {
                    "engine": "Android static correlations; Quark unavailable",
                    "findings": android.get("behavior_findings", []),
                    "coverage_warnings": android.get("behavior_coverage_warnings", [])
                    + ["Quark analysis incomplete: " + str(exc)[:1000]],
                }
        from services.analysis.android_deep import analyze as deep_analysis

        try:
            result["deep_analysis"] = deep_analysis(path, android)
        except Exception as exc:
            result["deep_analysis"] = {
                "status": "inconclusive",
                "score_effect": 0,
                "coverage_warnings": ["Deep analysis setup failed: " + str(exc)[:1000]],
            }
        result["coverage_warnings"].extend(result["deep_analysis"].get("coverage_warnings", []))
        return result
    if name in {"metadata", "strings", "yara"}:
        target = (view or path) if name == "yara" else path
        return json_tool([sys.executable, "-m", "services.analysis.cli", name, str(target)], ROOT)
    if name == "indicators":
        return {"items": extract_indicators(previous.get("strings", {}).get("items", []))}
    if name == "antivirus":
        from services.analysis.antivirus import rescan_without_padding, scan

        result = scan(path)
        if apk and result["limits_hit"]:
            try:
                view, _ = analysis_view(path)
            except (OSError, ValueError, RuntimeError, Unavailable):
                return result
            if view and Path(view) != Path(path):
                result = rescan_without_padding(result, Path(view))
        return result
    if name == "score":
        return score(
            previous.get("metadata", {}),
            previous.get("yara", {}),
            previous.get("antivirus", {}),
            previous.get("heuristics", {}),
            previous.get("android", {}).get("known_malware", {}),
            previous.get("android", {}).get("learned_classifier", {}),
        )
    raise Unsupported("Unknown Android analysis stage")


@celery.task(name="aegis.stage", bind=True, max_retries=2)
def execute_stage(self, stage_id):
    with session_scope() as db:
        stage = db.get(Stage, stage_id)
        if not stage or stage.status in TERMINAL:
            return
        run = db.get(Analysis, stage.analysis_id)
        if run.cancelled:
            stage.status = "cancelled"
            return
        claimed = db.execute(
            update(Stage)
            .where(Stage.id == stage_id, Stage.status == "queued")
            .values(status="running", started_at=now(), attempts=Stage.attempts + 1)
        ).rowcount
        if not claimed:
            return
        run.status = "running"
        sample = db.get(Sample, run.sample_id)
        path = object_path(sample.object_key)
        run_id = run.id
        name = stage.name
        previous = {s.name: s.output for s in db.scalars(select(Stage).where(Stage.analysis_id == run_id))}
    state = "completed"
    diagnostic = ""
    result = {}
    try:
        if hashlib.sha256(path.read_bytes()).hexdigest() != sample.sha256:
            raise ValueError("Quarantine checksum mismatch")
        result = compute(name, path, previous)
    except Unavailable as exc:
        state = "unavailable"
        diagnostic = str(exc)
    except Unsupported as exc:
        state = "skipped"
        diagnostic = str(exc)
    except FileNotFoundError:
        from services.analysis.file_cleanup import FILE_DELETED

        state = "failed"
        diagnostic = FILE_DELETED
    except Exception as exc:
        state = "failed"
        diagnostic = f"{type(exc).__name__}: {str(exc)[:2000]}"
        logger.exception("analysis_stage_failed", extra={"stage_id": stage_id})
    with session_scope() as db:
        stage = db.get(Stage, stage_id)
        run = db.get(Analysis, run_id)
        if run.cancelled:
            stage.status = "cancelled"
            stage.finished_at = now()
        else:
            stage.status = state
            stage.output = result
            stage.diagnostic = diagnostic
            stage.finished_at = now()
            stage.tool_version = version(
                {"yara": "yara-x", "heuristics": "quark-engine", "android": "androguard"}.get(
                    name, "droidlens"
                )
            )
            if name in {"antivirus", "heuristics", "android", "yara"} and result.get("coverage_warnings"):
                gaps, notes = split_notes(result["coverage_warnings"])
                if notes:
                    result = {**result, "coverage_warnings": gaps, "analysis_notes": notes}
                    stage.output = result
                if gaps:
                    stage.diagnostic = "Limited coverage: " + "; ".join(gaps)
            if name == "android":
                stage.tool_version = version("androguard")
            if name == "antivirus":
                stage.tool_version = result.get("engine_version", "unavailable")
            if state == "completed":
                if name == "score":
                    result["basis_evidence_ids"] = list(
                        db.scalars(
                            select(Evidence.id).where(
                                Evidence.analysis_id == run.id,
                                Evidence.kind.in_(["metadata", "yara", "android", "antivirus", "heuristics"]),
                            )
                        )
                    )
                    stage.output = result
                if name == "indicators":
                    for i, item in enumerate(result["items"]):
                        eid = evidence(
                            db,
                            run,
                            stage,
                            "indicator",
                            item,
                            {
                                "offset": item["offset"],
                                "sources": item.get("context", {}).get("locations", []),
                            },
                            i,
                        )
                        db.add(
                            Indicator(
                                sample_id=run.sample_id,
                                analysis_id=run.id,
                                evidence_id=eid,
                                type=item["type"],
                                value=item["value"],
                                context=item["context"],
                            )
                        )
                elif name == "android":
                    evidence(
                        db,
                        run,
                        stage,
                        "android",
                        {k: v for k, v in result.items() if k not in {"strings", "indicators"}}
                        | {
                            "indicator_count": len(result.get("indicators", [])),
                            "url_count": sum(i["type"] == "url" for i in result.get("indicators", [])),
                        },
                    )
                elif name == "strings":
                    for i, item in enumerate(result["items"]):
                        evidence(db, run, stage, "string", item, {"offset": item["offset"]}, i)
                else:
                    evidence(db, run, stage, name, result)
                if name == "score":
                    sample = db.get(Sample, run.sample_id, with_for_update=True)
                    latest_id = db.scalar(
                        select(Analysis.id)
                        .where(Analysis.sample_id == run.sample_id)
                        .order_by(Analysis.created_at.desc())
                        .limit(1)
                    )
                    if not sample.human_reviewed and latest_id == run.id:
                        sample.score = result["score"]
                        sample.verdict = result["verdict"]
    dispatch(run_id)


@celery.task(name="aegis.cleanup_files")
def cleanup_files():
    from services.analysis.file_cleanup import purge

    with session_scope() as db:
        deleted = purge(db)
    if deleted:
        logger.info("sample_files_deleted", extra={"count": deleted})
    return deleted


@celery.task(name="aegis.recover")
def recover():
    with session_scope() as db:
        # Stale leases exceed task hard timeout. Completed stages are never repeated.
        db.execute(
            update(Stage)
            .where(
                Stage.status == "running",
                Stage.started_at < now() - timedelta(minutes=20),
                Stage.attempts < 3,
            )
            .values(status="queued", diagnostic="Recovered expired worker lease")
        )
        db.execute(
            update(Stage)
            .where(
                Stage.status == "running",
                Stage.started_at < now() - timedelta(minutes=20),
                Stage.attempts >= 3,
            )
            .values(
                status="failed", finished_at=now(), diagnostic="Worker lease expired after three attempts"
            )
        )
        runs = list(db.scalars(select(Analysis.id).where(Analysis.status.in_(["queued", "running"]))))
    for run_id in runs:
        dispatch(run_id)
    from services.analysis.briefing import AUTO_QUESTION

    with session_scope() as db:
        # An automatic AI review left "running" by a worker or Ollama restart never finishes on
        # its own: requeue it (twice at most), then mark it failed so the user can retry.
        for row in db.scalars(
            select(Investigation).where(
                Investigation.question == AUTO_QUESTION,
                Investigation.status == "running",
                Investigation.created_at < now() - timedelta(minutes=30),
            )
        ):
            result = dict(row.result or {})
            result["recovered"] = int(result.get("recovered", 0)) + 1
            if result["recovered"] > 2:
                row.status = "failed"
                result["reason"] = "AI review was interrupted repeatedly; use Generate summary to retry."
            else:
                row.status = "queued"
            row.result = result
    with session_scope() as db:
        pending = list(
            db.scalars(
                select(Investigation.id)
                .where(Investigation.question == AUTO_QUESTION, Investigation.status == "queued")
                .limit(100)
            )
        )
    for key in pending:
        investigate.delay(key)


@celery.task(name="aegis.enrich")
def enrich(sample_id):
    from apps.api.aegis.models import Observation, Workspace
    from services.threat_intel.providers import enabled_providers, query

    with session_scope() as db:
        sample = db.get(Sample, sample_id)
        workspace = db.get(Workspace, sample.workspace_id)
        if not workspace.external_lookups or settings().offline_mode:
            return
        for provider in enabled_providers():
            cached = db.scalar(
                select(Observation)
                .where(
                    Observation.sample_id == sample_id,
                    Observation.provider == provider,
                    Observation.expires_at > now(),
                )
                .order_by(Observation.created_at.desc())
            )
            if cached:
                continue
            result = query(provider, sample.sha256)
            db.add(
                Observation(
                    sample_id=sample_id,
                    provider=provider,
                    status=result["status"],
                    data=result,
                    expires_at=now()
                    + timedelta(
                        hours=settings().provider_cache_hours if result["status"] == "completed" else 0.05
                    ),
                )
            )


# Model-server failures that a later attempt can succeed on: dropped/timed-out connections,
# a crashed or restarting runner (HTTP 5xx), and output truncated mid-stream. Evidence or
# citation validation failures and cancellations are never retried.
TRANSIENT_AI_ERRORS = {
    "ConnectError",
    "ConnectTimeout",
    "ReadError",
    "ReadTimeout",
    "WriteError",
    "PoolTimeout",
    "RemoteProtocolError",
    "HTTPStatusError",
    "JSONDecodeError",
    "Unavailable",
}
MAX_AI_RETRIES = 2


def retry_transient_failure(investigation_id):
    """Requeue an automatic assessment after a transient model-server failure (bounded)."""
    with session_scope() as db:
        row = db.get(Investigation, investigation_id, with_for_update=True)
        result = dict(row.result or {}) if row else {}
        attempts = int(result.get("transient_retries", 0))
        if not row or row.status != "failed" or result.get("error") not in TRANSIENT_AI_ERRORS:
            return False
        if attempts >= MAX_AI_RETRIES:
            return False
        keep = {k: result[k] for k in ("analysis_id", "runtime_task_id") if k in result}
        row.result = {
            **keep,
            "transient_retries": attempts + 1,
            "last_transient_error": f"{result.get('error')}: {str(result.get('reason', ''))[:300]}",
        }
        row.status = "queued"
    investigate.apply_async(args=[investigation_id], countdown=30 * (attempts + 1))
    return True


MAX_SANDBOX_DEFERRALS = 40  # 40 x 15 s = 10 minutes, then run anyway


def sandbox_busy():
    from apps.api.aegis.models import SandboxTask

    with session_scope() as db:
        return (
            db.scalar(select(SandboxTask.id).where(SandboxTask.status.in_(["submitted", "running"])).limit(1))
            is not None
        )


@celery.task(name="aegis.ai", bind=True, max_retries=MAX_SANDBOX_DEFERRALS)
def investigate(self, investigation_id):
    from services.ai.agent import run_investigation
    from services.analysis.briefing import AUTO_QUESTION

    if settings().ai_defer_during_sandbox and self.request.retries < MAX_SANDBOX_DEFERRALS and sandbox_busy():
        raise self.retry(countdown=15)
    with session_scope() as db:
        row = db.get(Investigation, investigation_id)
        automatic_run = row.result.get("analysis_id") if row and row.question == AUTO_QUESTION else None
    run_investigation(investigation_id)
    if automatic_run and retry_transient_failure(investigation_id):
        return  # rescheduled; the report follows the final attempt
    if automatic_run:
        schedule_automatic_report(automatic_run, investigation_id)


def schedule_automatic_report(run_id, investigation_id=None):
    from services.analysis.briefing import automatic_id, automatic_report_id

    with session_scope() as db:
        ai = db.get(Investigation, investigation_id or automatic_id(run_id), with_for_update=True)
        if not ai or ai.status not in {"completed", "failed"}:
            return
        key = (
            automatic_report_id(run_id)
            if ai.id == automatic_id(run_id)
            else str(uuid5(NAMESPACE_URL, "runtime-report/" + ai.id))
        )
        if db.get(Report, key):
            return
        run = db.get(Analysis, run_id)
        if not run:
            return
        db.add(Report(id=key, sample_id=ai.sample_id, analysis_id=run_id, data={"language": run.language}))
    generate_report.delay(key)


@celery.task(name="aegis.report")
def generate_report(report_id):
    from services.reports.render import generate

    generate(report_id)


def schedule_runtime_summary(sample_id, task_id):
    from apps.api.aegis.models import SandboxTask
    from services.analysis.briefing import AUTO_QUESTION

    if not settings().automatic_ai:
        return
    key = str(uuid5(NAMESPACE_URL, "runtime-summary/" + task_id))
    with session_scope() as db:
        task = db.get(SandboxTask, task_id)
        bound_run = task.data.get("analysis_id") if task else None
        run = (
            db.get(Analysis, bound_run)
            if bound_run
            else db.scalar(
                select(Analysis).where(Analysis.sample_id == sample_id).order_by(Analysis.created_at.desc())
            )
        )
        submitter = db.scalar(select(Submission.user_id).where(Submission.sample_id == sample_id).limit(1))
        if not run or not submitter or db.get(Investigation, key):
            return
        db.add(
            Investigation(
                id=key,
                sample_id=sample_id,
                user_id=submitter,
                question=AUTO_QUESTION,
                model=settings().ollama_model,
                result={"analysis_id": run.id, "runtime_task_id": task_id},
            )
        )
    investigate.delay(key)


def apply_runtime_score(db, task):
    """Raise the library score when the VM confirmed scored behaviour.

    Recomputed from the static score stage every time (never added to the stored
    value), so repeated runtime jobs cannot accumulate points.
    """
    from services.analysis.runtime_findings import assess_runtime

    runtime = assess_runtime(task.data)
    if not runtime["findings"]:
        return
    from apps.api.aegis.models import SandboxTask
    from services.analysis.evidence import belongs_to_run

    sample = db.get(Sample, task.sample_id, with_for_update=True)
    if sample.human_reviewed:
        return
    run = db.scalar(
        select(Analysis)
        .where(Analysis.sample_id == task.sample_id)
        .order_by(Analysis.created_at.desc())
        .limit(1)
    )
    if not run or run.cancelled:
        return
    latest_task = db.scalar(
        select(SandboxTask.id)
        .where(belongs_to_run(SandboxTask, SandboxTask.data, run))
        .order_by(SandboxTask.created_at.desc())
        .limit(1)
    )
    if latest_task != task.id:
        return
    stage = db.scalar(
        select(Stage).where(Stage.analysis_id == run.id, Stage.name == "score", Stage.status == "completed")
    )
    static = (stage.output or {}).get("score", 0) if stage else 0
    from services.analysis.extract import machine_verdict

    sample.score = min(100, static + runtime["score"])
    sample.verdict = machine_verdict(sample.score)


@celery.task(name="aegis.sandbox", bind=True, max_retries=120)
def sandbox(self, task_id):
    from apps.api.aegis.models import SandboxTask
    from services.sandbox.local import LocalSandbox

    client = None
    poll = False
    completed = None
    try:
        client = LocalSandbox()
        with session_scope() as db:
            task = db.get(SandboxTask, task_id, with_for_update=True)
            if not task or task.status in {"completed", "failed", "cancelled"}:
                return
            if task.remote_id is None:
                from services.analysis.file_cleanup import FILE_DELETED, file_available

                sample = db.get(Sample, task.sample_id)
                if not file_available(sample):
                    task.status = "failed"
                    task.diagnostic = FILE_DELETED
                    return
                # Broker job UUID is idempotent, including retries after transport uncertainty.
                client.submit(object_path(sample.object_key), task.id)
                task.remote_id = task.id
                task.status = "submitted"
            result = client.status(task.remote_id)
            status = result.get("status")
            if status == "completed":
                task.data = {**result["data"], "analysis_id": task.data.get("analysis_id")}
                task.status = "completed"
                completed = task.sample_id
                apply_runtime_score(db, task)
            elif status == "failed":
                task.status = "failed"
                task.diagnostic = result.get("reason", "Android VM job failed")[:2400]
                completed = task.sample_id
            else:
                task.status = "running" if status == "running" else "queued"
                poll = True
    except Exception as exc:
        with session_scope() as db:
            task = db.get(SandboxTask, task_id)
            task.diagnostic = f"{type(exc).__name__}: {str(exc)[:500]}"
        poll = True
    finally:
        if client:
            client.close()
    if completed:
        schedule_runtime_summary(completed, task_id)
    if poll:
        if self.request.retries >= 119:
            with session_scope() as db:
                task = db.get(SandboxTask, task_id)
                task.status = "failed"
                task.diagnostic = "Android VM deadline exceeded; inspect broker job " + task_id
                completed = task.sample_id
            schedule_runtime_summary(completed, task_id)
        else:
            raise self.retry(countdown=10)
