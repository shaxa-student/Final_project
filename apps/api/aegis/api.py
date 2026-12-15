import asyncio
import csv
import io
import json
import logging
import shutil
import time
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

import httpx
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from sqlalchemy import Text, delete, func, literal_column, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packages.shared_schemas.contracts import (
    AnalysisRequest,
    BatchReview,
    Consent,
    Credentials,
    InvestigationRequest,
    MembershipRequest,
    NoteRequest,
    ProfileRequest,
    ReportRequest,
    SampleUpdate,
    WorkspaceRequest,
    WorkspaceSettings,
)
from services.analysis.extract import version, yara_manifest
from services.analysis.storage import ingest, object_path
from services.reports.render import row_dict
from services.threat_intel.providers import normalize_hash
from services.worker import tasks

from .auth import (
    Actor,
    admin,
    analyst,
    audit,
    authenticate,
    hasher,
    issue_session,
    rate_limit,
    verify_password,
)
from .config import settings
from .db import SessionLocal, get_db
from .models import (
    Analysis,
    Audit,
    Evidence,
    Indicator,
    Investigation,
    Membership,
    Note,
    Observation,
    Report,
    Sample,
    SandboxTask,
    SessionToken,
    Stage,
    User,
    Workspace,
)

s = settings()
app = FastAPI(title=s.app_name, version="0.1.0", docs_url="/api/docs", openapi_url="/api/openapi.json")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[s.web_origin],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-CSRF-Token", "X-Filename", "X-Archive-Password"],
)
api = APIRouter(prefix="/api/v1")


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # Never reflect submitted values (including passwords) or validator context.
    fields = {str(error["loc"][-1]) for error in exc.errors() if error.get("loc")}
    message = "Check the submitted values and try again."
    if "email" in fields:
        message = "Enter a valid email address."
    elif "password" in fields:
        message = "Use a password with 8 to 256 characters."
    return JSONResponse({"detail": message}, status_code=422)


@app.middleware("http")
async def headers(request, call_next):
    start = time.monotonic()
    trace = str(uuid4())
    response = await call_next(request)
    response.headers.update(
        {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
            "X-Request-ID": trace,
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        }
    )
    logging.getLogger("aegis.http").info(
        json.dumps(
            {
                "trace_id": trace,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round((time.monotonic() - start) * 1000),
            }
        )
    )
    return response


@api.get("/health/live")
def live():
    return {"status": "ok", "service": s.app_name}


@api.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    import redis

    checks = {}
    try:
        db.execute(text("select 1"))
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "unavailable"
    try:
        redis.Redis.from_url(s.redis_url, socket_connect_timeout=2, socket_timeout=2).ping()
        checks["redis"] = "ok"
    except redis.RedisError:
        checks["redis"] = "unavailable"
    return Response(
        json.dumps(checks),
        media_type="application/json",
        status_code=200 if all(v == "ok" for v in checks.values()) else 503,
    )


@api.post("/auth/register", status_code=201)
def register(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    if not s.registration_enabled:
        raise HTTPException(403, "Registration disabled; contact workspace admin")
    rate_limit(db, "register:" + (request.client.host if request.client else "unknown"), 5, 3600)
    user = User(email=body.email, password_hash=hasher.hash(body.password))
    db.add(user)
    try:
        db.flush()
        workspace = Workspace(name=body.email.split("@")[0] + "'s workspace")
        db.add(workspace)
        db.flush()
        db.add(Membership(user_id=user.id, workspace_id=workspace.id, role="admin"))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Account cannot be registered") from None
    return issue_session(db, user, workspace.id, response)


@api.post("/auth/login")
def login(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    rate_limit(db, "login:" + (request.client.host if request.client else "unknown"), 15)
    user = verify_password(db, body.email, body.password)
    membership = db.scalar(select(Membership).where(Membership.user_id == user.id))
    if not membership:
        raise HTTPException(403, "No workspace membership")
    return issue_session(db, user, membership.workspace_id, response)


@api.get("/auth/me")
def me(actor: Actor = Depends(authenticate)):
    return {
        "id": actor.user.id,
        "email": actor.user.email,
        "role": actor.role,
        "workspace_id": actor.workspace_id,
        "csrf": actor.session.csrf,
    }


@api.post("/auth/logout")
def logout(response: Response, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    db.delete(actor.session)
    db.commit()
    response.delete_cookie(s.session_cookie_name)
    return {"status": "logged_out"}


@api.patch("/auth/profile")
def update_profile(
    body: ProfileRequest,
    response: Response,
    actor: Actor = Depends(authenticate),
    db: Session = Depends(get_db),
):
    rate_limit(db, "profile:" + actor.user.id, 5)
    if not verify_password(db, actor.user.email, body.current_password):
        raise HTTPException(403, "Current password is incorrect")
    if db.scalar(select(User.id).where(User.email == body.email, User.id != actor.user.id)):
        raise HTTPException(409, "Email is already in use")
    actor.user.email = body.email
    actor.user.password_hash = hasher.hash(body.password)
    audit(db, actor, "profile.update", actor.user.id)
    db.execute(delete(SessionToken).where(SessionToken.user_id == actor.user.id))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Email is already in use") from None
    response.delete_cookie(s.session_cookie_name)
    return {"status": "updated", "sign_in_required": True}


@api.get("/workspaces")
def workspaces(actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    return [
        {"id": w.id, "name": w.name, "role": m.role}
        for w, m in db.execute(
            select(Workspace, Membership).join(Membership).where(Membership.user_id == actor.user.id)
        )
    ]


@api.post("/workspaces", status_code=201)
def create_workspace(
    body: WorkspaceRequest, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)
):
    w = Workspace(name=body.name)
    db.add(w)
    db.flush()
    db.add(Membership(user_id=actor.user.id, workspace_id=w.id, role="admin"))
    db.commit()
    return row_dict(w)


@api.post("/workspaces/{workspace_id}/select")
def select_workspace(workspace_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    if not db.get(Membership, (actor.user.id, workspace_id)):
        raise HTTPException(404, "Workspace not found")
    actor.session.workspace_id = workspace_id
    db.commit()
    return {"workspace_id": workspace_id}


@api.get("/workspace/members")
def members(actor: Actor = Depends(admin), db: Session = Depends(get_db)):
    return [
        {"email": u.email, "role": m.role}
        for u, m in db.execute(
            select(User, Membership).join(Membership).where(Membership.workspace_id == actor.workspace_id)
        )
    ]


@api.post("/workspace/members")
def add_member(body: MembershipRequest, actor: Actor = Depends(admin), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if not user:
        raise HTTPException(404, "User must register first")
    if user.id == actor.user.id:
        raise HTTPException(409, "Cannot change your own role")
    db.merge(Membership(user_id=user.id, workspace_id=actor.workspace_id, role=body.role))
    audit(db, actor, "membership.update", user.id)
    db.commit()
    return {"status": "updated"}


@api.get("/settings/workspace")
def workspace_settings(actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    return row_dict(db.get(Workspace, actor.workspace_id))


@api.patch("/settings/workspace")
def update_workspace(body: WorkspaceSettings, actor: Actor = Depends(admin), db: Session = Depends(get_db)):
    w = db.get(Workspace, actor.workspace_id)
    assert w is not None
    w.external_lookups = body.external_lookups
    w.retention_days = body.retention_days
    audit(db, actor, "workspace.settings")
    db.commit()
    return row_dict(w)


def stage_summary(stage):
    data = row_dict(stage)
    if stage.name not in {"metadata", "score"}:
        data.pop("output", None)
    return data


def own_sample(db, sample_id, actor):
    sample = db.scalar(
        select(Sample).where(Sample.id == sample_id, Sample.workspace_id == actor.workspace_id)
    )
    if not sample:
        raise HTTPException(404, "Sample not found")
    return sample


def own_run(db, run_id, actor):
    run = db.get(Analysis, run_id)
    if not run:
        raise HTTPException(404, "Analysis not found")
    own_sample(db, run.sample_id, actor)
    return run


def latest(db, sample_id):
    return db.scalar(
        select(Analysis).where(Analysis.sample_id == sample_id).order_by(Analysis.created_at.desc())
    )


def pending_limit(db, actor):
    count = db.scalar(
        select(func.count())
        .select_from(Analysis)
        .join(Sample)
        .where(Sample.workspace_id == actor.workspace_id, Analysis.status.in_(["queued", "running"]))
    )
    if count >= s.max_pending_jobs:
        raise HTTPException(429, "Workspace analysis queue is full")


@api.post("/samples/upload", status_code=202)
async def upload(
    request: Request,
    language: Literal["en", "uz", "ru"] = "en",
    actor: Actor = Depends(analyst),
    db: Session = Depends(get_db),
):
    rate_limit(db, "upload:" + actor.workspace_id, 20)
    pending_limit(db, actor)

    def accept(values):
        # Lock after streaming: holding a synchronous DB lock across awaits could deadlock uploads.
        db.get(Workspace, actor.workspace_id, with_for_update=True)
        pending_limit(db, actor)
        # Restoring a purged file consumes space again. A live duplicate costs nothing.
        used = db.scalar(
            select(func.coalesce(func.sum(Sample.size), 0)).where(
                Sample.workspace_id == actor.workspace_id,
                Sample.file_deleted_at.is_(None),
                Sample.sha256 != values["sha256"],
            )
        )
        if used + values["size"] > s.workspace_quota_bytes:
            raise HTTPException(413, "Workspace storage quota exceeded")

    values = await ingest(request, accept)
    from services.analysis.submit import register_upload

    sample, run, deduplicated = register_upload(db, actor.workspace_id, actor.user.id, values, language)
    audit(db, actor, "sample.upload", sample.id)
    db.commit()
    if run.status == "queued":
        tasks.dispatch(run.id)
    return {"sample": row_dict(sample), "analysis_id": run.id, "deduplicated": deduplicated}


@api.get("/samples")
def list_samples(
    q: str = "",
    verdict: str = "",
    tag: str = "",
    sort: Literal["newest", "oldest", "name", "size", "score"] = "newest",
    after: datetime | None = None,
    before: datetime | None = None,
    offset: int = Query(0, ge=0),
    limit: int = Query(30, ge=1, le=100),
    actor: Actor = Depends(authenticate),
    db: Session = Depends(get_db),
):
    query = select(Sample).where(
        Sample.workspace_id == actor.workspace_id, Sample.mime == "application/vnd.android.package-archive"
    )
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(
            or_(
                Sample.filename.ilike("%" + escaped + "%", escape="\\"),
                Sample.sha256 == q.lower(),
                Sample.sha1 == q.lower(),
                Sample.md5 == q.lower(),
                Sample.id.in_(select(Indicator.sample_id).where(Indicator.value == q)),
            )
        )
    if verdict:
        query = query.where(Sample.verdict == verdict)
    if tag:
        query = query.where(Sample.tags.cast(__import__("sqlalchemy").Text).contains('"' + tag + '"'))
    for date_value in [after, before]:
        if date_value is not None and date_value.tzinfo is None:
            raise HTTPException(422, "Date filters require an explicit timezone")
    if after:
        query = query.where(Sample.created_at >= after.astimezone(timezone.utc))
    if before:
        query = query.where(Sample.created_at <= before.astimezone(timezone.utc))
    order: Any = {
        "newest": Sample.created_at.desc(),
        "oldest": Sample.created_at.asc(),
        "name": Sample.filename.asc(),
        "size": Sample.size.desc(),
        "score": Sample.score.desc(),
    }[sort]
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    return {
        "items": [
            row_dict(r) for r in db.scalars(query.order_by(order, Sample.id).offset(offset).limit(limit))
        ],
        "total": total,
        "offset": offset,
        "limit": limit,
    }


@api.get("/dashboard")
def dashboard(actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    distribution = dict(
        db.execute(
            select(Sample.verdict, func.count())
            .where(
                Sample.workspace_id == actor.workspace_id,
                Sample.mime == "application/vnd.android.package-archive",
            )
            .group_by(Sample.verdict)
        ).all()
    )
    return {
        "samples": sum(distribution.values()),
        "verdicts": distribution,
        "storage_bytes": db.scalar(
            select(func.coalesce(func.sum(Sample.size), 0)).where(
                Sample.workspace_id == actor.workspace_id,
                Sample.file_deleted_at.is_(None),
                Sample.mime == "application/vnd.android.package-archive",
            )
        ),
        "analyses": db.scalar(
            select(func.count())
            .select_from(Analysis)
            .join(Sample)
            .where(
                Sample.workspace_id == actor.workspace_id,
                Sample.mime == "application/vnd.android.package-archive",
            )
        ),
        "recent": list_samples(actor=actor, db=db, offset=0, limit=8)["items"],
    }


@api.post("/samples/batch-review")
def batch_review(body: BatchReview, actor: Actor = Depends(analyst), db: Session = Depends(get_db)):
    rate_limit(db, "batch:" + actor.workspace_id, 10)
    rows = [own_sample(db, sid, actor) for sid in set(body.sample_ids)]
    for sample in rows:
        sample.verdict = body.verdict
        sample.human_reviewed = True
        audit(db, actor, "sample.review", sample.id)
    db.commit()
    return {"updated": len(rows)}


@api.get("/samples/{sample_id}")
def get_sample(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    sample = own_sample(db, sample_id, actor)
    run = latest(db, sample_id)
    return {
        **row_dict(sample),
        "analysis": row_dict(run) if run else None,
        "stages": [stage_summary(r) for r in db.scalars(select(Stage).where(Stage.analysis_id == run.id))]
        if run
        else [],
    }


@api.get("/samples/{sample_id}/briefing")
def sample_briefing(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    from services.analysis.briefing import briefing

    sample = own_sample(db, sample_id, actor)
    return briefing(db, sample, latest(db, sample_id))


@api.post("/samples/{sample_id}/briefing/retry", status_code=202)
def retry_briefing(sample_id: str, actor: Actor = Depends(analyst), db: Session = Depends(get_db)):
    from services.analysis.briefing import automatic_id

    own_sample(db, sample_id, actor)
    run = latest(db, sample_id)
    if not run or run.status not in {"completed", "partial"}:
        raise HTTPException(409, "Wait for analysis to finish")
    rate_limit(db, "summary:" + actor.workspace_id, 3)
    row = db.get(Investigation, automatic_id(run.id), with_for_update=True)
    if row and row.status in {"failed", "cancelled"}:
        row.status = "queued"
        row.cancelled = False
        row.result = {"analysis_id": run.id}
    db.commit()
    tasks.schedule_summary(run.id)
    return {"id": automatic_id(run.id)}


@api.patch("/samples/{sample_id}")
def update_sample(
    sample_id: str, body: SampleUpdate, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    sample = own_sample(db, sample_id, actor)
    sample.tags = body.tags
    if body.verdict:
        sample.verdict = body.verdict
        sample.human_reviewed = True
    audit(db, actor, "sample.review", sample_id)
    db.commit()
    return row_dict(sample)


def require_file(sample):
    """Actions that read the APK itself need it; it is deleted after the check."""
    from services.analysis.file_cleanup import FILE_DELETED, file_available

    if not file_available(sample):
        raise HTTPException(410, FILE_DELETED)


@api.post("/samples/{sample_id}/download")
def download_sample(
    sample_id: str, body: Consent, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    if not body.consent:
        raise HTTPException(422, "Explicit binary download consent required")
    sample = own_sample(db, sample_id, actor)
    require_file(sample)
    audit(db, actor, "sample.download", sample_id)
    db.commit()
    return FileResponse(
        object_path(sample.object_key),
        media_type="application/octet-stream",
        filename=sample.sha256 + ".quarantined",
    )


@api.post("/samples/{sample_id}/analyses", status_code=202)
def analyze(
    sample_id: str, body: AnalysisRequest, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    sample = own_sample(db, sample_id, actor)
    require_file(sample)
    rate_limit(db, "analysis:" + actor.workspace_id, 10)
    pending_limit(db, actor)
    run = tasks.enqueue_analysis(db, sample, body.stages, body.language)
    audit(db, actor, "analysis.start", run.id)
    db.commit()
    tasks.dispatch(run.id)
    return row_dict(run)


@api.get("/analyses/{run_id}")
def get_run(run_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    run = own_run(db, run_id, actor)
    return {
        **row_dict(run),
        "stages": [stage_summary(r) for r in db.scalars(select(Stage).where(Stage.analysis_id == run_id))],
    }


@api.post("/analyses/{run_id}/cancel")
def cancel_run(run_id: str, actor: Actor = Depends(analyst), db: Session = Depends(get_db)):
    run = own_run(db, run_id, actor)
    if run.status not in {"completed", "partial", "failed", "cancelled"}:
        run.cancelled = True
        run.status = "cancelled"
        for stage in db.scalars(select(Stage).where(Stage.analysis_id == run_id, Stage.status == "queued")):
            stage.status = "cancelled"
        audit(db, actor, "analysis.cancel", run.id)
        db.commit()
    return row_dict(run)


@api.get("/analyses/{run_id}/events")
async def run_events(run_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    own_run(db, run_id, actor)

    async def stream():
        previous = ""
        for sequence in range(600):
            with SessionLocal() as session:
                data = json.dumps(jsonable_encoder(get_run(run_id, actor, session)), sort_keys=True)
            if data != previous:
                yield f"id: {sequence}\ndata: {data}\n\n"
                previous = data
            else:
                yield ": heartbeat\n\n"
            if json.loads(data)["status"] in {"completed", "partial", "failed", "cancelled"}:
                break
            await asyncio.sleep(1)

    return StreamingResponse(stream(), media_type="text/event-stream")


@api.get("/samples/{sample_id}/evidence")
def evidence_list(
    sample_id: str,
    kind: str = "",
    q: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    actor: Actor = Depends(authenticate),
    db: Session = Depends(get_db),
    fulltext: bool = False,
):
    own_sample(db, sample_id, actor)
    run = latest(db, sample_id)
    if not run:
        return {"items": [], "total": 0}
    query = select(Evidence).where(Evidence.analysis_id == run.id)
    if kind:
        query = query.where(
            Evidence.kind.in_(["string", "decoded_string"]) if kind == "string" else Evidence.kind == kind
        )
    if q and fulltext and db.get_bind().dialect.name == "postgresql":
        config: Any = literal_column("'simple'::regconfig")
        query = query.where(
            func.to_tsvector(config, Evidence.fact.cast(Text)).op("@@")(func.plainto_tsquery(config, q))
        )
    elif q:
        query = query.where(
            Evidence.fact.cast(Text).ilike("%" + q.replace("%", "\\%").replace("_", "\\_") + "%", escape="\\")
        )
    return {
        "items": [
            row_dict(r)
            for r in db.scalars(query.order_by(Evidence.created_at, Evidence.id).offset(offset).limit(limit))
        ],
        "total": db.scalar(select(func.count()).select_from(query.subquery())),
    }


@api.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    from services.analysis.evidence import lookup_external

    external = lookup_external(db, evidence_id)
    if external:
        own_sample(db, external["sample_id"], actor)
        return external
    row = db.get(Evidence, evidence_id)
    if not row:
        raise HTTPException(404, "Evidence not found")
    own_sample(db, row.sample_id, actor)
    return row_dict(row)


@api.get("/samples/{sample_id}/investigations")
def investigation_history(
    sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)
):
    own_sample(db, sample_id, actor)
    return [
        row_dict(r)
        for r in db.scalars(
            select(Investigation)
            .where(Investigation.sample_id == sample_id)
            .order_by(Investigation.created_at.desc())
            .limit(100)
        )
    ]


@api.get("/samples/{sample_id}/relations")
def relations(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    from packages.shared_schemas.contracts import AgentAction
    from services.ai.agent import retrieve

    return retrieve(db, own_sample(db, sample_id, actor), AgentAction(tool="related", limit=50))


@api.get("/intelligence/hash/{value}")
def hash_lookup(value: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    try:
        value = normalize_hash(value)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    sample = db.scalar(
        select(Sample).where(
            Sample.workspace_id == actor.workspace_id,
            or_(Sample.sha256 == value, Sample.sha1 == value, Sample.md5 == value),
        )
    )
    return {
        "sample": row_dict(sample) if sample else None,
        "status": "found" if sample else "unknown",
        "external_lookup_performed": False,
    }


@api.post("/intelligence/hash/{value}/lookup")
def external_hash_lookup(
    value: str, body: Consent, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    from services.threat_intel.providers import enabled_providers, query

    try:
        value = normalize_hash(value)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    workspace = db.get(Workspace, actor.workspace_id)
    if not body.consent or not workspace or not workspace.external_lookups or s.offline_mode:
        raise HTTPException(
            403, "Requires consent, enabled workspace lookups and OFFLINE_MODE=false; the hash is disclosed"
        )
    rate_limit(db, "intel:" + actor.workspace_id, 4)
    audit(db, actor, "intelligence.hash_lookup", value)
    db.commit()
    return {
        "hash": value,
        "external_lookup_performed": True,
        "observations": [query(provider, value) for provider in enabled_providers()],
    }


@api.get("/samples/{sample_id}/intelligence")
def observations(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    own_sample(db, sample_id, actor)
    return [
        row_dict(r)
        for r in db.scalars(
            select(Observation)
            .where(Observation.sample_id == sample_id)
            .order_by(Observation.created_at.desc())
            .limit(20)
        )
    ]


@api.post("/samples/{sample_id}/intelligence/refresh", status_code=202)
def refresh(sample_id: str, body: Consent, actor: Actor = Depends(analyst), db: Session = Depends(get_db)):
    own_sample(db, sample_id, actor)
    w = db.get(Workspace, actor.workspace_id)
    if not body.consent or not w or not w.external_lookups or s.offline_mode:
        raise HTTPException(
            403,
            "Requires consent, workspace external lookups, and OFFLINE_MODE=false; hashes are disclosed to providers",
        )
    rate_limit(db, "intel:" + actor.workspace_id, 4)
    audit(db, actor, "intelligence.hash_lookup", sample_id)
    db.commit()
    tasks.enrich.delay(sample_id)
    return {"status": "queued"}


@api.get("/samples/{sample_id}/notes")
def notes(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    own_sample(db, sample_id, actor)
    return [
        row_dict(r)
        for r in db.scalars(select(Note).where(Note.sample_id == sample_id).order_by(Note.created_at))
    ]


@api.post("/samples/{sample_id}/notes", status_code=201)
def add_note(
    sample_id: str, body: NoteRequest, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    own_sample(db, sample_id, actor)
    n = Note(sample_id=sample_id, user_id=actor.user.id, text=body.text)
    db.add(n)
    audit(db, actor, "note.create", sample_id)
    db.commit()
    return row_dict(n)


@api.get("/samples/{sample_id}/history")
def history(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    own_sample(db, sample_id, actor)
    return [
        row_dict(r)
        for r in db.scalars(
            select(Analysis).where(Analysis.sample_id == sample_id).order_by(Analysis.created_at.desc())
        )
    ]


@api.post("/ai/investigations", status_code=202)
@api.post("/ai/chat", status_code=202)
def start_investigation(
    body: InvestigationRequest, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    own_sample(db, body.sample_id, actor)
    rate_limit(db, "ai:" + actor.workspace_id, 5)
    pending = db.scalar(
        select(func.count())
        .select_from(Investigation)
        .join(Sample, Investigation.sample_id == Sample.id)
        .where(Sample.workspace_id == actor.workspace_id, Investigation.status.in_(["queued", "running"]))
    )
    if (pending or 0) >= s.max_pending_jobs:
        raise HTTPException(429, "Workspace investigation queue is full")
    if body.compare_sample_id:
        own_sample(db, body.compare_sample_id, actor)
    r = Investigation(
        sample_id=body.sample_id,
        user_id=actor.user.id,
        question=body.question,
        model=s.ollama_model,
        compare_sample_id=body.compare_sample_id,
    )
    db.add(r)
    db.flush()
    audit(db, actor, "ai.start", r.id)
    db.commit()
    tasks.investigate.delay(r.id)
    return row_dict(r)


@api.get("/ai/investigations/{investigation_id}")
def get_investigation(
    investigation_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)
):
    r = db.get(Investigation, investigation_id)
    if not r:
        raise HTTPException(404, "Investigation not found")
    own_sample(db, r.sample_id, actor)
    return row_dict(r)


@api.post("/ai/investigations/{investigation_id}/cancel")
def cancel_investigation(
    investigation_id: str, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    get_investigation(investigation_id, actor, db)
    r = db.get(Investigation, investigation_id)
    assert r is not None
    r.cancelled = True
    db.commit()
    return {"status": "cancellation_requested"}


@api.get("/ai/models")
def models(actor: Actor = Depends(authenticate)):
    from services.ai.ollama import Ollama
    from services.analysis.process import Unavailable

    client = Ollama()
    try:
        return {"status": "available", "selected": s.ollama_model, "models": client.models()}
    except Unavailable as exc:
        return {"status": "unavailable", "reason": str(exc), "models": []}
    finally:
        client.close()


@api.post("/reports", status_code=202)
def report_create(body: ReportRequest, actor: Actor = Depends(analyst), db: Session = Depends(get_db)):
    own_sample(db, body.sample_id, actor)
    rate_limit(db, "report:" + actor.workspace_id, 10)
    run = own_run(db, body.analysis_id, actor) if body.analysis_id else latest(db, body.sample_id)
    if not run or run.sample_id != body.sample_id:
        raise HTTPException(422, "Analysis does not belong to sample")
    if run.status in {"queued", "running"}:
        raise HTTPException(409, "Wait for analysis to finish or cancel it")
    r = Report(
        sample_id=body.sample_id,
        analysis_id=run.id,
        data={"sections": body.sections, "language": body.language},
    )
    db.add(r)
    db.commit()
    tasks.generate_report.delay(r.id)
    return row_dict(r)


@api.get("/samples/{sample_id}/reports")
def report_list(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    own_sample(db, sample_id, actor)
    # Poll metadata without loading every report's full evidence snapshot.
    query = (
        select(
            Report.id,
            Report.sample_id,
            Report.analysis_id,
            Report.status,
            Report.diagnostic,
            Report.created_at,
        )
        .where(Report.sample_id == sample_id)
        .order_by(Report.created_at.desc())
    )
    return [dict(row) for row in db.execute(query).mappings()]


@api.get("/reports/{report_id}")
def report_get(report_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(404, "Report not found")
    own_sample(db, r.sample_id, actor)
    return row_dict(r)


@api.get("/reports/{report_id}/download")
def report_download(
    report_id: str,
    format: str = Query("pdf", pattern="^(pdf|json|html)$"),
    actor: Actor = Depends(authenticate),
    db: Session = Depends(get_db),
):
    r = report_get(report_id, actor, db)
    if r["status"] != "completed":
        raise HTTPException(409, "Report not ready")
    return FileResponse(
        s.report_root / report_id / f"report.{format}",
        filename=f"aegis-{report_id}.{format}",
        media_type={"pdf": "application/pdf", "json": "application/json", "html": "text/html"}[format],
    )


@api.post("/samples/{sample_id}/sandbox/submit", status_code=202)
def submit_sandbox(
    sample_id: str, body: Consent, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    from services.analysis.process import Unavailable
    from services.sandbox.local import LocalSandbox

    sample = own_sample(db, sample_id, actor)
    require_file(sample)
    from services.analysis.android import is_apk
    from services.analysis.storage import object_path

    if not is_apk(object_path(sample.object_key)):
        raise HTTPException(422, "Dynamic analysis supports Android APKs only")
    if not body.consent:
        raise HTTPException(422, "Explicit sandbox submission consent required")
    try:
        client = LocalSandbox()
        try:
            client.health()
        finally:
            client.close()
    except (Unavailable, httpx.HTTPError):
        logging.getLogger(__name__).exception("Sandbox unavailable")
        raise HTTPException(503, "Android sandbox unavailable") from None
    rate_limit(db, "sandbox:" + actor.workspace_id, 2)
    run = latest(db, sample_id)
    r = SandboxTask(sample_id=sample_id, data={"analysis_id": run.id if run else None})
    db.add(r)
    db.flush()
    audit(db, actor, "sandbox.submit", r.id)
    db.commit()
    tasks.sandbox.delay(r.id)
    return row_dict(r)


@api.get("/samples/{sample_id}/sandbox/tasks")
def sandbox_tasks(sample_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    own_sample(db, sample_id, actor)
    # Newest first: the result view shows the first task, and a re-uploaded sample keeps older runs.
    return [
        row_dict(r)
        for r in db.scalars(
            select(SandboxTask)
            .where(SandboxTask.sample_id == sample_id)
            .order_by(SandboxTask.created_at.desc())
        )
    ]


@api.get("/sandbox/tasks/{task_id}")
def sandbox_task(task_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    r = db.get(SandboxTask, task_id)
    if not r:
        raise HTTPException(404, "Sandbox task not found")
    own_sample(db, r.sample_id, actor)
    return row_dict(r)


@api.get("/indicators")
def indicators(
    q: str = "",
    type: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    useful: bool = False,
    ai_only: bool = False,
    actor: Actor = Depends(authenticate),
    db: Session = Depends(get_db),
):
    query = select(Indicator).join(Sample).where(Sample.workspace_id == actor.workspace_id)
    if type:
        query = query.where(Indicator.type == type)
    if q:
        query = query.where(Indicator.value.contains(q, autoescape=True))
    if useful:
        # Addresses worth acting on, one row per value: platform/library hosts, file names,
        # object identifiers and code templates are left out (services/analysis/intel.py).
        from services.analysis.intel import useful_indicator

        grouped: dict = {}
        names: dict = {}
        per_sample_domains: dict = {}
        for r in db.scalars(query.order_by(Indicator.created_at.desc()).limit(20000)):
            if not useful_indicator(r.type, r.value):
                continue
            if r.type == "domain":
                per_sample_domains[r.sample_id] = per_sample_domains.get(r.sample_id, 0) + 1
            key = (r.type, r.value)
            if key not in grouped:
                grouped[key] = {**row_dict(r), "samples": 0}
            grouped[key]["samples"] += 1
            names.setdefault(r.sample_id, None)
        # Hundreds of bare domains from one app are an embedded list (public-suffix data, site
        # lists), not servers it uses; URLs and IP addresses from that app stay visible.
        bulk = {sample for sample, count in per_sample_domains.items() if count > 150}
        rows = [row for row in grouped.values() if not (row["type"] == "domain" and row["sample_id"] in bulk)]
        # Roles the local AI gave in automatic reviews (services/ai/intel_review.py).
        roles: dict = {}
        for result in db.scalars(
            select(Investigation.result)
            .join(Sample, Sample.id == Investigation.sample_id)
            .where(Sample.workspace_id == actor.workspace_id, Investigation.status == "completed")
            .order_by(Investigation.created_at.desc())
            .limit(500)
        ):
            for value, role in ((result or {}).get("intel_review") or {}).get("labels", {}).items():
                roles.setdefault(value, role)
        order = {"data_exfiltration": 0, "attacker_server": 1, "suspicious": 2}
        for row in rows:
            row["ai_role"] = roles.get(row["value"])
        rows = [row for row in rows if row["ai_role"] not in {"not_a_server"}]
        rows.sort(key=lambda row: order.get(row["ai_role"] or "", 9))
        if ai_only:
            rows = [row for row in rows if row["ai_role"] in {"data_exfiltration", "attacker_server"}]
        for sample_id, filename in db.execute(
            select(Sample.id, Sample.filename).where(Sample.id.in_(list(names)))
        ):
            names[sample_id] = filename
        for row in rows:
            row["sample_name"] = names.get(row["sample_id"])
        return {"items": rows[offset : offset + limit], "total": len(rows)}
    return {
        "items": [
            row_dict(r)
            for r in db.scalars(query.order_by(Indicator.created_at.desc()).offset(offset).limit(limit))
        ],
        "total": db.scalar(select(func.count()).select_from(query.subquery())),
    }


@api.get("/indicators/export")
def export_indicators(actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["type", "value", "provenance", "sample_id"])
    for r in db.scalars(
        select(Indicator).join(Sample).where(Sample.workspace_id == actor.workspace_id).limit(10000)
    ):
        value = "'" + r.value if r.value.startswith(("=", "+", "-", "@", "\t", "\r")) else r.value
        writer.writerow([r.type, value, r.provenance, r.sample_id])
    return Response(
        output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=indicators.csv"},
    )


@api.get("/settings/connectors")
def connector_readiness(actor: Actor = Depends(authenticate), db: Session = Depends(get_db)):
    workspace = db.get(Workspace, actor.workspace_id)
    reputation = []
    if s.offline_mode:
        reputation.append(
            "External connections are disabled. The operator must set OFFLINE_MODE=false and restart the services."
        )
    if not workspace or not workspace.external_lookups:
        reputation.append(
            "Workspace hash lookups are disabled. An administrator can enable them in Settings → Workspace policy."
        )
    sandbox = []
    from services.sandbox.local import LocalSandbox

    client = None
    try:
        client = LocalSandbox()
        health = client.health()
        if not health.get("available"):
            sandbox.append("Android VM broker is not ready")
    except Exception:
        sandbox.append("Android VM broker is unavailable; check the sandbox service and KVM readiness.")
    finally:
        if client:
            client.close()
    return {
        "reputation": {
            "available": not reputation,
            "blockers": reputation,
            "providers": {
                "CIRCL known-file lookup": True,
                "MalwareBazaar recent feed": True,
                "VirusTotal": bool(s.vt_api_key),
                "MalwareBazaar API": bool(s.malwarebazaar_api_key),
            },
        },
        "sandbox": {"available": not sandbox, "blockers": sandbox, "automatic": s.automatic_android_sandbox},
    }


@api.get("/system/capabilities")
@api.get("/settings/providers")
def capabilities(actor: Actor = Depends(authenticate)):
    from services.analysis.antivirus import database_status
    from services.analysis.learned import status as learned_status
    from services.threat_intel.local_catalog import lookup

    try:
        rules = yara_manifest()
    except (ValueError, OSError) as exc:
        rules = {"error": str(exc)}
    return {
        "antivirus": {
            **database_status(),
            "setup": "docs/ANTIVIRUS.md",
        },
        "yara_rules": rules,
        "android_reputation": lookup(""),
        "android_classifier": learned_status(),
        "app_name": s.app_name,
        "offline_mode": s.offline_mode,
        "max_upload_bytes": s.max_upload_bytes,
        "engines": {
            name: {"installed": version(package) != "unavailable", "version": version(package)}
            for name, package in {
                "yara-x": "yara-x",
                "android": "androguard",
                "behavior": "quark-engine",
                "protection": "apkid",
                "dex_flow": "dextrace",
                "learned_classifier": "lightgbm",
            }.items()
        },
        "ollama": {"model": s.ollama_model, "setup": "docs/OLLAMA.md"},
        "android_sandbox": {
            "automatic": s.automatic_android_sandbox,
            "configured": bool(s.local_sandbox_url and s.local_sandbox_token),
            "setup": "docs/ANDROID_SANDBOX.md",
            "guest": "Android API 28 and 36 / x86_64",
            "network": "none",
        },
        "providers": {
            "circl": True,
            "malwarebazaar_feed": True,
            "virustotal": bool(s.vt_api_key),
            "malwarebazaar": bool(s.malwarebazaar_api_key),
        },
        "formats": {
            "APK": [
                "metadata",
                "antivirus",
                "android",
                "strings",
                "indicators",
                "yara",
                "heuristics",
                "score",
            ],
        },
    }


@api.get("/admin/audit-events")
def audit_events(offset: int = Query(0, ge=0), actor: Actor = Depends(admin), db: Session = Depends(get_db)):
    return [
        row_dict(r)
        for r in db.scalars(
            select(Audit)
            .where(Audit.workspace_id == actor.workspace_id)
            .order_by(Audit.created_at.desc())
            .offset(offset)
            .limit(100)
        )
    ]


@api.get("/admin/diagnostics")
def diagnostics(actor: Actor = Depends(admin), db: Session = Depends(get_db)):
    import redis

    client = redis.Redis.from_url(s.redis_url, socket_timeout=2)
    queues: dict = {}
    try:
        queues = {q: client.llen(q) for q in ["static", "ai", "reports", "enrichment", "sandbox"]}
    except redis.RedisError:
        queues = {"status": "unavailable"}
    return {
        "queues": queues,
        "disk_free_bytes": shutil.disk_usage(s.storage_root.parent).free,
        "capabilities": capabilities(actor),
        "limits": {"max_pending_jobs": s.max_pending_jobs, "upload_bytes": s.max_upload_bytes},
    }


# Consistent compatibility endpoints for typed evidence categories.
def evidence_endpoint(kind):
    def endpoint(
        sample_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
        q: str = "",
        actor: Actor = Depends(authenticate),
        db: Session = Depends(get_db),
    ):
        return evidence_list(sample_id, kind, q, offset, limit, actor, db)

    return endpoint


for route, kind in {
    "metadata": "metadata",
    "strings": "string",
    "indicators": "indicator",
    "rules": "yara",
    "behavior": "heuristics",
}.items():
    api.add_api_route("/samples/{sample_id}/" + route, evidence_endpoint(kind), methods=["GET"])


@api.get("/ai/investigations/{investigation_id}/events")
async def ai_events(
    investigation_id: str, actor: Actor = Depends(authenticate), db: Session = Depends(get_db)
):
    get_investigation(investigation_id, actor, db)

    async def stream():
        previous = ""
        for sequence in range(900):
            with SessionLocal() as session:
                data = json.dumps(
                    jsonable_encoder(get_investigation(investigation_id, actor, session)), sort_keys=True
                )
            if data != previous:
                yield f"id: {sequence}\ndata: {data}\n\n"
                previous = data
            else:
                yield ": heartbeat\n\n"
            if json.loads(data)["status"] in {"completed", "failed", "cancelled"}:
                break
            await asyncio.sleep(0.7)

    return StreamingResponse(stream(), media_type="text/event-stream")


@api.post("/intelligence/hash/{value}/refresh")
def unknown_hash_refresh(
    value: str, body: Consent, actor: Actor = Depends(analyst), db: Session = Depends(get_db)
):
    from services.threat_intel.providers import enabled_providers, query

    w = db.get(Workspace, actor.workspace_id)
    if not body.consent or not w or not w.external_lookups or s.offline_mode:
        raise HTTPException(
            403, "External hash lookup requires consent, workspace policy, and OFFLINE_MODE=false"
        )
    try:
        value = normalize_hash(value)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    rate_limit(db, "intel:" + actor.workspace_id, 4)
    audit(db, actor, "intelligence.hash_lookup", value)
    db.commit()
    return {
        "hash": value,
        "results": [query(provider, value) for provider in enabled_providers()],
    }


@api.get("/admin/metrics")
def metrics(actor: Actor = Depends(admin), db: Session = Depends(get_db)):
    counts = db.execute(
        select(Stage.status, func.count())
        .join(Analysis)
        .join(Sample)
        .where(Sample.workspace_id == actor.workspace_id)
        .group_by(Stage.status)
    )
    return Response(
        "\n".join(f'aegis_stage_count{{status="{status}"}} {count}' for status, count in counts) + "\n",
        media_type="text/plain",
    )


app.include_router(api)
