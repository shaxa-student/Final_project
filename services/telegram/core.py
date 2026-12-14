"""Telegram bot logic, separate from the Telegram connection (services/telegram/bot.py).

The bot is a second door into the same system as the website: files go through the same
check (services/analysis/storage.store_file, services/analysis/submit.register_upload), the
same queue, sandbox and AI, and the answer is the same plain explanation and PDF report.

Protection against abuse (no captcha: every Telegram account needs a phone number, and the
user ID Telegram sends cannot be forged):
    1. per user: one file being checked at a time, `telegram_daily_limit` new files per 24 h
    2. all users together: at most `telegram_queue_limit` files being checked
    3. a file that was already checked is answered at once from its stored result (free)
    4. at most `telegram_max_file_mb` (Telegram's own limit for bots)
    5. automatic temporary blocks, longer for each repeat within 30 days (BLOCKS):
       message flood, repeated non-APK files, and repeatedly sending files after being told
       to wait. No administrator is needed; `telegram_admin_ids` may /ban and /unban by hand
"""

import hashlib
import html
from datetime import timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select

from apps.api.aegis.config import settings
from apps.api.aegis.models import (
    Analysis,
    Evidence,
    Investigation,
    Report,
    Sample,
    SandboxTask,
    Stage,
    TelegramEvent,
    TelegramRequest,
    TelegramUser,
    User,
    Workspace,
    now,
)
from services.reports.i18n import Translator

WORKSPACE = "Telegram bot"
EXTENSIONS = (".apk", ".apks", ".apkm", ".xapk")
ACTIVE = {"queued", "submitted", "running"}
FLOOD_MESSAGES, FLOOD_WINDOW = 20, timedelta(minutes=1)
BAD_FILES, BAD_WINDOW = 5, timedelta(hours=24)
REFUSED_FILES, REFUSED_WINDOW = 10, timedelta(hours=1)  # files sent after "please wait"
# Block lengths: first, second, third, fourth and later offence within REPEAT_WINDOW.
BLOCKS = [timedelta(hours=1), timedelta(hours=6), timedelta(hours=24), timedelta(days=7)]
REPEAT_WINDOW = timedelta(days=30)
BLOCK_TEXT = {1: "1 hour", 6: "6 hours", 24: "24 hours", 168: "7 days"}
# A check normally takes 5-10 minutes; after this the answer uses whatever is finished.
ANSWER_AFTER = timedelta(minutes=45)
GIVE_UP_AFTER = timedelta(hours=3)
VERDICT_MARK = {"quarantine": "🛑", "review": "⚠️", "inconclusive": "❔", "no_detection": "✅"}


def aware(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


def language(code):
    code = (code or "").lower()
    return "uz" if code.startswith("uz") else "ru" if code.startswith("ru") else "en"


def admins():
    return {int(x) for x in settings().telegram_admin_ids.replace(" ", "").split(",") if x.isdigit()}


# --- accounts -------------------------------------------------------------------------------


def workspace(db):
    row = db.scalar(select(Workspace).where(Workspace.name == WORKSPACE).limit(1))
    if row is None:
        row = Workspace(name=WORKSPACE)
        db.add(row)
        db.flush()
    return row


def account(db, telegram_id, language_code=None):
    """The bot's record of a Telegram user, created on first contact.

    Its website user is inactive with an unusable password: it exists only so uploads have a
    submitter, and can never sign in to the website."""
    row = db.get(TelegramUser, telegram_id)
    if row is None:
        user = User(email=f"telegram-{telegram_id}@telegram.invalid", password_hash="!telegram", active=False)
        db.add(user)
        db.flush()
        row = TelegramUser(telegram_id=telegram_id, user_id=user.id, language=language(language_code))
        db.add(row)
        db.flush()
    return row


# --- protection -----------------------------------------------------------------------------


def blocked(row, moment=None):
    moment = moment or now()
    return row.banned or (row.blocked_until is not None and aware(row.blocked_until) > moment)


def record(db, telegram_id, kind):
    db.add(TelegramEvent(telegram_id=telegram_id, kind=kind))
    db.flush()


def _recent(db, telegram_id, kind, window, moment):
    return db.scalar(
        select(func.count())
        .select_from(TelegramEvent)
        .where(
            TelegramEvent.telegram_id == telegram_id,
            TelegramEvent.kind == kind,
            TelegramEvent.created_at > moment - window,
        )
    )


def block(db, row, moment, first=0):
    """Start a temporary block, longer for each earlier block; returns its English length text."""
    earlier = _recent(db, row.telegram_id, "block", REPEAT_WINDOW, moment)
    length = BLOCKS[min(first + earlier, len(BLOCKS) - 1)]
    record(db, row.telegram_id, "block")
    row.blocked_until = moment + length
    return BLOCK_TEXT[int(length.total_seconds() // 3600)]


def note_message(db, row, moment=None):
    """Count a message; returns the block length text when this message started a block."""
    moment = moment or now()
    record(db, row.telegram_id, "message")
    if _recent(db, row.telegram_id, "message", FLOOD_WINDOW, moment) > FLOOD_MESSAGES:
        return block(db, row, moment)
    return None


def note_bad_file(db, row, moment=None):
    """Count a rejected (non-APK) file; the first block for this is already 24 hours."""
    moment = moment or now()
    record(db, row.telegram_id, "bad_file")
    if _recent(db, row.telegram_id, "bad_file", BAD_WINDOW, moment) >= BAD_FILES:
        return block(db, row, moment, first=2)
    return None


def note_refused(db, row, moment=None):
    """Count a file sent while told to wait (one at a time, daily limit)."""
    moment = moment or now()
    record(db, row.telegram_id, "refused")
    if _recent(db, row.telegram_id, "refused", REFUSED_WINDOW, moment) >= REFUSED_FILES:
        return block(db, row, moment)
    return None


def refusal(db, row, moment=None):
    """Why a new file cannot be checked now (an English key for the translation table), or None."""
    moment = moment or now()
    mine = (
        select(func.count())
        .select_from(TelegramRequest)
        .where(TelegramRequest.telegram_id == row.telegram_id, TelegramRequest.cached.is_(False))
    )
    if db.scalar(mine.where(TelegramRequest.status == "waiting")):
        return "Your previous file is still being checked. Please send the next one after you get its result."
    if db.scalar(mine.where(TelegramRequest.created_at > moment - timedelta(hours=24))) >= (
        settings().telegram_daily_limit
    ):
        return "You have reached today's limit of {n} new files. Please try again tomorrow. Files that were already checked are answered without limit."
    return None


def busy(db):
    """True when the whole system already has as many files in progress as allowed."""
    running = db.scalar(
        select(func.count()).select_from(Analysis).where(Analysis.status.in_(["queued", "running"]))
    )
    sandbox = db.scalar(select(func.count()).select_from(SandboxTask).where(SandboxTask.status.in_(ACTIVE)))
    return running + sandbox >= settings().telegram_queue_limit


def queue_position(db):
    return db.scalar(
        select(func.count())
        .select_from(TelegramRequest)
        .where(TelegramRequest.status == "waiting", TelegramRequest.cached.is_(False))
    )


# --- results --------------------------------------------------------------------------------


def sha256(path: Path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def latest_run(db, sample):
    return db.scalar(
        select(Analysis).where(Analysis.sample_id == sample.id).order_by(Analysis.created_at.desc()).limit(1)
    )


def state(db, sample, since=None, moment=None):
    """'pending', 'ready' or 'failed' for the newest check of a sample."""
    moment = moment or now()
    run = latest_run(db, sample)
    if run is None:
        return "pending"
    if run.status in {"queued", "running"}:
        return "failed" if since and aware(since) < moment - GIVE_UP_AFTER else "pending"
    if run.status == "cancelled" or not db.scalar(
        select(Stage.id).where(
            Stage.analysis_id == run.id, Stage.status == "completed", Stage.name == "score"
        )
    ):
        return "failed"
    if since and aware(since) < moment - ANSWER_AFTER:
        return "ready"  # answer with what is finished rather than waiting forever
    if db.scalar(
        select(SandboxTask.id).where(SandboxTask.sample_id == sample.id, SandboxTask.status.in_(ACTIVE))
    ):
        return "pending"
    config = settings()
    if config.automatic_ai:
        summaries = list(
            db.scalars(
                select(Investigation).where(
                    Investigation.sample_id == sample.id,
                    Investigation.result["analysis_id"].as_string() == run.id,
                )
            )
        )
        if not summaries or any(s.status in {"queued", "running"} for s in summaries):
            return "pending"
        # A completed VM run gets its own, final AI summary: wait for it.
        runtime = db.scalar(
            select(SandboxTask)
            .where(SandboxTask.sample_id == sample.id, SandboxTask.status == "completed")
            .order_by(SandboxTask.created_at.desc())
            .limit(1)
        )
        if runtime and not any((s.result or {}).get("runtime_task_id") == runtime.id for s in summaries):
            return "pending"
    if config.automatic_android_sandbox and config.local_sandbox_url and config.local_sandbox_token:
        if not db.scalar(select(SandboxTask.id).where(SandboxTask.sample_id == sample.id)):
            return "pending"  # the VM run is created right after the static check
    return "ready"


def ready_sample(db, digest):
    """A sample with this SHA-256 (from the website or the bot) whose check is finished."""
    for sample in db.scalars(
        select(Sample).where(Sample.sha256 == digest).order_by(Sample.created_at.desc())
    ):
        if state(db, sample) == "ready":
            return sample
    return None


def explanation(db, sample, run, briefing):
    """The stored plain explanation, or the same one built without the model."""
    stored = ((briefing.get("ai") or {}).get("result") or {}).get("explanation")
    if stored:
        return stored
    from services.ai.explain import explanation as explain
    from services.ai.explain import facts, reassurances
    from services.analysis.runtime_findings import assess_runtime

    evidence = {
        e.kind: e.fact
        for e in db.scalars(
            select(Evidence).where(
                Evidence.analysis_id == run.id, Evidence.kind.in_(["android", "heuristics", "antivirus"])
            )
        )
    }
    runtime = db.scalar(
        select(SandboxTask)
        .where(SandboxTask.sample_id == sample.id, SandboxTask.status == "completed")
        .order_by(SandboxTask.created_at.desc())
        .limit(1)
    )
    data = runtime.data if runtime else None
    scored = assess_runtime(data) if data else None
    gaps = [g["reason"] for g in (briefing.get("assurance") or {}).get("coverage_gaps", [])]
    candidates = facts(
        evidence.get("android"),
        evidence.get("heuristics"),
        evidence.get("antivirus"),
        data,
        briefing.get("intel"),
        sample.filename,
        scored,
    )
    calm = reassurances(evidence.get("android"), evidence.get("antivirus"), data, scored, gaps)
    return explain((briefing.get("assurance") or {}).get("decision"), candidates, calm=calm)


def _own_name(parts, filename):
    """The disguised-file reason quotes the file name: use the name this user sent."""
    return [{**p, "p": {**p["p"], "name": filename}} if "name" in p.get("p", {}) else p for p in parts]


def answer_text(db, sample, lang, filename):
    """The chat message: verdict, reasons, what it means, what to do."""
    from services.analysis.briefing import briefing as build

    run = latest_run(db, sample)
    b = build(db, sample, run)
    e = explanation(db, sample, run, b)
    t = Translator(lang)
    decision = (b.get("assurance") or {}).get("decision", "inconclusive")
    lines = [f"{VERDICT_MARK.get(decision, '❔')} <b>{html.escape(t.parts(e['headline']))}</b>", ""]
    lines.append(f"📄 <code>{html.escape(filename)}</code>")
    if e["reasons"]:
        lines += ["", f"<b>{html.escape(t.t(e.get('reasons_title') or 'Why'))}:</b>"]
        lines += [f"• {html.escape(t.parts(_own_name(r, filename)))}" for r in e["reasons"]]
    if e.get("meaning"):
        lines += ["", f"<i>{html.escape(t.parts(e['meaning']))}</i>"]
    lines += ["", f"<b>{html.escape(t.t('What to do'))}:</b>", html.escape(t.parts(e["advice"]))]
    if b.get("risk_score") is not None:
        lines += ["", html.escape(t.t("Risk score")) + f": <b>{b['risk_score']}/100</b>"]
    return "\n".join(lines)


def report_pdf(db_factory, sample_id, lang, filename):
    """Generate the PDF report for the bot user (same report as the website). Returns its path."""
    from packages.shared_schemas.contracts import ReportRequest
    from services.reports.render import generate

    with db_factory() as db:
        run = latest_run(db, db.get(Sample, sample_id))
        sections = [s for s in ReportRequest(sample_id=sample_id).sections if s != "notes"]
        report = Report(
            sample_id=sample_id,
            analysis_id=run.id,
            data={"sections": sections, "language": lang, "display_filename": filename},
        )
        db.add(report)
        db.flush()
        report_id = report.id
    generate(report_id)
    return settings().report_root / report_id / "report.pdf"
