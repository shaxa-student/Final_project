from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def uid():
    return str(uuid4())


def now():
    return datetime.now(timezone.utc)


class Identity:
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class User(Identity, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Workspace(Identity, Base):
    __tablename__ = "workspaces"
    name: Mapped[str] = mapped_column(String(100))
    external_lookups: Mapped[bool] = mapped_column(Boolean, default=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90)


class Membership(Base):
    __tablename__ = "memberships"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    role: Mapped[str] = mapped_column(String(20), default="admin")


class SessionToken(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"))
    csrf: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Sample(Identity, Base):
    __tablename__ = "samples"
    __table_args__ = (
        UniqueConstraint("workspace_id", "sha256"),
        Index("ix_hashes", "workspace_id", "md5", "sha1"),
        Index("ix_samples_workspace_sha1", "workspace_id", "sha1"),
        Index(
            "ix_samples_filename_trgm",
            "filename",
            postgresql_using="gin",
            postgresql_ops={"filename": "gin_trgm_ops"},
        ).ddl_if(dialect="postgresql"),
    )
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    sha1: Mapped[str] = mapped_column(String(40), index=True)
    md5: Mapped[str] = mapped_column(String(32), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(BigInteger)
    mime: Mapped[str] = mapped_column(String(150))
    object_key: Mapped[str] = mapped_column(String(150))
    verdict: Mapped[str] = mapped_column(String(30), default="unknown")
    score: Mapped[int] = mapped_column(Integer, default=0)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    human_reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    # The APK itself is deleted once its check is finished (services/analysis/file_cleanup.py);
    # hashes, results and reports stay. Uploading the same file again restores it.
    file_deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Files uploaded before automatic deletion existed are kept (migration 0008).
    keep_file: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class Submission(Identity, Base):
    __tablename__ = "submissions"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    filename: Mapped[str] = mapped_column(String(255))


class Analysis(Identity, Base):
    __tablename__ = "analyses"
    language: Mapped[str] = mapped_column(String(2), default="en", server_default="en")
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    cancelled: Mapped[bool] = mapped_column(Boolean, default=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[str] = mapped_column(String(100), default="droidlens-0.1")


class Stage(Identity, Base):
    __tablename__ = "stages"
    __table_args__ = (UniqueConstraint("analysis_id", "name"),)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    name: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    diagnostic: Mapped[str] = mapped_column(Text, default="")
    tool_version: Mapped[str] = mapped_column(String(120), default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    output: Mapped[dict] = mapped_column(JSON, default=dict)


class Evidence(Identity, Base):
    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_run_kind", "analysis_id", "kind"),
        Index(
            "ix_evidence_fulltext",
            text("to_tsvector('simple'::regconfig, fact::text)"),
            postgresql_using="gin",
        ).ddl_if(dialect="postgresql"),
    )
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    source_tool: Mapped[str] = mapped_column(String(60))
    tool_version: Mapped[str] = mapped_column(String(120))
    location: Mapped[dict] = mapped_column(JSON, default=dict)
    fact: Mapped[dict] = mapped_column(JSON)
    confidence: Mapped[str] = mapped_column(String(20), default="observation")
    limitations: Mapped[list] = mapped_column(JSON, default=list)


class Indicator(Identity, Base):
    __tablename__ = "indicators"
    __table_args__ = (
        Index("ix_indicators_value", "value", postgresql_using="hash"),
        Index(
            "ix_indicators_value_trgm",
            "value",
            postgresql_using="gin",
            postgresql_ops={"value": "gin_trgm_ops"},
        ).ddl_if(dialect="postgresql"),
    )
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    type: Mapped[str] = mapped_column(String(30))
    value: Mapped[str] = mapped_column(Text)
    provenance: Mapped[str] = mapped_column(String(40), default="extracted_candidate")
    context: Mapped[dict] = mapped_column(JSON, default=dict)


class ArchivedFunction(Identity, Base):
    """Legacy table retained solely for historical data retention and foreign-key cleanup."""

    __tablename__ = "functions"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    address: Mapped[str] = mapped_column(String(40), index=True)
    name: Mapped[str] = mapped_column(String(255))
    score: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[dict] = mapped_column(JSON)


class Observation(Identity, Base):
    __tablename__ = "provider_observations"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    provider: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(30))
    data: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SandboxTask(Identity, Base):
    __tablename__ = "sandbox_tasks"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    remote_id: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(30), default="queued")
    diagnostic: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class Investigation(Identity, Base):
    __tablename__ = "investigations"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    compare_sample_id: Mapped[str | None] = mapped_column(ForeignKey("samples.id"), nullable=True)
    question: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(30), default="queued")
    cancelled: Mapped[bool] = mapped_column(Boolean, default=False)
    trace: Mapped[list] = mapped_column(JSON, default=list)
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class Note(Identity, Base):
    __tablename__ = "notes"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    text: Mapped[str] = mapped_column(Text)


class Report(Identity, Base):
    __tablename__ = "reports"
    sample_id: Mapped[str] = mapped_column(ForeignKey("samples.id"), index=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"))
    status: Mapped[str] = mapped_column(String(30), default="queued")
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    diagnostic: Mapped[str] = mapped_column(Text, default="")


class Audit(Identity, Base):
    __tablename__ = "audit_logs"
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(100), default="")


class RateLimit(Base):
    __tablename__ = "rate_limits"
    key: Mapped[str] = mapped_column(String(150), primary_key=True)
    window: Mapped[int] = mapped_column(Integer)
    count: Mapped[int] = mapped_column(Integer, default=0)


class TelegramUser(Base):
    """A Telegram account using the bot (services/telegram/bot.py); Telegram verifies the ID."""

    __tablename__ = "telegram_users"
    telegram_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    language: Mapped[str] = mapped_column(String(5), default="en")
    banned: Mapped[bool] = mapped_column(Boolean, default=False)
    blocked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class TelegramRequest(Identity, Base):
    """One file sent to the bot; answered in the chat when its check is ready."""

    __tablename__ = "telegram_requests"
    telegram_id: Mapped[int] = mapped_column(BigInteger, index=True)
    chat_id: Mapped[int] = mapped_column(BigInteger)
    sample_id: Mapped[str | None] = mapped_column(ForeignKey("samples.id"), nullable=True)
    filename: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(20), default="waiting", index=True)
    cached: Mapped[bool] = mapped_column(Boolean, default=False)
    answered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The live progress message that is edited while the file is checked.
    card_message_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class TelegramEvent(Identity, Base):
    """Messages and rejected files per Telegram user, for flood and abuse limits."""

    __tablename__ = "telegram_events"
    telegram_id: Mapped[int] = mapped_column(BigInteger, index=True)
    kind: Mapped[str] = mapped_column(String(20))
