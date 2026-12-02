import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import Audit, Membership, RateLimit, SessionToken, User, now

hasher = PasswordHasher()
DUMMY_HASH = hasher.hash(secrets.token_hex(24))


@dataclass
class Actor:
    user: User
    workspace_id: str
    role: str
    session: SessionToken


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def rate_limit(db: Session, key: str, limit: int, period: int = 60):
    window = int(time.time()) // period
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as pg_insert

        statement = pg_insert(RateLimit)
    else:
        from sqlalchemy.dialects.sqlite import insert as sqlite_insert

        statement = sqlite_insert(RateLimit)  # type: ignore[assignment]
    stmt = (
        statement.values(key=key, window=window, count=1)
        .on_conflict_do_update(
            index_elements=["key"],
            set_={"window": window, "count": RateLimit.count + 1},
            where=RateLimit.window == window,
        )
        .returning(RateLimit.count)
    )
    count = db.execute(stmt).scalar_one_or_none()
    if count is None:
        row = db.get(RateLimit, key, with_for_update=True)
        assert row is not None
        row.window = window
        row.count = 1
        count = 1
    db.commit()
    if count > limit:
        raise HTTPException(429, "Rate limit exceeded", headers={"Retry-After": str(period)})


def authenticate(request: Request, db: Session = Depends(get_db)) -> Actor:
    raw = request.cookies.get(settings().session_cookie_name, "")
    token = db.get(SessionToken, digest(raw)) if raw else None
    expiry = None if not token else token.expires_at
    if expiry is not None and expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry is None or expiry < now():
        raise HTTPException(401, "Login required")
    assert token is not None
    user = db.get(User, token.user_id)
    member = db.get(Membership, (token.user_id, token.workspace_id))
    if not user or not user.active or not member:
        raise HTTPException(401, "Session is no longer authorized")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        if not secrets.compare_digest(request.headers.get("x-csrf-token", ""), token.csrf):
            raise HTTPException(403, "Invalid CSRF token")
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") not in allowed_origins():
            raise HTTPException(403, "Origin not allowed")
    return Actor(user, token.workspace_id, member.role, token)


def allowed_origins():
    """The configured web origin(s) (comma-separated). A loopback origin is accepted in both
    spellings, localhost and 127.0.0.1, because a browser treats them as different origins."""
    configured = {o.strip().rstrip("/") for o in settings().web_origin.split(",") if o.strip()}
    equivalent = set()
    for origin in configured:
        for a, b in (("://localhost", "://127.0.0.1"), ("://127.0.0.1", "://localhost")):
            if a + ":" in origin or origin.endswith(a):
                equivalent.add(origin.replace(a, b, 1))
    return configured | equivalent


def analyst(actor: Actor = Depends(authenticate)) -> Actor:
    if actor.role not in {"analyst", "admin"}:
        raise HTTPException(403, "Analyst role required")
    return actor


def admin(actor: Actor = Depends(authenticate)) -> Actor:
    if actor.role != "admin":
        raise HTTPException(403, "Workspace administrator required")
    return actor


def issue_session(db, user, workspace_id, response):
    raw = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    db.add(
        SessionToken(
            token_hash=digest(raw),
            user_id=user.id,
            workspace_id=workspace_id,
            csrf=csrf,
            expires_at=now() + timedelta(hours=settings().session_hours),
        )
    )
    db.commit()
    response.set_cookie(
        settings().session_cookie_name,
        raw,
        httponly=True,
        secure=settings().secure_cookies,
        samesite="strict",
        max_age=settings().session_hours * 3600,
        path="/",
    )
    return {"id": user.id, "email": user.email, "workspace_id": workspace_id, "csrf": csrf}


def verify_password(db, email, password):
    user = db.scalar(select(User).where(User.email == email))
    try:
        hasher.verify(user.password_hash if user else DUMMY_HASH, password)
    except VerificationError:
        raise HTTPException(401, "Invalid credentials") from None
    if not user or not user.active:
        raise HTTPException(401, "Invalid credentials")
    return user


def audit(db, actor, action, target=""):
    db.add(Audit(workspace_id=actor.workspace_id, user_id=actor.user.id, action=action, target=target))
