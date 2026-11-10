import getpass

from sqlalchemy import select

from apps.api.aegis.auth import hasher
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import Membership, User, Workspace
from packages.shared_schemas.contracts import Credentials

body = Credentials(email=input("Admin email: "), password=getpass.getpass("Password (12+ characters): "))
with session_scope() as db:
    if db.scalar(select(User).where(User.email == body.email)):
        raise SystemExit("Account already exists")
    user = User(email=body.email, password_hash=hasher.hash(body.password))
    db.add(user)
    db.flush()
    w = Workspace(name="Analysis team")
    db.add(w)
    db.flush()
    db.add(Membership(user_id=user.id, workspace_id=w.id, role="admin"))
print("Admin account and workspace created. Sign in at http://localhost:3000")
