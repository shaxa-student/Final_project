from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from apps.api.aegis.auth import authenticate


def test_expired_session_respects_database_timezone():
    expired = datetime.now(timezone(timedelta(hours=5))) - timedelta(minutes=1)
    db = SimpleNamespace(get=lambda *args: SimpleNamespace(expires_at=expired))
    request = Request({"type": "http", "method": "GET", "headers": [(b"cookie", b"aegis_session=fixture")]})
    with pytest.raises(HTTPException) as error:
        authenticate(request, db)
    assert error.value.status_code == 401
