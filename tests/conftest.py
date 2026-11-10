import os
import tempfile
from pathlib import Path

import pytest

# Deterministic core suite uses a fresh SQLite database; live smoke uses PostgreSQL/Redis.
TEST_ROOT = Path(tempfile.mkdtemp(prefix="aegis-tests-"))
os.environ["DATABASE_URL"] = "sqlite:///" + str(TEST_ROOT / "test.db")
os.environ["STORAGE_ROOT"] = str(TEST_ROOT / "quarantine")
os.environ["REPORT_ROOT"] = str(TEST_ROOT / "reports")
os.environ["EAGER_TASKS"] = "true"
os.environ["OFFLINE_MODE"] = "true"
os.environ["LOCAL_SANDBOX_URL"] = ""
os.environ["LOCAL_SANDBOX_TOKEN"] = ""
os.environ["AUTOMATIC_ANDROID_SANDBOX"] = "false"
os.environ["ANDROID_DEEP_ENABLED"] = "false"
os.environ["ANDROID_REPUTATION_DB"] = str(TEST_ROOT / "missing-catalog.sqlite")
from fastapi.testclient import TestClient

from apps.api.aegis.api import app
from apps.api.aegis.db import Base, engine


@pytest.fixture(autouse=True)
def database():
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture
def client(monkeypatch):
    # Worker integration is exercised separately; avoid expensive engines in endpoint unit tests.
    from services.worker import tasks

    monkeypatch.setattr(tasks, "dispatch", lambda _: None)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def user(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "analyst@example.test", "password": "long-secure-test-password"},
    )
    assert r.status_code == 201, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf"]
    return r.json()


@pytest.fixture
def sample(client, user):
    r = client.post(
        "/api/v1/samples/upload",
        content=Path("fixtures/ingestion.apk").read_bytes(),
        headers={"X-Filename": "fixture.apk"},
    )
    assert r.status_code == 202, r.text
    return r.json()
