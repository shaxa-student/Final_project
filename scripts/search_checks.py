"""Actual PostgreSQL indexed text search and long Unicode IOC insertion (rolled back)."""

import json
from pathlib import Path

import httpx
from sqlalchemy import select

from apps.api.aegis.db import SessionLocal
from apps.api.aegis.models import Evidence, Indicator

root = Path(__file__).resolve().parents[1]
sample = json.loads((root / "var/smoke-result.json").read_text())
with httpx.Client(base_url="http://127.0.0.1:8000/api/v1") as c:
    r = c.post("/auth/login", json=json.loads((root / "var/smoke-credentials.json").read_text()))
    r.raise_for_status()
    r = c.get(
        "/samples/" + sample["sample_id"] + "/evidence",
        params={"kind": "string", "q": "AEGIS_BENIGN_FIXTURE", "fulltext": "true"},
    )
    r.raise_for_status()
    assert r.json()["total"] > 0, r.text
with SessionLocal() as db:
    evidence = db.scalar(select(Evidence).where(Evidence.sample_id == sample["sample_id"]).limit(1))
    value = "https://example.test/" + "".join(chr(0x4E00 + ((i * 8191) % 20992)) for i in range(2000))
    indicator = Indicator(
        sample_id=sample["sample_id"],
        analysis_id=evidence.analysis_id,
        evidence_id=evidence.id,
        type="url",
        value=value,
        context={"fixture": True},
    )
    db.add(indicator)
    db.flush()
    assert db.scalar(select(Indicator.id).where(Indicator.value == value)) == indicator.id
    db.rollback()
print(
    "PASS actual PostgreSQL full-text evidence search and indexed 6KB Unicode IOC; test insertion rolled back"
)
