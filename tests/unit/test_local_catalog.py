import sqlite3
import time
from types import SimpleNamespace

from services.analysis.extract import score
from services.threat_intel import local_catalog


def test_exact_catalog_match_is_separate_from_independent_detection(tmp_path, monkeypatch):
    path = tmp_path / "catalog.sqlite"
    sha = "a" * 64
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE hashes(sha256 TEXT PRIMARY KEY, first_seen TEXT, family TEXT)")
        db.execute("CREATE TABLE metadata(name TEXT PRIMARY KEY, value TEXT)")
        db.execute("INSERT INTO hashes VALUES(?,?,?)", (sha, "2026-01-01", "Fixture"))
        db.executemany(
            "INSERT INTO metadata VALUES(?,?)",
            [
                ("source", "https://bazaar.abuse.ch/export/csv/full/"),
                ("export_sha256", "b" * 64),
                ("imported_at", str(time.time() - 96 * 3600)),
            ],
        )
    monkeypatch.setattr(local_catalog, "settings", lambda: SimpleNamespace(android_reputation_db=path))
    match = local_catalog.lookup(sha)
    assert match["match"] and match["stale"] and not match["hash_disclosed"]
    scored = score({}, {}, reputation_result=match)
    assert scored["score"] == 85 and scored["heuristic_score"] == 0
    missing = local_catalog.lookup("' OR 1=1 --")
    assert not missing["match"] and "not a clean verdict" in missing["meaning"]


def test_absent_or_corrupt_catalog_never_returns_clean(tmp_path, monkeypatch):
    path = tmp_path / "catalog.sqlite"
    monkeypatch.setattr(local_catalog, "settings", lambda: SimpleNamespace(android_reputation_db=path))
    assert local_catalog.lookup("a" * 64)["status"] == "unavailable"
    path.write_bytes(b"not a database")
    assert local_catalog.lookup("a" * 64)["status"] == "unavailable"
