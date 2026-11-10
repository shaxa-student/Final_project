"""Offline exact-hash matching against a locally imported, Android-only public feed."""

import sqlite3
import time

from apps.api.aegis.config import settings


def lookup(sha256):
    path = settings().android_reputation_db
    base = {"provider": "MalwareBazaar Android catalog", "hash_disclosed": False, "match": False}
    if not path.is_file():
        return {
            **base,
            "status": "unavailable",
            "reason": "Local Android reputation catalog is not installed",
        }
    try:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            meta = dict(db.execute("SELECT name,value FROM metadata"))
            row = db.execute("SELECT first_seen,family FROM hashes WHERE sha256=?", (sha256,)).fetchone()
        age = max(0, (time.time() - float(meta["imported_at"])) / 3600)
        return {
            **base,
            "status": "matched" if row else "not_found",
            "match": bool(row),
            "sha256": sha256,
            "first_seen": row[0] if row else None,
            "family": row[1] if row else None,
            "source": meta["source"],
            "export_sha256": meta["export_sha256"],
            "catalog_age_hours": round(age, 2),
            "stale": age > 72,
            "meaning": "Exact hash listed as malware in the public provider catalog"
            if row
            else "Not listed in this catalog snapshot; this is not a clean verdict",
        }
    except (sqlite3.Error, KeyError, ValueError):
        return {**base, "status": "unavailable", "reason": "Local catalog validation/query failed"}
