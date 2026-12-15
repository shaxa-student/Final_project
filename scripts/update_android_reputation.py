"""Import only APK hash metadata from the public full export; never download sample bytes."""

import csv
import hashlib
import io
import os
import re
import shutil
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path

import httpx

from apps.api.aegis.config import settings

# Since 21 Oct 2026 abuse.ch serves exports only with an Auth-Key in the URL (MALWAREBAZAAR_API_KEY).
SOURCE = "https://mb-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
PUBLIC_SOURCE = SOURCE.format(key="<auth-key>")  # what is stored and printed; the key never is

RECENT = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"


def apk_rows(lines):
    """(sha256, first_seen, family) for the APK rows of a MalwareBazaar CSV export."""
    for row in csv.reader((line for line in lines if not line.startswith("#")), skipinitialspace=True):
        if len(row) < 9 or row[6].strip().lower() != "apk":
            continue
        value = row[1].strip().lower()
        if not re.fullmatch("[a-f0-9]{64}", value):
            raise ValueError("Malformed APK hash in feed")
        yield value, row[0], None if row[8] == "n/a" else row[8]


def merge_recent(key, target):
    """Fallback when the full export cannot be downloaded: keep the current catalog and add the
    last 48 hours of APK hashes (the recent export). Run daily, this keeps the catalog current."""
    if not target.is_file():
        raise SystemExit("No catalog to update and the full export is unavailable; try again later")
    try:
        response = httpx.get(RECENT.format(key=key), timeout=httpx.Timeout(120, connect=30))
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise SystemExit(
            "Recent export failed: " + type(exc).__name__ + ": " + str(exc).replace(key, "<auth-key>")
        ) from None
    text = response.text
    temporary = target.with_name(target.name + ".new")
    temporary.unlink(missing_ok=True)
    shutil.copyfile(target, temporary)
    with sqlite3.connect(temporary) as db:
        before = db.execute("SELECT count(*) FROM hashes").fetchone()[0]
        db.executemany("INSERT OR IGNORE INTO hashes VALUES(?,?,?)", apk_rows(text.splitlines()))
        added = db.execute("SELECT count(*) FROM hashes").fetchone()[0] - before
        db.executemany(
            "INSERT OR REPLACE INTO metadata VALUES(?,?)",
            [
                ("source", RECENT.format(key="<auth-key>")),
                ("export_sha256", hashlib.sha256(response.content).hexdigest()),
                ("imported_at", str(time.time())),
                ("mode", "incremental"),
            ],
        )
        db.commit()
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    temporary.chmod(0o644)
    os.replace(temporary, target)
    print("Added", added, "new Android hash records from the last 48 hours", flush=True)


def main():
    target = settings().android_reputation_db
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-public-feed-") as folder:
        archive = Path(folder) / "metadata.zip"
        digest = hashlib.sha256()
        size = 0
        key = settings().malwarebazaar_api_key
        if not key:
            raise SystemExit("MALWAREBAZAAR_API_KEY is not configured (free key: https://auth.abuse.ch/)")
        for attempt in range(1, 4):  # the export is large; retry interrupted downloads
            size, digest = 0, hashlib.sha256()
            try:
                with (
                    httpx.stream(
                        "GET", SOURCE.format(key=key), timeout=httpx.Timeout(300, connect=30)
                    ) as response,
                    archive.open("wb") as output,
                ):
                    response.raise_for_status()
                    for chunk in response.iter_bytes(1024 * 1024):
                        size += len(chunk)
                        if size > 300 * 1024 * 1024:
                            raise ValueError("Public feed download budget exceeded")
                        output.write(chunk)
                        digest.update(chunk)
                break
            except httpx.HTTPError as exc:  # errors carry the URL, which contains the key
                reason = type(exc).__name__ + ": " + str(exc).replace(key, "<auth-key>")
                if attempt == 3:
                    print(
                        "Full export unavailable (" + reason + "); adding the last 48 hours instead.",
                        flush=True,
                    )
                    return merge_recent(key, target)
                print("Download interrupted, retrying:", reason, flush=True)
                time.sleep(10 * attempt)
        temporary = target.with_name(target.name + ".new")
        temporary.unlink(missing_ok=True)
        with sqlite3.connect(temporary) as db, zipfile.ZipFile(archive) as z:
            members = [m for m in z.infolist() if m.filename.endswith(".csv")]
            if len(members) != 1 or members[0].file_size > 5 * 1024**3:
                raise ValueError("Unexpected public metadata archive")
            db.execute(
                "CREATE TABLE hashes(sha256 TEXT PRIMARY KEY,first_seen TEXT,family TEXT) WITHOUT ROWID"
            )
            db.execute("CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT)")
            count = 0
            with io.TextIOWrapper(z.open(members[0]), encoding="utf-8", errors="replace") as stream:
                rows = csv.reader(
                    (line for line in stream if not line.startswith("#")), skipinitialspace=True
                )
                for row in rows:
                    if len(row) < 9 or row[6].strip().lower() != "apk":
                        continue
                    value = row[1].strip().lower()
                    if not re.fullmatch("[a-f0-9]{64}", value):
                        raise ValueError("Malformed APK hash in feed")
                    db.execute(
                        "INSERT OR IGNORE INTO hashes VALUES(?,?,?)",
                        (value, row[0], None if row[8] == "n/a" else row[8]),
                    )
                    count += 1
            if count < 1:
                raise ValueError("Public feed contained no Android records")
            db.executemany(
                "INSERT INTO metadata VALUES(?,?)",
                [
                    ("source", PUBLIC_SOURCE),
                    ("export_sha256", digest.hexdigest()),
                    ("imported_at", str(time.time())),
                    ("schema", "android-catalog-1"),
                ],
            )
            db.commit()
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        temporary.chmod(0o644)
        os.replace(temporary, target)
        print(
            "Imported", count, "Android hash records; metadata export SHA256", digest.hexdigest(), flush=True
        )


if __name__ == "__main__":
    main()
