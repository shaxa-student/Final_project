"""Import only APK hash metadata from the public full export; never download sample bytes."""

import csv
import hashlib
import io
import os
import re
import sqlite3
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

from apps.api.aegis.config import settings

SOURCE = "https://bazaar.abuse.ch/export/csv/full/"


def main():
    target = settings().android_reputation_db
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-public-feed-") as folder:
        archive = Path(folder) / "metadata.zip"
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(SOURCE, timeout=120) as response, archive.open("wb") as output:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > 300 * 1024 * 1024:
                    raise ValueError("Public feed download budget exceeded")
                output.write(chunk)
                digest.update(chunk)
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
                    ("source", SOURCE),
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
