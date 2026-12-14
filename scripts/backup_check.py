"""Verify a supplied backup in a disposable PostgreSQL DB and private temporary directories."""

import hashlib
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

from apps.api.aegis.config import settings

backup = Path(sys.argv[1]).resolve()
url = make_url(settings().database_url)
name = "aegis_backup_check_" + secrets.token_hex(5)
connection = dict(host=url.host, port=url.port, user=url.username, password=url.password, dbname=url.database)
with psycopg.connect(**connection, autocommit=True) as db:
    db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
try:
    with tempfile.TemporaryDirectory(prefix="aegis-backup-check-") as directory:
        quarantine = Path(directory) / "restored_samples"
        reports = Path(directory) / "restored_exports"
        env = {
            **os.environ,
            "DATABASE_URL": url.set(database=name).render_as_string(hide_password=False),
            "STORAGE_ROOT": str(quarantine),
            "REPORT_ROOT": str(reports),
        }
        subprocess.run(
            [sys.executable, "-m", "scripts.backup", "restore", str(backup), "--confirm"], env=env, check=True
        )
        with psycopg.connect(**{**connection, "dbname": name}) as db:
            for digest, key in db.execute(
                "SELECT sha256, object_key FROM samples WHERE file_deleted_at IS NULL"
            ):
                path = quarantine / key
                with path.open("rb") as stream:
                    assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
            for rid, data in db.execute("SELECT id, data FROM reports WHERE status = 'completed'"):
                for extension, digest in data["sha256"].items():
                    with (reports / rid / ("report." + extension)).open("rb") as stream:
                        assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
            counts = {
                table: db.execute(
                    sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))
                ).fetchone()[0]
                for table in ["samples", "evidence", "reports", "investigations"]
            }
        print(
            "PASS actual backup helper -> isolated PostgreSQL restore -> every sample/report checksum",
            counts,
            flush=True,
        )
finally:
    with psycopg.connect(**connection, autocommit=True) as db:
        db.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
