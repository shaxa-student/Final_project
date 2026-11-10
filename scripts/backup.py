"""Consistent backup requires stopped writers. Does not include environment secrets."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.engine import make_url

from apps.api.aegis.config import settings

s = settings()
p = argparse.ArgumentParser()
p.add_argument("action", choices=["backup", "restore"])
p.add_argument("directory")
p.add_argument("--confirm", action="store_true")
args = p.parse_args()
folder = Path(args.directory).resolve()
url = make_url(s.database_url)
env = {**os.environ, "PGPASSWORD": url.password or ""}
connection = [
    "-h",
    url.host or "/tmp",
    "-p",
    str(url.port or 5432),
    "-U",
    url.username or "aegis",
    "-d",
    url.database or "aegis",
]
if args.action == "backup":
    folder.mkdir(parents=True, exist_ok=False)
    folder.chmod(0o700)
    subprocess.run(["pg_dump", *connection, "-Fc", "-f", str(folder / "database.dump")], env=env, check=True)
    for name, path in [("quarantine", s.storage_root), ("reports", s.report_root)]:
        with tarfile.open(folder / (name + ".tar.gz"), "w:gz") as tar:
            if path.exists():
                tar.add(path, arcname=name)
    (folder / "manifest.json").write_text(
        json.dumps(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "schema": "1",
                "sha256": {
                    name: hashlib.file_digest((folder / name).open("rb"), "sha256").hexdigest()
                    for name in ["database.dump", "quarantine.tar.gz", "reports.tar.gz"]
                },
                "note": "Environment secrets must be backed up separately",
            }
        )
    )
    print("Backup written to", folder)
else:
    if not args.confirm:
        raise SystemExit("Stop all writers and pass --confirm to overwrite the configured database/storage")
    manifest = json.loads((folder / "manifest.json").read_text())
    for name, expected in manifest["sha256"].items():
        if name not in {"database.dump", "quarantine.tar.gz", "reports.tar.gz"}:
            raise ValueError("Unexpected backup object")
        with (folder / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError("Backup checksum mismatch: " + name)
    subprocess.run(
        ["pg_restore", *connection, "--clean", "--if-exists", str(folder / "database.dump")],
        env=env,
        check=True,
    )
    for name, path in [("quarantine", s.storage_root), ("reports", s.report_root)]:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent, prefix="aegis-restore-") as temporary:
            with tarfile.open(folder / (name + ".tar.gz")) as tar:
                tar.extractall(temporary, filter="data")
            source = Path(temporary) / name
            if source.exists():
                shutil.copytree(source, path, dirs_exist_ok=True)
    print("Restore completed. Restart services and verify hashes.")
