"""Exercise Compose backup/restore in a unique disposable project; requires Docker privileges."""

import json
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
project = "aegis-restore-check-" + secrets.token_hex(6)
folder = ROOT / "var" / ("compose-backup-" + secrets.token_hex(6))
base = [
    "docker",
    "compose",
    "--env-file",
    str(ROOT / ".env"),
    "-f",
    str(ROOT / "infra/compose.yaml"),
    "-p",
    project,
]
# Use the already built release image in the disposable project, without publishing app ports.
image = (
    subprocess.check_output(
        [
            "docker",
            "compose",
            "--env-file",
            str(ROOT / ".env"),
            "-f",
            str(ROOT / "infra/compose.yaml"),
            "images",
            "-q",
            "api",
        ],
        text=True,
    )
    .strip()
    .splitlines()[0]
)
subprocess.run(["docker", "tag", image, project + "-api"], check=True)
subprocess.run([sys.executable, "-m", "scripts.compose_backup", "backup", str(folder)], check=True)
try:
    subprocess.run([*base, "up", "-d", "--wait", "db", "redis"], check=True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.compose_backup",
            "restore",
            str(folder),
            "--project",
            project,
            "--confirm",
            "--leave-stopped",
        ],
        check=True,
    )
    code = """import hashlib,json
from sqlalchemy import select
from apps.api.aegis.config import settings
from apps.api.aegis.db import SessionLocal
from apps.api.aegis.models import Sample,Report
s=settings();counts={'samples':0,'reports':0}
with SessionLocal() as db:
 for row in db.scalars(select(Sample).where(Sample.file_deleted_at.is_(None))):
  with (s.storage_root/row.object_key).open('rb') as stream: assert hashlib.file_digest(stream,'sha256').hexdigest()==row.sha256
  counts['samples']+=1
 for row in db.scalars(select(Report).where(Report.status=='completed')):
  for ext,digest in row.data['sha256'].items():
   with (s.report_root/row.id/('report.'+ext)).open('rb') as stream: assert hashlib.file_digest(stream,'sha256').hexdigest()==digest
  counts['reports']+=1
print(json.dumps(counts))"""
    result = subprocess.check_output(
        [*base, "run", "--rm", "--no-deps", "-T", "api", "python", "-c", code], text=True
    )
    counts = json.loads(result)
    assert counts["samples"] > 0 and counts["reports"] > 0, counts
    print("PASS Compose backup -> separate project restore -> every sample/report hash", counts, flush=True)
finally:
    # Only this randomly named verification project's resources are removed.
    subprocess.run([*base, "down", "-v"], check=True)
    subprocess.run(["docker", "image", "rm", project + "-api"], check=True)
