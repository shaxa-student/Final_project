"""Real PostgreSQL migration, duplicate-upload concurrency and backup/restore checks."""

import concurrent.futures
import json
import os
import secrets
import subprocess
import time
from pathlib import Path

import httpx
import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

from apps.api.aegis.config import settings

root = Path(__file__).resolve().parents[1]
url = make_url(settings().database_url)
credentials = json.loads((root / "var/smoke-credentials.json").read_text())
for _ in range(30):
    try:
        if httpx.get("http://127.0.0.1:8000/api/v1/health/ready", timeout=2).status_code == 200:
            break
    except httpx.HTTPError:
        pass
    time.sleep(1)

with httpx.Client(base_url="http://127.0.0.1:8000/api/v1") as client:
    r = client.post("/auth/login", json=credentials)
    r.raise_for_status()
    csrf = r.json()["csrf"]
    cookies = dict(client.cookies)

    def upload(_):
        r = httpx.post(
            "http://127.0.0.1:8000/api/v1/samples/upload",
            cookies=cookies,
            headers={"X-CSRF-Token": csrf, "X-Filename": "concurrent.exe"},
            content=(root / "var/apk-validation/controls/hello-world.apk").read_bytes(),
            timeout=30,
        )
        r.raise_for_status()
        return r.json()["sample"]["id"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(upload, range(4)))
    assert len(set(ids)) == 1
    print("PASS PostgreSQL concurrent same-workspace upload deduplication", flush=True)
name = "aegis_restore_" + secrets.token_hex(4)
kwargs = {
    "host": url.host,
    "port": url.port,
    "user": url.username,
    "password": url.password,
    "dbname": url.database,
}
with psycopg.connect(**kwargs, autocommit=True) as conn:
    conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
try:
    env = {**os.environ, "PGPASSWORD": url.password or ""}
    args = ["-h", url.host, "-p", str(url.port), "-U", url.username]
    dump = root / "var/restore-check.dump"
    subprocess.run(["pg_dump", *args, "-d", url.database, "-Fc", "-f", str(dump)], env=env, check=True)
    subprocess.run(["pg_restore", *args, "-d", name, str(dump)], env=env, check=True)
    with psycopg.connect(**{**kwargs, "dbname": name}) as restored, psycopg.connect(**kwargs) as original:
        for table in ["samples", "analyses", "evidence", "reports"]:
            query = sql.SQL("select count(*) from {}").format(sql.Identifier(table))
            assert restored.execute(query).fetchone() == original.execute(query).fetchone(), table
    print("PASS PostgreSQL dump/restore table counts", flush=True)
finally:
    with psycopg.connect(**kwargs, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
