import importlib.metadata
import json
import os
import platform
import shutil
from pathlib import Path

import httpx
import psutil

from apps.api.aegis.config import settings
from services.sandbox.local import LocalSandbox

s = settings()
checks = {
    "os": platform.platform(),
    "python": platform.python_version(),
    "cpu": os.cpu_count(),
    "ram_gib": round(psutil.virtual_memory().total / 1024**3, 1),
    "disk_free_gib": round(shutil.disk_usage(".").free / 1024**3, 1),
    "kvm": Path("/dev/kvm").exists(),
    "docker": shutil.which("docker") is not None,
    "clamav_executable": shutil.which("clamscan") is not None,
    "clamav_databases": [
        p.name for p in [*s.clamav_database.glob("*.cvd"), *s.clamav_database.glob("*.cld")]
    ],
}
for package in [
    "fastapi",
    "sqlalchemy",
    "celery",
    "yara-x",
    "androguard",
    "quark-engine",
    "dextrace",
    "weasyprint",
]:
    try:
        checks[package] = importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        checks[package] = "MISSING: run uv sync"
for name, url in {
    "api": "http://127.0.0.1:8000/api/v1/health/ready",
    "compose_api": "http://127.0.0.1:8001/api/v1/health/ready",
    "compose_web": "http://127.0.0.1:3001",
    "web": "http://127.0.0.1:3000",
    "ollama": s.ollama_base_url + "/api/tags",
}.items():
    try:
        r = httpx.get(url, timeout=3)
        checks[name] = {
            "status": r.status_code,
            "data": r.json() if not name.endswith("web") else "HTML reachable",
        }
    except (httpx.HTTPError, ValueError):
        checks[name] = "UNAVAILABLE: start the service"

try:
    sandbox = LocalSandbox()
    checks["android_sandbox"] = sandbox.health()
    sandbox.close()
except Exception as exc:
    checks["android_sandbox"] = {"available": False, "reason": str(exc)[:200]}
print(json.dumps(checks, indent=2))
