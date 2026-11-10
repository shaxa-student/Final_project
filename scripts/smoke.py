"""Live API -> PostgreSQL -> Redis -> Celery -> analyzers -> report smoke test."""

import io
import json
import os
import secrets
import time
from pathlib import Path

import httpx
from pypdf import PdfReader

root = Path(__file__).resolve().parents[1]
output_root = root / os.environ.get("SMOKE_OUTPUT_DIR", "var")
output_root.mkdir(parents=True, exist_ok=True)
with httpx.Client(
    base_url=os.environ.get("SMOKE_API_URL", "http://127.0.0.1:8000/api/v1"), timeout=180
) as client:
    credentials = {
        "email": "smoke-" + secrets.token_hex(4) + "@example.test",
        "password": secrets.token_urlsafe(24),
    }
    response = client.post("/auth/register", json=credentials)
    response.raise_for_status()
    client.headers["X-CSRF-Token"] = response.json()["csrf"]
    response = client.post(
        "/samples/upload",
        content=(root / "var/apk-validation/controls/hello-world.apk").read_bytes(),
        headers={"X-Filename": "hello-world.apk", "Content-Type": "application/octet-stream"},
    )
    response.raise_for_status()
    result = response.json()
    sample = result["sample"]
    client.patch("/samples/" + sample["id"], json={"tags": ["fixture"]}).raise_for_status()
    run_id = result["analysis_id"]
    print("UPLOADED", sample["id"], sample["sha256"], flush=True)
    for _ in range(480):
        run = client.get("/analyses/" + run_id).json()
        if run["status"] in {"completed", "partial", "failed", "cancelled"}:
            break
        time.sleep(2)
    else:
        raise AssertionError("Analysis timed out")
    print("STAGES", [(x["name"], x["status"], x["diagnostic"][:300]) for x in run["stages"]], flush=True)
    for stage in run["stages"]:
        assert stage["status"] == "completed", stage
    r = client.get("/intelligence/hash/" + sample["sha256"])
    assert r.json()["sample"]["id"] == sample["id"]
    report = client.post("/reports", json={"sample_id": sample["id"]})
    report.raise_for_status()
    report_id = report.json()["id"]
    for _ in range(120):
        state = client.get("/reports/" + report_id).json()
        if state["status"] in {"completed", "failed"}:
            break
        time.sleep(1)
    assert state["status"] == "completed", state
    pdf = client.get("/reports/" + report_id + "/download?format=pdf")
    pdf.raise_for_status()
    assert pdf.content.startswith(b"%PDF")
    pages = len(PdfReader(io.BytesIO(pdf.content)).pages)
    assert pages > 0
    output = {
        "sample_id": sample["id"],
        "analysis_id": run_id,
        "report_id": report_id,
        "pdf_pages": pages,
        "stages": [
            {k: stage[k] for k in ["name", "status", "tool_version", "diagnostic"]} for stage in run["stages"]
        ],
    }
    (output_root / "smoke-result.json").write_text(json.dumps(output, indent=2))
    # Local credentials only, never committed. Used by the browser and live AI tests.
    private = output_root / "smoke-credentials.json"
    private.write_text(json.dumps(credentials))
    private.chmod(0o600)
    (output_root / "example-report.pdf").write_bytes(pdf.content)
    print(
        "PASS live upload, database, queue, core static engines, local hash search, PDF",
        pages,
        "pages",
        flush=True,
    )
