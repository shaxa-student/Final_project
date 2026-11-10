"""Verify APK asset correlations through a deployed upload, worker, AI and report flow."""

import argparse
import io
import json
import time
from pathlib import Path

import httpx
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--compose", action="store_true")
args = parser.parse_args()
stack = "compose" if args.compose else "native"
port = 8001 if args.compose else 8000
credentials = json.loads(
    (
        ROOT / ("var/compose/smoke-credentials.json" if args.compose else "var/smoke-credentials.json")
    ).read_text()
)
with httpx.Client(base_url=f"http://127.0.0.1:{port}/api/v1", timeout=180) as client:
    login = client.post("/auth/login", json=credentials)
    login.raise_for_status()
    client.headers["X-CSRF-Token"] = login.json()["csrf"]
    response = client.post(
        "/samples/upload",
        content=(ROOT / "var/apk-validation/controls/embedded-script.apk").read_bytes(),
        headers={"X-Filename": "embedded-script-control.apk", "Content-Type": "application/octet-stream"},
    )
    response.raise_for_status()
    uploaded = response.json()
    sid = uploaded["sample"]["id"]
    print("Uploaded", stack, sid, flush=True)
    deadline = time.monotonic() + 600
    phase = None
    while time.monotonic() < deadline:
        brief = client.get(f"/samples/{sid}/briefing").json()
        if brief["progress"]["phase"] != phase:
            phase = brief["progress"]["phase"]
            print(phase, flush=True)
        report = brief.get("report")
        if report and report["status"] in {"completed", "failed"}:
            break
        time.sleep(2)
    assert report and report["status"] == "completed", brief
    assert brief["risk_score"] == 40, brief
    assert brief["android"]["security_score"] == 0, brief["android"]
    assert brief["ai"]["status"] == "completed", brief["ai"]
    records = client.get(f"/samples/{sid}/evidence?kind=heuristics").json()["items"]
    finding = next(f for f in records[0]["fact"]["findings"] if f["id"] == "script.download_execute")
    assert finding["origin"].startswith("assets/control.txt / base64@"), finding
    antivirus = client.get(f"/samples/{sid}/evidence?kind=antivirus").json()["items"][0]["fact"]
    assert antivirus["status"] == "no_detection", antivirus
    pdf = client.get(f"/reports/{report['id']}/download?format=pdf")
    pdf.raise_for_status()
    parsed = PdfReader(io.BytesIO(pdf.content))
    text = "\n".join(p.extract_text() for p in parsed.pages)
    assert "Script combines network retrieval and code execution" in text
    output = ROOT / "var/apk-validation" / stack / "embedded-script-report.pdf"
    output.write_bytes(pdf.content)
    result = {
        "passed": True,
        "sample_id": sid,
        "analysis_id": uploaded["analysis_id"],
        "malware_triage_score": brief["risk_score"],
        "security_review_priority": brief["android"]["security_score"],
        "independent_finding": finding,
        "ai_status": brief["ai"]["status"],
        "report_id": report["id"],
        "pdf_pages": len(parsed.pages),
        "scope": "Inert encoded-script fixture inside a derived APK; no installation or execution.",
    }
    (ROOT / f"docs/android-asset-{stack}-validation.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2), flush=True)
