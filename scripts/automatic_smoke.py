"""Upload a file to Compose, wait for automatic analysis/AI, verify the executive PDF."""

import argparse
import io
import json
import time
from pathlib import Path

import httpx
from pypdf import PdfReader

parser = argparse.ArgumentParser()
parser.add_argument("file", type=Path)
parser.add_argument("--name", required=True)
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--malware-research", action="store_true")
parser.add_argument("--api-url", default="http://127.0.0.1:8001/api/v1")
parser.add_argument("--credentials", type=Path, default=Path("var/compose/smoke-credentials.json"))
parser.add_argument("--preserve-tags", action="store_true")
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=True)
credentials = json.loads(args.credentials.read_text())
with httpx.Client(base_url=args.api_url, timeout=60) as client:
    login = client.post("/auth/login", json=credentials)
    login.raise_for_status()
    client.headers["X-CSRF-Token"] = login.json()["csrf"]
    upload = client.post("/samples/upload", content=args.file.read_bytes(), headers={"X-Filename": args.name})
    upload.raise_for_status()
    row = upload.json()
    sid = row["sample"]["id"]
    if not args.preserve_tags:
        client.patch(
            f"/samples/{sid}",
            json={
                "tags": ["malware-research", "static-only"]
                if args.malware_research
                else ["fixture", "automatic-test"]
            },
        ).raise_for_status()
    print("UPLOAD", sid, row["sample"]["sha256"], flush=True)
    # Only upload is required: there is deliberately no AI start/question request here.
    for tick in range(900):
        detail = client.get(f"/samples/{sid}").json()
        brief = client.get(f"/samples/{sid}/briefing").json()
        if tick % 15 == 0:
            print("PROGRESS", detail["analysis"]["status"], brief["ai"]["status"], flush=True)
        if brief["ai"]["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(2)
    (args.output / "assessment.json").write_text(
        json.dumps({"sample": row["sample"], "detail": detail, "briefing": brief}, indent=2)
    )
    assert brief["ai"]["status"] == "completed", brief["ai"]
    assert brief["ai"]["result"].get("claims"), brief["ai"]
    for claim in brief["ai"]["result"]["claims"]:
        for eid in claim["evidence_ids"]:
            evidence = client.get("/evidence/" + eid)
            evidence.raise_for_status()
    assert brief["risk_score"] is not None
    # The report is produced automatically after AI, without a report-generation request.
    for _ in range(120):
        fresh = client.get(f"/samples/{sid}/briefing").json()
        report = fresh.get("report")
        if report and report["status"] in {"completed", "failed"}:
            break
        time.sleep(1)
    assert report and report["status"] == "completed", report
    rid = report["id"]
    for fmt in ["pdf", "html", "json"]:
        download = client.get(f"/reports/{rid}/download?format={fmt}")
        download.raise_for_status()
        (args.output / ("report." + fmt)).write_bytes(download.content)
    pdf = PdfReader(io.BytesIO((args.output / "report.pdf").read_bytes()))
    text = "\n".join(page.extract_text() for page in pdf.pages)
    assert "Important findings" in text and "Automatic analyst summary" in text
    assert "Heuristic risk" in text and "Analysis coverage" in text
    result = {
        "sample_id": sid,
        "analysis_id": detail["analysis"]["id"],
        "report_id": rid,
        "risk_score": brief["risk_score"],
        "risk_level": brief["risk_level"],
        "ai_status": brief["ai"]["status"],
        "claims": brief["ai"]["result"]["claims"],
        "stages": [
            {"name": s["name"], "status": s["status"], "diagnostic": s["diagnostic"]}
            for s in detail["stages"]
        ],
        "pdf_pages": len(pdf.pages),
    }
    (args.output / "result.json").write_text(json.dumps(result, indent=2))
    print(
        "PASS automatic upload -> analysis -> local AI with citations -> designed PDF",
        json.dumps(result),
        flush=True,
    )
