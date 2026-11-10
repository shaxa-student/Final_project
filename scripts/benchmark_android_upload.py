"""Time a fresh browser upload through static/runtime/AI/report completion."""

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from playwright.sync_api import sync_playwright
from pypdf import PdfReader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base", default="http://localhost:3000")
    parser.add_argument("--credentials", type=Path, default=Path("var/smoke-credentials.json"))
    parser.add_argument("--deadline", type=int, default=2400)
    parser.add_argument("--resume-analysis", help="Observe an existing fresh upload after a harness failure.")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    if (args.output / "upload.json").exists():
        raise SystemExit("Use a fresh output directory; do not overwrite a measured run.")

    def save(name, value):
        (args.output / name).write_text(json.dumps(value, indent=2) + "\n")

    credentials = json.loads(args.credentials.read_text())
    sha = hashlib.sha256(args.apk.read_bytes()).hexdigest()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path="/usr/bin/chromium", args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1440, "height": 1050})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))

        def get(path):
            response = page.request.get(args.base + "/api/v1" + path, timeout=60000)
            if not response.ok:
                raise RuntimeError(f"GET {path}: HTTP {response.status}")
            return response.json()

        page.goto(args.base)
        page.get_by_label("Email", exact=True).fill(credentials["email"])
        page.get_by_label("Password", exact=True).fill(credentials["password"])
        with page.expect_response(lambda r: "/auth/login" in r.url and r.request.method == "POST") as login:
            page.get_by_role("button", name="Sign in", exact=True).click()
        if not login.value.ok:
            raise RuntimeError(f"Login HTTP {login.value.status}; no upload started")
        page.get_by_role("button", name="Library", exact=True).click()
        save("connectors-before.json", get("/settings/connectors"))
        if not (args.output / "existing-samples.json").exists():
            save("existing-samples.json", get("/samples?q=" + sha))
        if args.resume_analysis:
            run = get("/analyses/" + args.resume_analysis)
            detail = get("/samples/" + run["sample_id"])
            upload = {
                "sample": {k: v for k, v in detail.items() if k not in {"analysis", "stages"}},
                "analysis_id": run["id"],
                "deduplicated": None,
                "recovered_after_harness_failure": True,
            }
            started_at = run["created_at"]
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(started_at)).total_seconds()
            start = time.monotonic() - age
            upload_ack_seconds = None
            timing_origin = (
                "Server analysis creation; upload transfer time unavailable after browser response eviction."
            )
        else:
            started_at = datetime.now(timezone.utc).isoformat()
            start = time.monotonic()
            save("upload-start.json", {"started_at": started_at})
            with page.expect_response(
                lambda r: "/samples/upload" in r.url and r.request.method == "POST", timeout=120000
            ) as event:
                page.get_by_label("Upload samples").set_input_files(str(args.apk.resolve()))
            if not event.value.ok:
                raise RuntimeError(f"Upload HTTP {event.value.status}")
            try:
                upload = event.value.json()
            except Exception:
                matches = get("/samples?q=" + sha)["items"]
                if len(matches) != 1:
                    raise
                detail = get("/samples/" + matches[0]["id"])
                if datetime.fromisoformat(detail["analysis"]["created_at"]) < datetime.fromisoformat(
                    started_at
                ):
                    raise RuntimeError("Cannot attribute recovered analysis to this upload") from None
                upload = {
                    "sample": matches[0],
                    "analysis_id": detail["analysis"]["id"],
                    "deduplicated": bool(
                        json.loads((args.output / "existing-samples.json").read_text())["items"]
                    ),
                    "recovered_after_harness_failure": True,
                }
            upload_ack_seconds = round(time.monotonic() - start, 3)
            timing_origin = "Client upload action"
        save("upload.json", upload)
        sid = upload["sample"]["id"]
        aid = upload["analysis_id"]
        timing = {
            "started_at": started_at,
            "upload_ack_seconds": upload_ack_seconds,
            "timing_origin": timing_origin,
            "sample_id": sid,
            "analysis_id": aid,
            "sha256": sha,
            "size_bytes": args.apk.stat().st_size,
            "deduplicated": upload["deduplicated"],
            "poll_interval_seconds": 2,
            "events": [],
        }
        save("timing.json", timing)
        print("UPLOAD", json.dumps(timing), flush=True)
        last = None
        complete = False
        while time.monotonic() - start < args.deadline:
            brief = get(f"/samples/{sid}/briefing")
            run = get(f"/analyses/{aid}")
            save("briefing.json", brief)
            save("analysis.json", run)
            dynamic = brief.get("dynamic") or {}
            report = brief.get("report") or {}
            ai = brief.get("ai") or {}
            state = {
                "phase": brief["progress"]["phase"],
                "percent": brief["progress"]["percent"],
                "analysis": run["status"],
                "stages": {s["name"]: s["status"] for s in run["stages"]},
                "dynamic": dynamic,
                "ai_status": ai.get("status"),
                "ai_id": ai.get("id"),
                "report": report,
                "risk_score": brief.get("risk_score"),
            }
            if state != last:
                stamp = {"elapsed_seconds": round(time.monotonic() - start, 3), **state}
                timing["events"].append(stamp)
                save("timing.json", timing)
                print("PROGRESS", json.dumps(stamp), flush=True)
                last = state
            if dynamic.get("id"):
                save("runtime.json", get("/sandbox/tasks/" + dynamic["id"]))
            runtime_terminal = dynamic.get("status") in {"completed", "failed", "cancelled"}
            bound = ai.get("result", {}).get("runtime_task_id") == dynamic.get("id")
            if (
                runtime_terminal
                and ai.get("status") in {"completed", "failed", "cancelled"}
                and (bound or ai.get("status") != "completed")
                and report.get("status") in {"completed", "failed"}
                and not brief["progress"]["active"]
            ):
                timing["workflow_terminal_seconds"] = round(time.monotonic() - start, 3)
                timing["runtime_ai_binding_verified"] = bound
                complete = True
                break
            page.wait_for_timeout(2000)
        timing["workflow_reached_terminal_state"] = complete
        save("timing.json", timing)
        save("sample-detail.json", get(f"/samples/{sid}"))
        save("investigations.json", get(f"/samples/{sid}/investigations"))
        save("reports.json", get(f"/samples/{sid}/reports"))
        evidence = []
        offset = 0
        while True:
            result = get(f"/samples/{sid}/evidence?limit=500&offset={offset}")
            evidence.extend(result["items"])
            offset += len(result["items"])
            if offset >= result["total"] or not result["items"]:
                break
        save("evidence.json", evidence)
        if report.get("status") == "completed":
            rid = report["id"]
            save("report-metadata.json", get("/reports/" + rid))
            for fmt in ["pdf", "html", "json"]:
                response = page.request.get(
                    args.base + f"/api/v1/reports/{rid}/download?format={fmt}", timeout=60000
                )
                if not response.ok:
                    raise RuntimeError(f"Report download HTTP {response.status}")
                (args.output / f"report.{fmt}").write_bytes(response.body())
            pdf = PdfReader(args.output / "report.pdf")
            pdf_text = "\n".join(p.extract_text() for p in pdf.pages)
            (args.output / "report-text.txt").write_text(pdf_text)
            timing["pdf_pages"] = len(pdf.pages)
            timing["pdf_sample_hash_verified"] = sha in pdf_text.replace("\n", "")
            timing["report_downloaded_seconds"] = round(time.monotonic() - start, 3)
        # Open the same uploaded sample in the UI and save the actual resulting view.
        page.get_by_role("button", name="Library", exact=True).click()
        page.get_by_label("Search samples").fill(args.apk.name)
        page.get_by_role("button", name=args.apk.name, exact=True).click()
        page.wait_for_timeout(1500)
        page.screenshot(path=str(args.output / "overview.png"), full_page=True)
        timing["browser_errors"] = errors
        timing["finished_at"] = datetime.now(timezone.utc).isoformat()
        save("timing.json", timing)
        print("FINISHED", json.dumps(timing), flush=True)
        browser.close()


if __name__ == "__main__":
    main()
