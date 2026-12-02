"""Run a list of APKs through the app's own API and collect isolated-sandbox evidence.

Development investigation tool: uploads each APK (the analysis runs as for a user upload,
including the automatic isolated Android VM), waits for a sandbox task created after the
upload, and saves the runtime record. Samples run one at a time; malware executes only
inside the sandbox broker's containers.

    .venv/bin/python -m scripts.runtime_investigation --samples list.json --output var/runtime-investigation-X
"""

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

TERMINAL = {"completed", "failed", "cancelled", "timeout", "unavailable"}


def aware(stamp):
    value = datetime.fromisoformat(stamp)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base", default="http://127.0.0.1:8000/api/v1")
    parser.add_argument("--credentials", type=Path, default=Path("var/smoke-credentials.json"))
    parser.add_argument("--deadline", type=int, default=2400, help="seconds per sample")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    rows = json.loads(args.samples.read_text())
    credentials = json.loads(args.credentials.read_text())
    client = httpx.Client(base_url=args.base, timeout=120, trust_env=False)
    session = client.post("/auth/login", json=credentials)
    session.raise_for_status()
    headers = {"X-CSRF-Token": session.json()["csrf"]}

    for row in rows:
        path = Path(row["path"])
        name = (row.get("sha256") or path.stem)[:16] + ".json"
        if (args.output / name).exists():
            continue  # resumable: finished samples are kept
        started = datetime.now(timezone.utc)
        upload = client.post(
            "/samples/upload",
            content=path.read_bytes(),
            headers={**headers, "X-Filename": path.name, "Content-Type": "application/octet-stream"},
        )
        record = {**row, "upload_status": upload.status_code, "started_at": started.isoformat()}
        if upload.status_code != 202:
            record["error"] = upload.text[:500]
            (args.output / name).write_text(json.dumps(record, indent=1))
            print(row["family"], "upload failed", upload.status_code, flush=True)
            continue
        sample_id = upload.json()["sample"]["id"]
        record["sample_id"] = sample_id
        deadline, submitted, task = time.monotonic() + args.deadline, False, None
        while time.monotonic() < deadline:
            time.sleep(20)
            tasks = client.get(f"/samples/{sample_id}/sandbox/tasks").json()
            fresh = [t for t in tasks if aware(t["created_at"]) >= started]
            if fresh:
                task = max(fresh, key=lambda t: t["created_at"])
                if task["status"] in TERMINAL:
                    break
            elif not submitted and time.monotonic() > deadline - args.deadline + 600:
                # A re-uploaded sample may not start a new VM run automatically.
                client.post(f"/samples/{sample_id}/sandbox/submit", json={"consent": True}, headers=headers)
                submitted = True
        record["sandbox"] = task
        (args.output / name).write_text(json.dumps(record, indent=1))
        launches = (task or {}).get("data", {}).get("app_launches", {}) if task else {}
        print(
            f"{row['label']:7s} {row['family']:12s} {task['status'] if task else 'no-task':10s}",
            "launches:",
            {k: len(v) for k, v in (launches or {}).items()},
            flush=True,
        )


if __name__ == "__main__":
    main()
