"""Actual local model comparison of two benign, self-authored text fixtures."""

import json
import time
from pathlib import Path

import httpx

root = Path(__file__).resolve().parents[1]
with httpx.Client(base_url="http://127.0.0.1:8000/api/v1", timeout=60) as c:
    r = c.post("/auth/login", json=json.loads((root / "var/smoke-credentials.json").read_text()))
    r.raise_for_status()
    c.headers["X-CSRF-Token"] = r.json()["csrf"]
    samples = []
    for variant in ["A", "B"]:
        r = c.post(
            "/samples/upload",
            content=f"BENIGN COMPARISON FIXTURE {variant}\nhttps://example.test/status\n".encode(),
            headers={"X-Filename": "compare-" + variant + ".txt"},
        )
        r.raise_for_status()
        data = r.json()
        samples.append(data["sample"]["id"])
        c.patch("/samples/" + samples[-1], json={"tags": ["fixture"]}).raise_for_status()
        for _ in range(120):
            state = c.get("/analyses/" + data["analysis_id"]).json()
            if state["status"] in {"completed", "partial", "failed"}:
                break
            time.sleep(1)
        assert state["status"] == "completed", state
    r = c.post(
        "/ai/investigations",
        json={
            "sample_id": samples[0],
            "compare_sample_id": samples[1],
            "question": "Compare only the SHA256 hashes of the two samples. Return one claim per sample, quoting its exact SHA256 as supporting_fact. Cite each sample's metadata. Finish immediately using the supplied evidence.",
        },
    )
    r.raise_for_status()
    iid = r.json()["id"]
    for _ in range(480):
        result = c.get("/ai/investigations/" + iid).json()
        if result["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(2)
    assert result["status"] == "completed", result
    cited = {eid for claim in result["result"]["claims"] for eid in claim["evidence_ids"]}
    owners = {c.get("/evidence/" + eid).json()["sample_id"] for eid in cited}
    assert set(samples) <= owners, result
    (root / "var/live-comparison-result.json").write_text(json.dumps(result, indent=2))
    print("PASS actual Ollama comparison with verified citations to both samples", iid, flush=True)
