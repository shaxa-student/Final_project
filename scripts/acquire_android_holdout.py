"""Acquire pinned research APKs as inert quarantine data; never install or execute them."""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import re
import zipfile
from pathlib import Path

import httpx
import pyarrow.parquet as pq

parser = argparse.ArgumentParser(
    description="Acquire a pinned MalEval benchmark with frozen detector and overlap checks"
)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
out = args.output
out.mkdir(parents=True, exist_ok=False)
paths = sorted(
    [*Path("services/analysis").glob("*.py"), *Path("rules").rglob("*"), Path("services/worker/tasks.py")]
)
hashes = {
    str(p): hashlib.sha256(p.read_bytes()).hexdigest()
    for p in paths
    if p.is_file() and "__pycache__" not in str(p)
}
(out / "detector-freeze.json").write_text(
    json.dumps(
        {
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "files": hashes,
            "threshold": 70,
            "selection": "All recent-malware and benign MalEval samples; exclude exact prior overlap; no selection by outcome.",
        },
        indent=2,
    )
)
base = "https://huggingface.co/datasets/Xinzxr/MalEval/resolve/a5bd8d81116d2936a3edcd7eae5b26403aabdbd4/"
with httpx.Client(follow_redirects=True, timeout=120) as client:
    for name in [
        "SHA256SUMS",
        "info/latest_sample_info.json",
        "info/benign_sample_info.json",
        "info/archived_sample_info.json",
    ]:
        response = client.get(base + name)
        response.raise_for_status()
        (out / Path(name).name).write_bytes(response.content)
    with client.stream("GET", base + "apk.zip") as response:
        response.raise_for_status()
        with (out / "apk.zip").open("wb") as target:
            for chunk in response.iter_bytes(1024 * 1024):
                target.write(chunk)
assert (
    hashlib.sha256((out / "apk.zip").read_bytes()).hexdigest()
    == "17cd6100ef55dcd8cf5d48b204508ccfbef0f82de8b8ae833fefa395ca10c343"
)
prior = set()
# Existing result documents and training text were available before acquisition.
for base in [Path("docs"), Path("training"), Path("var")]:
    for p in base.rglob("*"):
        if (
            out.resolve() in p.resolve().parents
            or not p.is_file()
            or p.suffix not in {".json", ".jsonl"}
            or p.stat().st_size > 10_000_000
        ):
            continue
        if any(x in p.parts for x in ["postgres", "tools", "models", "quarantine", "node_modules"]):
            continue
        prior.update(
            re.findall(
                r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])", p.read_text(errors="replace").lower()
            )
        )
known = {}
for p in sorted(Path("var/ml-research/Baseline").glob("*/*.parquet")):
    for h in pq.read_table(p, columns=["hash"]).column("hash").to_pylist():
        known.setdefault(str(h).lower(), []).append(str(p))
print("Prior records", len(prior), "training/eval hashes", len(known), flush=True)
expected = (out / "SHA256SUMS").read_text().split()[0]
assert hashlib.sha256((out / "apk.zip").read_bytes()).hexdigest() == expected
z = zipfile.ZipFile(out / "apk.zip")
samples = []
dest = out / "quarantine"
dest.mkdir(exist_ok=True)
dest.chmod(0o700)
for split, label, file in [
    ("new", "malware", "latest_sample_info.json"),
    ("benign", "benign", "benign_sample_info.json"),
]:
    for h, meta in sorted(json.loads((out / file).read_text()).items()):
        blob = z.read(f"apk/{split}/{h}.apk")
        assert hashlib.sha256(blob).hexdigest() == h
        path = dest / (h + ".apk")
        path.write_bytes(blob)
        path.chmod(0o600)
        overlap = []
        if h in prior:
            overlap.append("prior_local_record")
        if h in known:
            overlap.extend(known[h])
        samples.append(
            {
                "sha256": h,
                "path": str(path),
                "label": label,
                "family": meta["family"],
                "type": meta["type"],
                "reference_url": meta.get("url"),
                "split": "regression" if overlap else "holdout",
                "prior_overlap": overlap,
                "independent_label_verified": False,
                "representative_recent_sample": False,
                "source_split": split,
            }
        )


def corroborate(row):
    if not row["reference_url"]:
        return row
    try:
        r = httpx.get(row["reference_url"], timeout=30, follow_redirects=True)
        body = r.text
        found = row["sha256"] in body.lower()
        row["reference_check"] = {
            "status_code": r.status_code,
            "sha256_in_report": found,
            "content_sha256": hashlib.sha256(r.content).hexdigest(),
        }
        row["independent_label_verified"] = r.status_code == 200 and found
        (out / (row["sha256"] + ".reference.html")).write_bytes(r.content)
    except Exception as e:
        row["reference_check"] = {"error": str(e)}
    return row


with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    samples = list(pool.map(corroborate, samples))
manifest = {
    "source": {
        "dataset": "https://huggingface.co/datasets/Xinzxr/MalEval",
        "revision": "a5bd8d81116d2936a3edcd7eae5b26403aabdbd4",
        "repository": "https://github.com/ZhengXR930/MalEval",
        "repository_revision": "c906fa1e83d89c5f2473f9ef4f93320382cae3df",
        "archive_sha256": expected,
    },
    "selection": "All new and benign split samples, no detector-dependent selection",
    "prior_record_hashes_count": len(prior),
    "lamda_hashes_count": len(known),
    "samples": samples,
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(
    "samples",
    len(samples),
    "overlaps",
    sum(bool(r["prior_overlap"]) for r in samples),
    "corroborated",
    sum(r["independent_label_verified"] for r in samples),
    flush=True,
)
