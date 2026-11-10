"""Fetch pinned research feature tables, not APKs; verify each download before use."""

import concurrent.futures
import hashlib
import json
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def main():
    provenance = json.loads((ROOT / "docs/android-model-training-inputs.json").read_text())
    destination = ROOT / "var/ml-research"
    destination.mkdir(parents=True, exist_ok=True)
    revision = provenance["revision"]
    (destination / "revision.txt").write_text(revision + "\n")
    files = [
        {
            **entry,
            "url": f"https://huggingface.co/datasets/IQSeC-Lab/LAMDA/resolve/{revision}/{entry['path']}",
        }
        for entry in provenance["files"]
    ]
    files.append(
        {
            "path": "pscout.json",
            "url": "https://raw.githubusercontent.com/IQSeC-Lab/LAMDA/7728bfafcd5539a286b5f8c47b6f1e3b2d1f4249/code/dataset_preparation/drebin-feature-extractor/PScount/SmallCasePScoutPermApiDict.json",
            "sha256": "002d3583ba3f1dcfb68cd7f95fb40508de03a4a2a404958c061dadea2d9f92eb",
        }
    )

    def fetch(entry):
        target = destination / entry["path"]
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == entry["sha256"]:
            return entry["path"] + " verified"
        target.parent.mkdir(parents=True, exist_ok=True)
        with httpx.Client(timeout=180, follow_redirects=True) as client:
            response = client.get(entry["url"])
            response.raise_for_status()
        if hashlib.sha256(response.content).hexdigest() != entry["sha256"]:
            raise ValueError("Research data integrity failure: " + entry["path"])
        temporary = target.with_suffix(".download")
        temporary.write_bytes(response.content)
        temporary.replace(target)
        return entry["path"] + " downloaded and verified"

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for status in pool.map(fetch, files):
            print(status, flush=True)


if __name__ == "__main__":
    main()
