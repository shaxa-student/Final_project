"""Download and checksum the pinned, official Qwen3 checkpoint for local SFT."""

import hashlib
import json
from pathlib import Path

from huggingface_hub import snapshot_download

REPO = "Qwen/Qwen3-4B"
REVISION = "1cfa9a7208912126459214e8b04321603b3df60c"


def main():
    root = Path("var/llm-training")
    root.mkdir(parents=True, exist_ok=True)
    destination = root / "base"
    snapshot_download(
        repo_id=REPO,
        revision=REVISION,
        local_dir=destination,
        allow_patterns=["*.json", "*.safetensors", "*.txt", "LICENSE", "README.md"],
        max_workers=3,
    )
    files = {}
    for path in sorted(destination.glob("*.safetensors")):
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        # HF's local metadata records the pinned LFS SHA-256 for these weights.
        metadata = destination / ".cache/huggingface/download" / (path.name + ".metadata")
        commit, expected, *_ = metadata.read_text().splitlines()
        if commit != REVISION or digest != expected:
            raise RuntimeError(f"Checkpoint integrity mismatch: {path.name}")
        files[path.name] = {"sha256": digest, "bytes": path.stat().st_size}
        print("Verified", path.name, flush=True)
    if len(files) != 3:
        raise RuntimeError("Incomplete three-shard checkpoint")
    source = {"repo_id": REPO, "revision": REVISION, "license": "Apache-2.0"}
    (root / "base-source.json").write_text(json.dumps(source, indent=2) + "\n")
    (root / "base-checksums.json").write_text(json.dumps(files, indent=2) + "\n")


if __name__ == "__main__":
    main()
