"""Package locally trained text weights and the factual Android API mapping."""

import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=Path("var/tools/android-model-candidate"))
    parser.add_argument("--mapping", type=Path, default=Path("var/ml-research/pscout.json"))
    args = parser.parse_args()
    data = args.mapping.read_bytes()
    expected = "002d3583ba3f1dcfb68cd7f95fb40508de03a4a2a404958c061dadea2d9f92eb"
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Unrecognized research API mapping")
    mapping = {}
    for permission, entries in json.loads(data).items():
        for entry in entries:
            if entry[0].lower().startswith("android"):
                mapping[(entry[0] + "." + entry[1]).lower()] = permission
    packed = (json.dumps(mapping, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (args.model / "api-permissions.json").write_bytes(packed)
    manifest = json.loads((args.model / "manifest.json").read_text())
    manifest["mapping_sha256"] = hashlib.sha256(packed).hexdigest()
    manifest["mapping_source_sha256"] = expected
    manifest["source"] = {
        "dataset": "https://huggingface.co/datasets/IQSeC-Lab/LAMDA",
        "extractor": "https://github.com/IQSeC-Lab/LAMDA/tree/7728bfafcd5539a286b5f8c47b6f1e3b2d1f4249/code/dataset_preparation/drebin-feature-extractor",
        "description": "Locally trained LightGBM weights; compatible semantic feature extractor independently implemented.",
    }
    (args.model / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Packaged {len(mapping)} Android API permission facts")


if __name__ == "__main__":
    main()
