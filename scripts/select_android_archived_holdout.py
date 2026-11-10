"""Select archived research APKs by a declared family/hash policy, before analysis.

Requires the pinned archive acquired by acquire_android_holdout.py and the
existing local LAMDA research records. Does not execute any APK. Replay a saved
manifest to reproduce a prior evaluation; a new selection excludes prior use.
"""

import argparse
import collections
import hashlib
import json
import zipfile
from pathlib import Path

import pyarrow.parquet as pq

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source", type=Path, default=Path("var/ui-benchmark-20261021"))
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--limit", type=int, default=40, choices=range(1, 101))
parser.add_argument(
    "--family-order-seed",
    default="",
    help="Optional deterministic SHA256 family ordering; choose before analysis",
)
parser.add_argument(
    "--excluded-results", type=Path, default=Path("var/android-generalization-20261021/fresh/results")
)
args = parser.parse_args()
base = args.source
out = args.output
out.mkdir(parents=True, exist_ok=False)
meta = json.loads((base / "archived_sample_info.json").read_text())
with (base / "apk.zip").open("rb") as stream:
    if (
        hashlib.file_digest(stream, "sha256").hexdigest()
        != "17cd6100ef55dcd8cf5d48b204508ccfbef0f82de8b8ae833fefa395ca10c343"
    ):
        raise ValueError("Pinned archive digest mismatch")
known = set()
training_files = list(Path("var/ml-research/Baseline").glob("*/*.parquet"))
if not training_files:
    raise ValueError("Training overlap records are required before selecting a holdout")
for p in training_files:
    known.update(str(h).lower() for h in pq.read_table(p, columns=["hash"]).column("hash").to_pylist())
prior = set()
for root in ["docs", "var"]:
    for p in Path(root).rglob("*.json"):
        if (
            "ui-benchmark-20261021" in str(p)
            or "android-generalization-20261021" in str(p)
            or p.stat().st_size > 10_000_000
        ):
            continue
        if any(s in p.parts for s in ["postgres", "tools", "models", "quarantine", "node_modules"]):
            continue
        import re

        prior.update(
            re.findall(
                r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])", p.read_text(errors="replace").lower()
            )
        )
prior.update(p.stem for p in args.excluded_results.glob("*.json"))
by = collections.defaultdict(list)
for h, m in sorted(meta.items()):
    if h not in known and h not in prior:
        by[m["family"]].append(h)
selected = []
# Published deterministic family balancing: first SHA in each family, family alphabetical.
families = sorted(by)
if args.family_order_seed:
    families.sort(
        key=lambda family: hashlib.sha256((args.family_order_seed + ":" + family).encode()).hexdigest()
    )
for family in families:
    selected.append(by[family][0])
selected = selected[: args.limit]
print(
    "candidates",
    len(meta),
    "lamda overlaps",
    len(set(meta) & known),
    "local overlaps",
    len(set(meta) & prior),
    "eligible",
    sum(map(len, by.values())),
    "families",
    len(by),
    "selected",
    len(selected),
    flush=True,
)
q = out / "quarantine"
q.mkdir(exist_ok=True, mode=0o700)
z = zipfile.ZipFile(base / "apk.zip")
print(z.namelist()[:3], flush=True)
rows = []
for h in selected:
    names = [n for n in z.namelist() if n.endswith("/" + h + ".apk")]
    assert len(names) == 1
    data = z.read(names[0])
    assert hashlib.sha256(data).hexdigest() == h
    p = q / (h + ".apk")
    p.write_bytes(data)
    p.chmod(0o600)
    rows.append(
        {
            "sha256": h,
            "path": str(p),
            "label": "malware",
            "family": meta[h]["family"],
            "type": meta[h]["type"],
            "reference_url": meta[h].get("url"),
            "split": "holdout",
            "prior_overlap": [],
            "independent_label_verified": False,
            "representative_recent_sample": False,
            "source_split": "archived",
        }
    )
manifest = {
    "source": json.loads((base / "manifest.json").read_text())["source"],
    "selection": f"First SHA per eligible family, maximum {args.limit}; family order "
    + (f"SHA256(seed:family), seed={args.family_order_seed}" if args.family_order_seed else "alphabetical")
    + "; exact LAMDA and prior result hash exclusions; frozen before any analysis; excludes all preliminary-run hashes, regardless of outcome; older published malware only, no benign specificity estimate.",
    "overlap_counts": {"lamda": len(set(meta) & known), "local": len(set(meta) & prior)},
    "samples": rows,
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2))
