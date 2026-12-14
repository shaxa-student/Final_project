"""Acquire an independent, recent benchmark: ~100 MalwareBazaar APKs + ~100 F-Droid APKs.

APKs are inert quarantine data; they are never installed or executed by this script. The
detector is frozen first (file hashes); samples whose exact SHA-256 appears in any prior
project record or in the LAMDA training/evaluation tables are excluded before selection.
Selection is deterministic and fixed before any result exists:
  malware: newest MalwareBazaar APKs first, at most 5 per signature/family, <= 128 MiB;
  benign : F-Droid apps whose suggested version was added in 2025-2026, 1-60 MiB, ordered by
           SHA-256(package name) (a fixed pseudo-random order), excluding packages already used.
Requires MALWAREBAZAAR_API_KEY in .env. Usage: --output var/benchmark-YYYYMMDD
"""

import argparse
import datetime
import hashlib
import io
import json
import re
import time
from pathlib import Path

import httpx
import pyarrow.parquet as pq
import pyzipper

from apps.api.aegis.config import settings

MB_API = "https://mb-api.abuse.ch/api/v1/"
FDROID = "https://f-droid.org/repo/"
MAX_BYTES = 128 * 1024 * 1024
PER_FAMILY = 5


def freeze(out):
    paths = sorted(
        [*Path("services/analysis").glob("*.py"), *Path("rules").rglob("*"), Path("services/worker/tasks.py")]
    )
    files = {
        str(p): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in paths
        if p.is_file() and "__pycache__" not in str(p)
    }
    (out / "detector-freeze.json").write_text(
        json.dumps(
            {
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "files": files,
                "threshold": 70,
                "selection": __doc__,
            },
            indent=2,
        )
    )


def prior_hashes(out):
    prior = set()
    for base in [Path("docs"), Path("training"), Path("var")]:
        for p in base.rglob("*"):
            if out.resolve() in p.resolve().parents or not p.is_file() or p.suffix not in {".json", ".jsonl"}:
                continue
            if p.stat().st_size > 10_000_000 or any(
                x in p.parts for x in ["postgres", "tools", "models", "node_modules"]
            ):
                continue
            prior.update(
                re.findall(
                    r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])", p.read_text(errors="replace").lower()
                )
            )
    for p in Path("var").rglob("*.apk"):  # quarantined copies are named by hash
        if out.resolve() not in p.resolve().parents and re.fullmatch(r"[0-9a-f]{64}", p.stem):
            prior.add(p.stem)
    lamda = set()
    for p in sorted(Path("var/ml-research/Baseline").glob("*/*.parquet")):
        lamda.update(str(h).lower() for h in pq.read_table(p, columns=["hash"]).column("hash").to_pylist())
    return prior, lamda


def malware(client, out, prior, lamda, count):
    key = settings().malwarebazaar_api_key
    if not key:
        raise SystemExit("MALWAREBAZAAR_API_KEY is not configured")
    headers = {"Auth-Key": key}
    listing = client.post(
        MB_API, data={"query": "get_file_type", "file_type": "apk", "limit": "1000"}, headers=headers
    )
    listing.raise_for_status()
    rows = listing.json().get("data") or []
    (out / "malwarebazaar-listing.json").write_text(json.dumps(rows, indent=1))
    rows.sort(key=lambda r: (r.get("first_seen") or "", r["sha256_hash"]), reverse=True)
    families: dict[str, int] = {}
    chosen, skipped = [], {"prior": 0, "lamda": 0, "size": 0, "family_cap": 0, "download": 0}
    dest = out / "quarantine"
    for r in rows:
        if len(chosen) >= count:
            break
        h = r["sha256_hash"].lower()
        family = (r.get("signature") or "unattributed").strip()
        if h in prior:
            skipped["prior"] += 1
            continue
        if h in lamda:
            skipped["lamda"] += 1
            continue
        if int(r.get("file_size") or 0) > MAX_BYTES:
            skipped["size"] += 1
            continue
        if families.get(family, 0) >= PER_FAMILY:
            skipped["family_cap"] += 1
            continue
        time.sleep(1)  # be polite to the public service
        blob = client.post(MB_API, data={"query": "get_file", "sha256_hash": h}, headers=headers)
        try:
            blob.raise_for_status()
            with pyzipper.AESZipFile(io.BytesIO(blob.content)) as archive:
                archive.setpassword(b"infected")
                data = archive.read(archive.namelist()[0])
            if hashlib.sha256(data).hexdigest() != h:
                raise ValueError("digest mismatch")
        except Exception:
            skipped["download"] += 1
            continue
        path = dest / (h + ".apk")
        path.write_bytes(data)
        path.chmod(0o600)
        families[family] = families.get(family, 0) + 1
        chosen.append(
            {
                "sha256": h,
                "path": str(path),
                "label": "malware",
                "family": family,
                "first_seen": r.get("first_seen"),
                "tags": r.get("tags"),
                "reporter": r.get("reporter"),
                "reference_url": f"https://bazaar.abuse.ch/sample/{h}/",
                "split": "holdout",
                "prior_overlap": [],
                "independent_label_verified": False,
                "representative_recent_sample": True,
            }
        )
        print("malware", len(chosen), family, r.get("first_seen"), flush=True)
    return chosen, skipped


def benign(client, out, prior, lamda, used_packages, count):
    index = client.get(FDROID + "index-v2.json")
    index.raise_for_status()
    idx = index.json()
    candidates = []
    for package, info in idx["packages"].items():
        if package in used_packages:
            continue
        versions = sorted(info["versions"].values(), key=lambda v: v.get("added", 0), reverse=True)
        if not versions:
            continue
        v = versions[0]
        added = datetime.datetime.fromtimestamp(v.get("added", 0) / 1000, datetime.timezone.utc)
        size = v["file"].get("size", 0)
        if added.year < 2025 or not 1_000_000 <= size <= 60_000_000:
            continue
        candidates.append((hashlib.sha256(package.encode()).hexdigest(), package, v, added))
    candidates.sort()
    chosen, skipped = [], {"prior": 0, "download": 0}
    dest = out / "quarantine"
    for _, package, v, added in candidates:
        if len(chosen) >= count:
            break
        h = v["file"]["sha256"].lower()
        if h in prior or h in lamda:
            skipped["prior"] += 1
            continue
        try:
            response = client.get(FDROID + v["file"]["name"].lstrip("/"))
            response.raise_for_status()
            if hashlib.sha256(response.content).hexdigest() != h:
                raise ValueError("digest mismatch")
        except Exception:
            skipped["download"] += 1
            continue
        path = dest / (h + ".apk")
        path.write_bytes(response.content)
        path.chmod(0o600)
        chosen.append(
            {
                "sha256": h,
                "path": str(path),
                "label": "benign",
                "family": "benign",
                "package": package,
                "version_added": added.date().isoformat(),
                "reference_url": f"https://f-droid.org/packages/{package}/",
                "split": "holdout",
                "prior_overlap": [],
                "independent_label_verified": False,
                "representative_recent_sample": False,
            }
        )
        print("benign", len(chosen), package, flush=True)
    return chosen, skipped


# Fixed before analysis: common Android malware families queried by signature (newest first).
FAMILIES = [
    "SpyNote",
    "Hook",
    "Anatsa",
    "Octo",
    "Cerberus",
    "Hydra",
    "TeaBot",
    "SharkBot",
    "Vultur",
    "BtmobRAT",
    "IRATA",
    "Joker",
    "Harly",
    "Rafel",
    "CraxsRAT",
    "Coper",
    "Ermac",
    "Godfather",
    "Xenomorph",
    "SpinOk",
    "BankBot",
    "Alien",
    "Medusa",
    "Brokewell",
    "Chameleon",
    "ToxicPanda",
    "Copybara",
    "BingoMod",
    "Crocodilus",
    "PlayPraetor",
    "SilentNet",
    "NGate",
    "GhostRAT",
    "AhMyth",
    "Ahmyth",
    "Mamont",
    "TrickMo",
    "Antidot",
    "Herodotus",
    "Gigabud",
    "Sturnus",
]
UNATTRIBUTED_LIMIT = 30


def supplement(client, out, prior, lamda, since="2025-01-01"):
    """Add family-diverse recent malware; unattributed samples are limited as a group."""
    headers = {"Auth-Key": settings().malwarebazaar_api_key}
    manifest = json.loads((out / "manifest.json").read_text())
    have = {s["sha256"] for s in manifest["samples"]}
    families: dict[str, int] = {}
    for s in manifest["samples"]:
        if s["label"] == "malware":
            families[s["family"].lower()] = families.get(s["family"].lower(), 0) + 1
    candidates = []
    listing = json.loads((out / "malwarebazaar-listing.json").read_text())
    candidates += [r for r in listing if not r.get("signature")]
    queried = {}
    for family in FAMILIES:
        time.sleep(1)
        try:
            r = client.post(
                MB_API, data={"query": "get_siginfo", "signature": family, "limit": "100"}, headers=headers
            )
            rows = r.json().get("data") or [] if r.status_code == 200 else []
        except Exception:
            rows = []
        rows = [
            x
            for x in rows
            if isinstance(x, dict) and x.get("file_type") == "apk" and (x.get("first_seen") or "") >= since
        ]
        queried[family] = len(rows)
        rows.sort(key=lambda x: (x.get("first_seen") or "", x["sha256_hash"]), reverse=True)
        candidates += rows
    added, skipped = [], {"prior": 0, "lamda": 0, "size": 0, "cap": 0, "download": 0, "duplicate": 0}
    for r in candidates:
        h = r["sha256_hash"].lower()
        family = (r.get("signature") or "unattributed").strip()
        cap = UNATTRIBUTED_LIMIT if family == "unattributed" else PER_FAMILY
        if h in have:
            skipped["duplicate"] += 1
            continue
        if h in prior:
            skipped["prior"] += 1
            continue
        if h in lamda:
            skipped["lamda"] += 1
            continue
        if int(r.get("file_size") or 0) > MAX_BYTES:
            skipped["size"] += 1
            continue
        if families.get(family.lower(), 0) >= cap:
            skipped["cap"] += 1
            continue
        time.sleep(1)
        try:
            blob = client.post(MB_API, data={"query": "get_file", "sha256_hash": h}, headers=headers)
            blob.raise_for_status()
            with pyzipper.AESZipFile(io.BytesIO(blob.content)) as archive:
                archive.setpassword(b"infected")
                data = archive.read(archive.namelist()[0])
            if hashlib.sha256(data).hexdigest() != h:
                raise ValueError("digest mismatch")
        except Exception:
            skipped["download"] += 1
            continue
        path = out / "quarantine" / (h + ".apk")
        path.write_bytes(data)
        path.chmod(0o600)
        families[family.lower()] = families.get(family.lower(), 0) + 1
        have.add(h)
        added.append(
            {
                "sha256": h,
                "path": str(path),
                "label": "malware",
                "family": family,
                "first_seen": r.get("first_seen"),
                "tags": r.get("tags"),
                "reporter": r.get("reporter"),
                "reference_url": f"https://bazaar.abuse.ch/sample/{h}/",
                "split": "holdout",
                "prior_overlap": [],
                "independent_label_verified": False,
                "representative_recent_sample": True,
            }
        )
        print("supplement", len(added), family, r.get("first_seen"), flush=True)
    manifest["samples"] = (
        [s for s in manifest["samples"] if s["label"] == "malware"]
        + added
        + [s for s in manifest["samples"] if s["label"] == "benign"]
    )
    manifest["source"]["malware_supplement"] = {
        "reason": f"Recent listing returned {len(listing)} rows; per-family signature queries (first seen >= {since}) added before any analysis.",
        "first_seen_since": since,
        "families_queried": queried,
        "unattributed_limit": UNATTRIBUTED_LIMIT,
        "per_family_limit": PER_FAMILY,
        "skipped": skipped,
        "added": len(added),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("supplement added", len(added), json.dumps(skipped))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--malware", type=int, default=100)
    parser.add_argument("--benign", type=int, default=100)
    parser.add_argument(
        "--supplement", action="store_true", help="add family-diverse malware to an existing output"
    )
    parser.add_argument("--since", default="2025-01-01", help="supplement: earliest first_seen date")
    args = parser.parse_args()
    out = args.output
    if args.supplement:
        prior, lamda = prior_hashes(out)
        with httpx.Client(
            timeout=180, follow_redirects=True, headers={"User-Agent": "droidlens-research"}
        ) as client:
            supplement(client, out, prior, lamda, args.since)
        return
    out.mkdir(parents=True, exist_ok=False)
    (out / "quarantine").mkdir(mode=0o700)
    freeze(out)
    prior, lamda = prior_hashes(out)
    print("prior project hashes", len(prior), "LAMDA hashes", len(lamda), flush=True)
    ledger = json.loads(Path("docs/android-benign-evaluation.json").read_text())["samples"]
    used = {s.get("package") for s in ledger if s.get("package")}
    with httpx.Client(
        timeout=180, follow_redirects=True, headers={"User-Agent": "droidlens-research"}
    ) as client:
        mal, mal_skipped = malware(client, out, prior, lamda, args.malware)
        ben, ben_skipped = benign(client, out, prior, lamda, used, args.benign)
    manifest = {
        "source": {
            "malware": "MalwareBazaar recent APK listing (get_file_type, limit 1000)",
            "benign": "F-Droid index-v2, suggested versions added 2025-2026",
            "acquired_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "exclusions": {"prior_project_hashes": len(prior), "lamda_hashes": len(lamda)},
            "skipped": {"malware": mal_skipped, "benign": ben_skipped},
            "label_note": "MalwareBazaar labels are community submissions; F-Droid apps are open-source builds. Neither is independently re-verified.",
        },
        "samples": mal + ben,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest["source"], indent=2))


if __name__ == "__main__":
    main()
