"""Split-APK bundles (.apks, .apkm, .xapk): one app delivered as a base APK plus splits.

SAI, APKMirror and APKPure store an app as a ZIP holding `base.apk` (XAPK: `<package>.apk`)
and `split_config.*.apk` files with native libraries (per CPU), resources (per screen
density) and translations. Android installs them together (`adb install-multiple`).

Static analysis gets one analysis copy: the base APK plus what splits add that analyzers
read: native libraries (`lib/`), `assets/` and the code of feature splits (extra DEX files,
renumbered). Split manifests and resource tables are not merged; the base manifest
describes the app. The sandbox installs the real files (see choose_install).
"""

import io
import re
import tempfile
import zipfile
from pathlib import Path

MAX_SPLITS = 128
DEX = re.compile(r"^classes(\d*)\.dex$")
ABIS = ("arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86", "mips64", "mips")


def members(path):
    """Top-level APK names when `path` is a split-APK bundle, else None."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return None
    if "AndroidManifest.xml" in names:
        return None  # an ordinary APK
    apks = [n for n in names if n.lower().endswith(".apk") and "/" not in n and "\\" not in n]
    if not apks or len(apks) > MAX_SPLITS:
        return None
    return apks


def is_bundle(path):
    return members(path) is not None


def base_name(names, sizes):
    """`base.apk` when present (SAI, APKMirror); otherwise the largest APK (XAPK: <package>.apk)."""
    if "base.apk" in names:
        return "base.apk"
    return max(names, key=lambda n: sizes.get(n, 0))


def split_kind(name):
    """("abi" | "density" | "language" | "feature", value) from a split file name."""
    stem = name.rsplit(".", 1)[0]
    lowered = stem.lower()
    if lowered.startswith(("split_config.", "config.")):
        value = lowered.split(".", 1)[1]
        if value in ABIS:
            return "abi", value
        if value.endswith("dpi"):
            return "density", value
        return "language", value
    return "feature", stem


def choose_install(names, base, image_tag):
    """Files `install-multiple` gets: base, every non-ABI split and one ABI split the guest runs.

    The default guest is x86_64 (x86 also runs); the ARM-translation guest runs ARM code, so it
    prefers ARM splits only when the bundle has no x86 split.
    """
    abi_splits = {split_kind(n)[1]: n for n in names if n != base and split_kind(n)[0] == "abi"}
    order = ["x86_64", "x86"] + (
        ["arm64_v8a", "armeabi_v7a", "armeabi"] if image_tag == "google_apis" else []
    )
    chosen_abi = next((abi_splits[a] for a in order if a in abi_splits), None)
    others = [n for n in names if n != base and split_kind(n)[0] != "abi"]
    return [base, *sorted(others)] + ([chosen_abi] if chosen_abi else [])


ANDROID_ABI = {"arm64_v8a": "arm64-v8a", "armeabi_v7a": "armeabi-v7a"}


def bundle_abis(names):
    """CPU ABIs offered by the bundle's ABI splits, spelled as in lib/<abi>/ (e.g. arm64-v8a)."""
    return {ANDROID_ABI.get(value, value) for kind, value in map(split_kind, names) if kind == "abi"}


def _entries(blob, total_limit):
    """(entries, anomalies) of one inner APK; malformed archives are read the tolerant way."""
    from services.analysis.apk_repair import needs_repair, read_archive

    if not needs_repair(io.BytesIO(blob)):
        out, total = [], 0
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                total += info.file_size
                if total > total_limit:
                    raise ValueError("Archive expansion limit exceeded")
                out.append((info.filename, archive.read(info)))
        return out, {}
    with tempfile.NamedTemporaryFile(suffix=".apk") as handle:
        handle.write(blob)
        handle.flush()
        return read_archive(handle.name, total_limit)


def merged_view(source, target, total_limit):
    """Write the static-analysis copy of a bundle; returns the bundle report."""
    from services.analysis.apk_repair import evidence

    names = members(source)
    if not names:
        raise ValueError("Not a split-APK bundle")
    with zipfile.ZipFile(source) as archive:
        sizes = {i.filename: i.file_size for i in archive.infolist()}
        if sum(sizes[n] for n in names) > total_limit:
            raise ValueError("Archive expansion limit exceeded")
        base = base_name(names, sizes)
        base_entries, anomalies = _entries(archive.read(base), total_limit)
        if not any(n == "AndroidManifest.xml" for n, _ in base_entries):
            raise ValueError("The bundle's base APK has no AndroidManifest.xml")
        merged = dict(base_entries)
        numbers = [int(m.group(1) or 1) for n in merged if (m := DEX.match(n))]
        next_dex = max(numbers, default=0) + 1
        total = sum(len(v) for v in merged.values())
        splits = []
        for name in sorted(n for n in names if n != base):
            kind, value = split_kind(name)
            added = 0
            for entry, content in _entries(archive.read(name), total_limit)[0]:
                if DEX.match(entry):
                    entry = f"classes{next_dex}.dex"
                    next_dex += 1
                elif not entry.startswith(("lib/", "assets/")) or entry in merged:
                    continue
                total += len(content)
                if total > total_limit:
                    raise ValueError("Archive expansion limit exceeded")
                merged[entry] = content
                added += 1
            splits.append({"name": name, "kind": kind, "value": value, "merged_entries": added})
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as out:
        for entry, content in merged.items():
            out.writestr(entry, content)
    Path(target).chmod(0o600)
    findings, notes = evidence(anomalies)
    return {
        "repaired": True,
        "bundle": {
            "base": base,
            "splits": splits,
            "abis": sorted(s["value"] for s in splits if s["kind"] == "abi"),
        },
        "anomalies": anomalies,
        "findings": findings,
        "notes": notes
        + [
            f"Split-APK bundle: {base} analysed together with code, native libraries and assets of {len(splits)} splits."
        ],
        "purpose": "Base APK plus split code, native libraries and assets, for static analysis only; never install this derivative.",
    }


def extract(source, folder):
    """Write the bundle's APK files into `folder` (sandbox install); returns (paths by name, base)."""
    names = members(source)
    if not names:
        raise ValueError("Not a split-APK bundle")
    folder.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as archive:
        sizes = {i.filename: i.file_size for i in archive.infolist()}
        base = base_name(names, sizes)
        paths = {}
        for index, name in enumerate(names):
            target = folder / f"{index:03d}.apk"  # never trust names from the archive as paths
            target.write_bytes(archive.read(name))
            paths[name] = target
    return paths, base
