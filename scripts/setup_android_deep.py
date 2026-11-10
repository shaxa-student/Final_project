"""Install pinned FlowDroid/Ghidra artifacts; requires Java 25 and the Android SDK platform."""

import argparse
import hashlib
import json
import shutil
import stat
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = [
    (
        "flowdroid",
        "https://repo.maven.apache.org/maven2/de/fraunhofer/sit/sse/flowdroid/soot-infoflow-cmd/2.15.1/soot-infoflow-cmd-2.15.1-jar-with-dependencies.jar",
        "51dadead47a173c494c2fa4855b1e8bd3b54e702a2c4b5ed58e60153009ae218",
    ),
    (
        "ghidra",
        "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip",
        "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db",
    ),
]


def install(base, item):
    name, url, digest = item
    folder = base / name
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / url.rsplit("/", 1)[1]
    if not target.exists():
        partial = target.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as output:
            shutil.copyfileobj(response, output, 1024 * 1024)
        partial.replace(target)
    with target.open("rb") as artifact:
        actual = hashlib.file_digest(artifact, "sha256").hexdigest()
    if actual != digest:
        raise ValueError(f"Pinned {name} SHA256 mismatch: {actual}")
    if name == "ghidra":
        with zipfile.ZipFile(target) as archive:
            for entry in archive.infolist():
                dest = (folder / entry.filename).resolve()
                mode = entry.external_attr >> 16
                if not dest.is_relative_to(folder.resolve()) or stat.S_ISLNK(mode):
                    raise ValueError("Unsafe tool archive member")
                archive.extract(entry, folder)
                if not entry.is_dir():
                    dest.chmod(0o755 if mode & 0o111 else 0o644)
    (folder / "manifest.json").write_text(
        json.dumps({"url": url, "sha256": actual, "filename": target.name}, indent=2)
    )
    print(name, actual, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=ROOT / "var/tools")
    args = parser.parse_args()
    for artifact in ARTIFACTS:
        install(args.tools, artifact)


if __name__ == "__main__":
    main()
