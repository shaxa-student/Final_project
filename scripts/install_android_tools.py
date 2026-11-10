"""Fetch pinned Android analysis dependencies; verify archives before extracting."""

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "var/tools/android-sdk"
PACKAGES = [
    (
        "platform-tools",
        "platform-tools_r37.0.1-linux.zip",
        "477254aa5f903c15cf51001717bdf347fb6b53e0",
        9054187,
    ),
    ("emulator", "emulator-linux_x64-16428233.zip", "cd7362ea55dfb86a418958138dc396e74165dd01", 349654171),
    (
        "system-images/android-28/default",
        "sys-img/android/x86_64-28_r04.zip",
        "d47a85c8f4e9fd57df97814ad8884eeb0f3a0ef0",
        564792723,
    ),
    (
        "system-images/android-36/default",
        "sys-img/android/x86_64-36_r02.zip",
        "829c076e8ff448a336097ae25a355b495ba36e2c",
        844217077,
    ),
    # Android 11 Google APIs image: includes ARM-to-x86 native translation, so APKs whose
    # native code is ARM-only can install and run. Used only for those APKs.
    (
        "system-images/android-30/google_apis",
        "sys-img/google_apis/x86_64-30_r16.zip",
        "6ae21030eaadc041078444d3798e4b399f3e787d",
        1438186618,
    ),
]
RULE_COMMIT = "80c902f420cf0b7d70ef9e41a9095e445171d01e"
RULE_ARCHIVE_SHA256 = "d446efbcb1638c7e4e742cb47661fcd2f13d4e6d1596e9e9747840fde46a0550"


def safe(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("Unsafe dependency archive path")
    return path


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--only", help="install only this package target, e.g. system-images/android-30/google_apis"
    )
    parser.add_argument(
        "--archive", type=Path, help="pre-downloaded archive for --only (still checksum-verified)"
    )
    options = parser.parse_args()
    only = options.only
    SDK.mkdir(parents=True, exist_ok=True)
    records = []
    for target, filename, checksum, size in PACKAGES:
        if only and target != only:
            continue
        url = "https://dl.google.com/android/repository/" + filename
        print("Verifying", filename, flush=True)
        with tempfile.TemporaryFile() as download:
            if only and options.archive:
                with options.archive.open("rb") as local:
                    shutil.copyfileobj(local, download)
            else:
                with urllib.request.urlopen(url, timeout=120) as response:
                    shutil.copyfileobj(response, download)
            download.seek(0)
            if hashlib.file_digest(download, "sha1").hexdigest() != checksum or download.tell() != size:
                raise ValueError("Android archive checksum/size mismatch")
            download.seek(0)
            with zipfile.ZipFile(download) as archive:
                destination = SDK if target in {"emulator", "platform-tools"} else SDK / target
                for item in archive.infolist():
                    path = destination / safe(item.filename)
                    if item.is_dir():
                        path.mkdir(parents=True, exist_ok=True)
                    else:
                        path.parent.mkdir(parents=True, exist_ok=True)
                        with archive.open(item) as source, path.open("wb") as output:
                            shutil.copyfileobj(source, output)
                        path.chmod(0o755 if (item.external_attr >> 16) & 0o111 else 0o644)
        records.append({"name": target, "url": url, "sha1": checksum, "size": size})
    if only:
        if not records:
            raise SystemExit("Unknown package target: " + only)
        # Merge into the existing provenance instead of replacing other packages' records.
        existing = (
            json.loads((SDK / "provenance.json").read_text()) if (SDK / "provenance.json").exists() else []
        )
        urls = {r["url"] for r in records}
        (SDK / "provenance.json").write_text(
            json.dumps([r for r in existing if r.get("url") not in urls] + records, indent=2)
        )
        print("Installed", only, "with verified checksum")
        return
    (SDK / "provenance.json").write_text(json.dumps(records, indent=2))
    url = "https://api.github.com/repos/quark-engine/quark-rules/tarball/" + RULE_COMMIT
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read(32 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != RULE_ARCHIVE_SHA256:
        raise ValueError("Quark archive checksum mismatch; review upstream packaging before updating pins")
    destination = ROOT / "var/tools/quark-rules"
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            parts = safe(member.name).parts[1:]
            if not parts or not member.isfile():
                continue
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
            target.chmod(0o644)
    (destination / "provenance.json").write_text(
        json.dumps(
            {"repository": url, "commit": RULE_COMMIT, "archive_sha256": RULE_ARCHIVE_SHA256}, indent=2
        )
    )
    subprocess.run([sys.executable, str(ROOT / "scripts/install_android_instrumentation.py")], check=True)
    print("Android SDK, instrumentation and behavior rules installed with verified provenance")


if __name__ == "__main__":
    main()
