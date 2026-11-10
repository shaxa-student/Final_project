"""Consistent Compose database/volume backup with explicit, validated restore."""

import argparse
import hashlib
import json
import subprocess
import tarfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
WRITERS = ["api", "worker", "integrations", "beat"]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["backup", "restore"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--confirm", action="store_true")
    parser.add_argument("--project", default="aegisre")
    parser.add_argument("--leave-stopped", action="store_true")
    args = parser.parse_args()
    folder = args.directory.resolve()
    compose = [
        "docker",
        "compose",
        "--env-file",
        str(ROOT / ".env"),
        "-f",
        str(ROOT / "infra/compose.yaml"),
        "-p",
        args.project,
    ]
    if args.action == "restore":
        if not args.confirm:
            raise SystemExit(
                "Restore overwrites this project's database and storage. Pass --confirm after reviewing the project and backup."
            )
        manifest = json.loads((folder / "manifest.json").read_text())
        if manifest.get("schema") != "aegis-compose-1":
            raise ValueError("Not a supported Compose backup")
        for name in ["database.dump", "storage.tar.gz"]:
            if digest(folder / name) != manifest["sha256"][name]:
                raise ValueError("Backup checksum mismatch: " + name)
        with tarfile.open(folder / "storage.tar.gz") as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or path.parts[0] not in {"quarantine", "reports"}
                    or not (member.isfile() or member.isdir())
                ):
                    raise ValueError("Unsafe storage archive member")
    else:
        folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    subprocess.run([*compose, "stop", *WRITERS], check=True)
    complete = False
    try:
        if args.action == "backup":
            with (folder / "database.dump").open("wb") as output:
                subprocess.run(
                    [*compose, "exec", "-T", "db", "pg_dump", "-U", "aegis", "-d", "aegis", "-Fc"],
                    stdout=output,
                    check=True,
                )
            with (folder / "storage.tar.gz").open("wb") as output:
                subprocess.run(
                    [
                        *compose,
                        "run",
                        "--rm",
                        "--no-deps",
                        "-T",
                        "--entrypoint",
                        "tar",
                        "api",
                        "-C",
                        "/data",
                        "-czf",
                        "-",
                        "quarantine",
                        "reports",
                    ],
                    stdout=output,
                    check=True,
                )
            (folder / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema": "aegis-compose-1",
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        "project": args.project,
                        "sha256": {
                            name: digest(folder / name) for name in ["database.dump", "storage.tar.gz"]
                        },
                    },
                    indent=2,
                )
            )
        else:
            with (folder / "database.dump").open("rb") as source:
                subprocess.run(
                    [
                        *compose,
                        "exec",
                        "-T",
                        "db",
                        "pg_restore",
                        "-U",
                        "aegis",
                        "-d",
                        "aegis",
                        "--clean",
                        "--if-exists",
                    ],
                    stdin=source,
                    check=True,
                )
            with (folder / "storage.tar.gz").open("rb") as source:
                subprocess.run(
                    [
                        *compose,
                        "run",
                        "--rm",
                        "--no-deps",
                        "-T",
                        "--entrypoint",
                        "tar",
                        "api",
                        "-C",
                        "/data",
                        "--no-same-owner",
                        "--no-same-permissions",
                        "-xzf",
                        "-",
                    ],
                    stdin=source,
                    check=True,
                )
        complete = True
        print(args.action, "completed:", folder, flush=True)
    finally:
        if not args.leave_stopped and (complete or args.action == "backup"):
            subprocess.run([*compose, "up", "-d", "--no-deps", *WRITERS], check=True)
        elif not complete:
            print(
                "Restore failed; application writers remain stopped. Inspect the backup and logs before restarting.",
                flush=True,
            )


if __name__ == "__main__":
    main()
