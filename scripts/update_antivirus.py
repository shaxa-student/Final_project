"""Official signature updates, once or as a persistent FreshClam daemon; never sends samples."""

import argparse
import fcntl
import os
import pwd
import shutil
import subprocess
import tempfile
from pathlib import Path

from apps.api.aegis.config import settings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", action="store_true", help="Check official updates six times per day")
    args = parser.parse_args()
    executable = shutil.which("freshclam")
    if not executable:
        raise SystemExit("Install clamav-freshclam, or run this updater inside the backend container")
    database = settings().clamav_database.resolve()
    database.mkdir(parents=True, exist_ok=True)
    # One project updater per database. FreshClam persists CDN cooldowns in freshclam.dat.
    with (database / ".aegis-update.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("A signature updater is already running for this database") from None
        with tempfile.TemporaryDirectory(prefix="aegis-signatures-") as folder:
            config = Path(folder) / "freshclam.conf"
            owner = f"DatabaseOwner {pwd.getpwuid(os.getuid()).pw_name}\n" if os.getuid() == 0 else ""
            config.write_text(
                f"DatabaseDirectory {database}\n{owner}"
                "DatabaseMirror database.clamav.net\nDNSDatabaseInfo current.cvd.clamav.net\n"
                "ConnectTimeout 20\nReceiveTimeout 60\nMaxAttempts 1\nTestDatabases yes\nChecks 6\n"
            )
            command = [executable, "--config-file=" + str(config), "--stdout"]
            if args.daemon:
                command += ["--daemon", "--foreground=true"]
            subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
