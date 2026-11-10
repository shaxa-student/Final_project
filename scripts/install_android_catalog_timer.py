"""Install daily Android hash-metadata refresh for the shared native/Compose catalog."""

import os
import pwd
import subprocess
from pathlib import Path


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to install the systemd refresh timer")
    root = Path(__file__).resolve().parents[1]
    owner = pwd.getpwuid(root.stat().st_uid).pw_name
    target = root / "var/tools/reputation"
    if not target.is_dir():
        raise SystemExit("Import the catalog once as the workspace owner before installing this timer")
    units = Path("/etc/systemd/system")
    (units / "aegis-android-catalog.service").write_text(
        "[Unit]\nDescription=Refresh public Android malware hash metadata\nAfter=network-online.target\n"
        "[Service]\nType=oneshot\n"
        f"User={owner}\nWorkingDirectory={root}\n"
        f"ExecStart={root}/.venv/bin/python -m scripts.update_android_reputation\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=read-only\n"
        f"ReadWritePaths={target}\nMemoryMax=1G\nTimeoutStartSec=1800\n"
    )
    (units / "aegis-android-catalog.timer").write_text(
        "[Unit]\nDescription=Daily Android reputation refresh\n[Timer]\n"
        "OnCalendar=*-*-* 03:20:00\nRandomizedDelaySec=1800\nPersistent=true\n"
        "[Install]\nWantedBy=timers.target\n"
    )
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "aegis-android-catalog.timer"], check=True)
    print("Daily metadata refresh installed; failed updates retain the previous catalog")


if __name__ == "__main__":
    main()
