"""Install the fixed-command local broker after SDK and image validation. Run with sudo."""

import os
import secrets
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to install the root-owned broker service")
    sdk = ROOT / "var/tools/android-sdk"
    if not (sdk / "emulator/emulator").is_file() or not Path("/dev/kvm").exists():
        raise SystemExit("Verified Android SDK and /dev/kvm are required")
    subprocess.run(
        ["docker", "image", "inspect", "aegisre-android-sandbox:local"], check=True, stdout=subprocess.DEVNULL
    )
    config = Path("/etc/aegis-sandbox")
    config.mkdir(mode=0o700, exist_ok=True)
    token = config / "token"
    if not token.exists():
        token.write_text(secrets.token_urlsafe(48))
    token.chmod(0o600)
    target = Path("/opt/aegis-sandbox")
    target.mkdir(mode=0o755, exist_ok=True)
    shutil.copyfile(ROOT / "scripts/sandbox_broker.py", target / "broker.py")
    (target / "broker.py").chmod(0o644)
    Path("/etc/systemd/system/aegis-android-sandbox.service").write_text(
        "[Unit]\nDescription=Aegis isolated Android VM broker\nAfter=docker.service\nRequires=docker.service\n"
        "[Service]\nType=simple\nUser=root\nExecStart=/usr/bin/python3 /opt/aegis-sandbox/broker.py\n"
        f"Environment=AEGIS_ANDROID_SDK={sdk}\n"
        "Restart=on-failure\nUMask=0077\n[Install]\nWantedBy=multi-user.target\n"
    )
    env = ROOT / ".env"
    values = {
        "LOCAL_SANDBOX_URL": "http://172.17.0.1:8092",
        "LOCAL_SANDBOX_TOKEN": token.read_text().strip(),
        "OFFLINE_MODE": "false",
    }
    text = "\n".join(line for line in env.read_text().splitlines() if line.partition("=")[0] not in values)
    env.write_text(text + "\n" + "\n".join(k + "=" + v for k, v in values.items()) + "\n")
    env.chmod(0o600)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "aegis-android-sandbox"], check=True)
    subprocess.run(["systemctl", "restart", "aegis-android-sandbox"], check=True)
    print("Android broker installed; credentials stored privately. Restart API and workers.")


if __name__ == "__main__":
    main()
