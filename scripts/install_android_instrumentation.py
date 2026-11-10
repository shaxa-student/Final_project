"""Install pinned Frida server into the read-only SDK mount; verify upstream release digest."""

import hashlib
import json
import lzma
import urllib.request
from pathlib import Path

VERSION = "17.24.3"
DIGEST = "44aead87103ab9738771e5eff659640fb6bf566fe83b8629444c1be99f87ce68"
URL = f"https://github.com/frida/frida/releases/download/{VERSION}/frida-server-{VERSION}-android-x86_64.xz"


def main():
    target = Path(__file__).resolve().parents[1] / "var/tools/android-sdk/instrumentation"
    target.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(URL, timeout=120) as response:
        raw = response.read(60 * 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Frida server release digest mismatch")
    server = target / "frida-server"
    server.write_bytes(lzma.decompress(raw))
    server.chmod(0o755)
    (target / "provenance.json").write_text(
        json.dumps(
            {
                "version": VERSION,
                "source": URL,
                "sha256_archive": DIGEST,
                "sha256_binary": hashlib.sha256(server.read_bytes()).hexdigest(),
            },
            indent=2,
        )
        + "\n"
    )
    print("Verified Frida server installed", VERSION)


if __name__ == "__main__":
    main()
