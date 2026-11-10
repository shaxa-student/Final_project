"""Build our harmless encryption/delay fixture using verified Android build tools."""

import subprocess
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "var/android-probe"
SDK = ROOT / "var/tools/android-build"
TOOLS = SDK / "android-16"
JAR = SDK / "android-36/android.jar"
SOURCE = ROOT / "fixtures/android-probe"


def run(command):
    subprocess.run([str(x) for x in command], check=True, cwd=BUILD)


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    for name in ["payload", "app", "payload-dex", "app-dex"]:
        (BUILD / name).mkdir(exist_ok=True)
    for label, source in [("payload", "Payload.java"), ("app", "Probe.java")]:
        run(
            ["javac", "-source", "8", "-target", "8", "-classpath", JAR, "-d", BUILD / label, SOURCE / source]
        )
        run(
            [
                TOOLS / "d8",
                "--min-api",
                "26",
                "--lib",
                JAR,
                "--output",
                BUILD / (label + "-dex"),
                *sorted((BUILD / label).rglob("*.class")),
            ]
        )
    data = (BUILD / "payload-dex/classes.dex").read_bytes()
    padding = PKCS7(128).padder()
    data = padding.update(data) + padding.finalize()
    encryptor = Cipher(algorithms.AES(b"aegis-lab-key-12"), modes.ECB()).encryptor()
    encrypted = encryptor.update(data) + encryptor.finalize()
    run(
        [
            TOOLS / "aapt2",
            "link",
            "-I",
            JAR,
            "--manifest",
            SOURCE / "AndroidManifest.xml",
            "-o",
            BUILD / "unsigned.apk",
        ]
    )
    with zipfile.ZipFile(BUILD / "unsigned.apk", "a") as archive:
        archive.write(BUILD / "app-dex/classes.dex", "classes.dex")
        archive.writestr("assets/payload.bin", encrypted)
    if not (BUILD / "lab.keystore").exists():
        run(
            [
                "keytool",
                "-genkeypair",
                "-keystore",
                BUILD / "lab.keystore",
                "-alias",
                "lab",
                "-storepass",
                "local-fixture-only",
                "-keypass",
                "local-fixture-only",
                "-dname",
                "CN=Aegis Lab Fixture",
                "-keyalg",
                "RSA",
                "-validity",
                "3650",
            ]
        )
    run([TOOLS / "zipalign", "-f", "4", BUILD / "unsigned.apk", BUILD / "aligned.apk"])
    run(
        [
            TOOLS / "apksigner",
            "sign",
            "--ks",
            BUILD / "lab.keystore",
            "--ks-pass",
            "pass:local-fixture-only",
            "--out",
            BUILD / "probe.apk",
            BUILD / "aligned.apk",
        ]
    )
    run([TOOLS / "apksigner", "verify", BUILD / "probe.apk"])
    print("Built harmless delay/decryption fixture", BUILD / "probe.apk")


if __name__ == "__main__":
    main()
