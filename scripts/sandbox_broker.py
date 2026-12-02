"""Private host broker: fixed hardened Docker command, Android VM inside, no caller shell commands."""

import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path("/var/lib/aegis-sandbox")
SDK = Path(os.environ["AEGIS_ANDROID_SDK"])
TOKEN = Path("/etc/aegis-sandbox/token").read_text().strip()
LOCK = threading.Lock()
ADMISSION = threading.Lock()
MAX_FILE = 128 * 1024 * 1024


def write_state(folder, state):
    temporary = folder / "state.tmp"
    temporary.write_text(json.dumps(state))
    temporary.replace(folder / "state.json")


IMAGE = "aegisre-android-sandbox:local"
PHASES = ("baseline", "synthetic-http", "instrumented")
# Phases share no guest state, so each can run in its own identical hardened container.
PARALLEL = os.environ.get("AEGIS_SANDBOX_PARALLEL", "1") != "0"
# Memory ceiling per Android VM container. Three run in parallel, so 5g keeps the peak at
# ~15 GB; the guest itself has 2 GB (hw.ramSize). Raise or lower on hosts with more/less RAM.
VM_MEMORY = os.environ.get("AEGIS_SANDBOX_MEMORY", "5g")
DEADLINE = 900
MAX_OUTPUT = 16 * 1024 * 1024


def guest_command(folder, name, phase=None):
    """The fixed hardened command; identical limits for every phase container."""
    return (
        [
            "docker",
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--device",
            "/dev/kvm",
            "--group-add",
            str(Path("/dev/kvm").stat().st_gid),
            "--memory",
            VM_MEMORY,
            "--cpus",
            "2",
            "--pids-limit",
            "512",
            "--tmpfs",
            "/work:rw,size=10g,uid=10001,gid=10001,mode=700",
            "--tmpfs",
            "/tmp:rw,size=512m,mode=1777",
            "--mount",
            f"type=bind,src={SDK},dst=/sdk,readonly",
            "--mount",
            f"type=bind,src={folder / 'sample'},dst=/input/sample.apk,readonly",
        ]
        + (["-e", "AEGIS_PHASE=" + phase] if phase else [])
        + [IMAGE]
    )


def merge_command(name):
    # Pure JSON transformation: no KVM, SDK, sample or network.
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        name,
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "1g",
        "--cpus",
        "1",
        "--pids-limit",
        "64",
        "--tmpfs",
        "/tmp:rw,size=64m,mode=1777",
        "-e",
        "AEGIS_PHASE=merge",
        IMAGE,
    ]


def remove_containers(job):
    names = subprocess.run(
        ["docker", "ps", "-aq", "--filter", "name=^aegis-android-" + job],
        capture_output=True,
        timeout=30,
        text=True,
    ).stdout.split()
    if names:
        subprocess.run(["docker", "rm", "-f", *names], capture_output=True, timeout=60)


def run_containers(folder, commands):
    """Start all commands at once; wait for all within the shared deadline."""
    running = {}
    try:
        for key, command in commands.items():
            out, err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
            running[key] = (subprocess.Popen(command, stdout=out, stderr=err), out, err)
        deadline = time.monotonic() + DEADLINE
        while any(p.poll() is None for p, _, _ in running.values()):
            if time.monotonic() > deadline:
                remove_containers(folder.name)
                for p, _, _ in running.values():
                    p.wait(timeout=30)
                raise TimeoutError("Android VM observation deadline exceeded")
            time.sleep(1)
        results = {}
        for key, (p, out, err) in running.items():
            out.seek(0)
            err.seek(0)
            results[key] = (p.returncode, out.read(MAX_OUTPUT + 1), err.read(4000).decode(errors="replace"))
        return results
    finally:
        for _, out, err in running.values():
            out.close()
            err.close()


def observe_sequential(folder):
    ((code, raw, error),) = run_containers(
        folder, {"all": guest_command(folder, "aegis-android-" + folder.name)}
    ).values()
    if code or len(raw) > MAX_OUTPUT:
        raise RuntimeError(f"Sandbox exit {code}: {error[-2000:]}")
    return json.loads(raw)


def observe_parallel(folder):
    commands = {p: guest_command(folder, f"aegis-android-{folder.name}-{p}", p) for p in PHASES}
    parts, failures = {}, {}
    for phase, (code, raw, error) in run_containers(folder, commands).items():
        try:
            if code or len(raw) > MAX_OUTPUT:
                raise RuntimeError(f"exit {code}: {error[-1500:]}")
            data = json.loads(raw)
            if data.get("provenance") != "sandbox_phase" or data["part"].get("phase") != phase:
                raise ValueError("invalid phase output")
            parts[phase] = data["part"]
        except (RuntimeError, ValueError, KeyError) as exc:
            failures[phase] = str(exc)
    # Same semantics as sequential mode: baseline and instrumented are mandatory; a failed
    # synthetic-HTTP phase is reported as inconclusive by merge(), never as clean.
    for phase in ("baseline", "instrumented"):
        if phase in failures:
            raise RuntimeError(f"Sandbox {phase} phase failed: {failures[phase][-2000:]}")
    merged = subprocess.run(
        merge_command(f"aegis-android-{folder.name}-merge"),
        input=json.dumps({"parts": parts}).encode(),
        capture_output=True,
        timeout=120,
    )
    if merged.returncode or len(merged.stdout) > MAX_OUTPUT:
        raise RuntimeError("Sandbox merge failed: " + merged.stderr.decode(errors="replace")[-2000:])
    data = json.loads(merged.stdout)
    if "synthetic-http" in failures:
        data["coverage_warnings"].append("Synthetic HTTP phase failed: " + failures["synthetic-http"][-500:])
    return data


def execute(folder):
    with LOCK:
        write_state(folder, {"status": "running"})
        try:
            data = observe_parallel(folder) if PARALLEL else observe_sequential(folder)
            if data.get("provenance") != "sandbox_observed":
                raise ValueError("Invalid VM output")
            data["containment"].update(
                {
                    "container_network": "none",
                    "read_only_root": True,
                    "capabilities_dropped": "ALL",
                    "guest_discarded": True,
                }
            )
            write_state(folder, {"status": "completed", "data": data})
            marker = ROOT / "validated.json"
            if not marker.exists():
                marker.write_text(json.dumps({"job_id": folder.name, "validated_at": time.time()}))
        except Exception as exc:
            write_state(folder, {"status": "failed", "reason": str(exc)[:2400]})
        finally:
            remove_containers(folder.name)
            (folder / "sample").unlink(missing_ok=True)


class Handler(BaseHTTPRequestHandler):
    def authorized(self):
        return hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + TOKEN)

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.authorized():
            return self.reply(401, {"reason": "Unauthorized"})
        if self.path == "/health":
            ready = (
                Path("/dev/kvm").exists()
                and (SDK / "emulator/emulator").is_file()
                and (SDK / "instrumentation/frida-server").is_file()
                and all(
                    (SDK / f"system-images/android-{api}/default/x86_64/system.img").is_file()
                    for api in (28, 36)
                )
                and (ROOT / "validated.json").is_file()
            )
            return self.reply(
                200 if ready else 503,
                {
                    "available": ready,
                    "formats": ["APK"],
                    "engine": "Android isolated VM",
                    "network": "none",
                    "fresh_guest_per_job": True,
                },
            )
        try:
            key = str(uuid.UUID(self.path.removeprefix("/jobs/")))
            state = ROOT / key / "state.json"
            return self.reply(200, json.loads(state.read_text()))
        except (ValueError, OSError):
            return self.reply(404, {"reason": "Unknown job"})

    def do_POST(self):
        with ADMISSION:
            return self.submit()

    def submit(self):
        if not self.authorized():
            return self.reply(401, {"reason": "Unauthorized"})
        try:
            if not self.path.startswith("/jobs/"):
                raise ValueError("Unknown route")
            key = str(uuid.UUID(self.path.removeprefix("/jobs/")))
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_FILE:
                raise ValueError("Invalid sample length")
            folder = ROOT / key
            if folder.exists():
                return self.reply(200, {"id": key, **json.loads((folder / "state.json").read_text())})
            if len(list(ROOT.glob("*/sample"))) >= 8:
                return self.reply(429, {"reason": "Sandbox queue is full"})
            folder.mkdir(mode=0o755)
            self.connection.settimeout(60)
            digest = hashlib.sha256()
            with (folder / "sample").open("xb") as f:
                remaining = length
                while remaining:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("Truncated upload")
                    f.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            if not hmac.compare_digest(digest.hexdigest(), self.headers.get("X-SHA256", "")):
                raise ValueError("Sample checksum mismatch")
            (folder / "sample").chmod(0o444)
            write_state(folder, {"status": "queued", "sha256": digest.hexdigest(), "created_at": time.time()})
            threading.Thread(target=execute, args=(folder,), daemon=True).start()
            return self.reply(202, {"id": key, "status": "queued"})
        except (ValueError, OSError) as exc:
            if "folder" in locals() and folder.exists() and not (folder / "state.json").exists():
                (folder / "sample").unlink(missing_ok=True)
                folder.rmdir()
            return self.reply(400, {"reason": str(exc)[:300]})


if __name__ == "__main__":
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Running VMs do not survive broker restarts as successful jobs. Remove them and mark uncertainty.
    for state in ROOT.glob("*/state.json"):
        if json.loads(state.read_text()).get("status") in {"queued", "running"}:
            remove_containers(state.parent.name)
            write_state(state.parent, {"status": "failed", "reason": "Broker restarted; guest discarded"})
            (state.parent / "sample").unlink(missing_ok=True)
    ThreadingHTTPServer((os.environ.get("AEGIS_SANDBOX_BIND", "172.17.0.1"), 8092), Handler).serve_forever()
