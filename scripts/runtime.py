"""Manage project-owned development services without changing unrelated services."""

import argparse
import ipaddress
import os
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import psutil
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]

# Memory ceiling per service (cgroup, via systemd-run). A service that exceeds it is stopped by
# the kernel on its own; the desktop and the other services keep running. Override any value
# in .env, e.g. AEGIS_MEMORY_WORKER=10G. Sandbox VMs are limited separately by the broker.
MEMORY_LIMITS = {
    "api": "1G",
    "web": "1G",
    "worker": "8G",
    "beat": "512M",
    "ollama": "6G",
    "ollama-bridge": "256M",
    "bot": "1G",
}


def limited(name, command):
    """Wrap `command` in a memory-limited systemd scope when the host supports it."""
    config = {**dotenv_values(ROOT / ".env"), **os.environ}
    limit = config.get("AEGIS_MEMORY_" + name.upper().replace("-", "_"), MEMORY_LIMITS.get(name))
    if not limit or limit == "0" or not shutil.which("systemd-run"):
        return command
    return [
        "systemd-run",
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "-p",
        f"MemoryMax={limit}",
        "-p",
        "MemorySwapMax=512M",
        *command,
    ]


def start(name, command, env=None):
    pidfile = ROOT / f"var/run/{name}.pid"
    if pidfile.exists():
        try:
            os.kill(int(pidfile.read_text()), 0)
            print(name, "already running")
            return
        except ProcessLookupError:
            pass
    (ROOT / "var/run").mkdir(parents=True, exist_ok=True)
    (ROOT / "var/log").mkdir(exist_ok=True)
    with (ROOT / f"var/log/{name}.log").open("ab") as output:
        process = subprocess.Popen(
            limited(name, command),
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            start_new_session=True,
            env={
                **os.environ,
                "PATH": str(ROOT / ".venv/bin") + ":" + os.environ["PATH"],
                "NEXT_TELEMETRY_DISABLED": "1",
                "PYTHONPATH": str(ROOT),
                **(env or {}),
            },
        )
    pidfile.write_text(str(process.pid))
    print(name, "started", process.pid)


def stop(name):
    pidfile = ROOT / f"var/run/{name}.pid"
    if not pidfile.exists():
        return
    try:
        process = psutil.Process(int(pidfile.read_text()))
        children = process.children(recursive=True)
        process.terminate()
        try:
            process.wait(timeout=8)
        except psutil.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        for child in children:
            if child.is_running():
                try:
                    child.terminate()
                except psutil.NoSuchProcess:
                    pass
        _, alive = psutil.wait_procs(children, timeout=3)
        for child in alive:
            child.kill()
    except (ProcessLookupError, psutil.NoSuchProcess):
        pass
    pidfile.unlink(missing_ok=True)
    print(name, "stopped")


def start_ollama_bridge():
    config = {**dotenv_values(ROOT / ".env"), **os.environ}
    if config.get("OLLAMA_BRIDGE_BIND"):
        address = ipaddress.IPv4Address(config["OLLAMA_BRIDGE_BIND"])
        network = ipaddress.IPv4Network(config["OLLAMA_BRIDGE_NETWORK"])
        if not address.is_private or address not in network:
            raise ValueError("Ollama bridge must use a private address within the allowed Docker network")
        start(
            "ollama-bridge",
            [
                "socat",
                f"TCP4-LISTEN:11435,bind={address},reuseaddr,fork,range={network}",
                "TCP4:127.0.0.1:11434",
            ],
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["up", "down", "restart"])
    args = parser.parse_args()
    names = ["api", "web", "worker", "beat", "bot", "ollama-bridge", "ollama"]
    if args.action in ["up", "restart"]:
        # Fail before stopping active services if the database cannot be upgraded.
        subprocess.run([str(ROOT / ".venv/bin/alembic"), "upgrade", "head"], cwd=ROOT, check=True)
    if args.action in ["down", "restart"]:
        for name in names:
            if args.action == "restart" and name == "ollama":
                continue
            stop(name)
    if args.action in ["up", "restart"]:
        start_ollama_bridge()
        start(
            "api",
            [
                str(ROOT / ".venv/bin/uvicorn"),
                "apps.api.aegis.api:app",
                "--host",
                "127.0.0.1",
                "--port",
                "8000",
            ],
        )
        start(
            "web",
            [
                "node",
                str(ROOT / "apps/web/node_modules/next/dist/bin/next"),
                "start",
                str(ROOT / "apps/web"),
                "-H",
                "127.0.0.1",
            ],
        )
        start(
            "worker",
            [
                str(ROOT / ".venv/bin/celery"),
                "-A",
                "services.worker.celery_app:celery",
                "worker",
                "-Q",
                "static,ai,enrichment,reports,sandbox,celery",
                "--concurrency=2",
                "--loglevel=INFO",
            ],
        )
        start(
            "beat",
            [
                str(ROOT / ".venv/bin/celery"),
                "-A",
                "services.worker.celery_app:celery",
                "beat",
                "--schedule",
                str(ROOT / "var/celerybeat"),
                "--loglevel=INFO",
            ],
        )
        # Telegram bot (services/telegram/bot.py): only when a token is configured.
        if ({**dotenv_values(ROOT / ".env"), **os.environ}.get("TELEGRAM_BOT_TOKEN") or "").strip():
            start("bot", [str(ROOT / ".venv/bin/python"), "-m", "services.telegram.bot"])
        if (ROOT / "var/tools/bin/ollama").exists():
            start(
                "ollama",
                [str(ROOT / "var/tools/bin/ollama"), "serve"],
                {
                    "OLLAMA_HOST": "127.0.0.1:11434",
                    "OLLAMA_MODELS": str(ROOT / "var/models"),
                    "OLLAMA_NO_CLOUD": "1",
                    "OLLAMA_NUM_PARALLEL": "1",
                    "OLLAMA_MAX_LOADED_MODELS": "1",
                    # Fixed context for every client: a 32k request from another tool would
                    # otherwise grow the model to ~7.5 GB.
                    "OLLAMA_CONTEXT_LENGTH": "8192",
                    # Integrated GPU offload (Vulkan). Measured on this host: 3.2k-token prompt
                    # 34.9 -> 81.7 tok/s, generation 5.5 -> 6.4 tok/s. Opt-in via .env.
                    # Off by default: on this i915 iGPU, llama-server caused repeated GPU hangs
                    # (kernel "GPU HANG ... in llama-server"), one of which froze the desktop.
                    "OLLAMA_IGPU_ENABLE": {**dotenv_values(ROOT / ".env"), **os.environ}.get(
                        "OLLAMA_IGPU_ENABLE", "0"
                    ),
                },
            )

        deadline = time.monotonic() + 45
        for name, url in [
            ("api", "http://127.0.0.1:8000/api/v1/health/ready"),
            ("web", "http://127.0.0.1:3000"),
        ]:
            while time.monotonic() < deadline:
                try:
                    if httpx.get(url, timeout=2, trust_env=False).status_code == 200:
                        print(name, "ready", url)
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.5)
            else:
                raise SystemExit(f"{name} did not become ready; inspect var/log/{name}.log")


if __name__ == "__main__":
    main()
