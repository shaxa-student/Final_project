"""Bounded subprocess execution. No shell and no execution of submitted binaries."""

import json
import os
import signal
import subprocess
import tempfile
from pathlib import Path

from apps.api.aegis.config import ROOT, settings


class Unavailable(Exception):
    pass


class Unsupported(Exception):
    pass


def run_tool(
    args: list[str],
    cwd: Path,
    timeout: int | None = None,
    memory_mb: int = 4096,
    accepted_codes: tuple[int, ...] = (0,),
) -> str:
    timeout = timeout or settings().analyzer_timeout
    # prlimit applies limits before the analyzer starts without unsafe preexec_fn in threaded workers.
    command = [
        "prlimit",
        f"--as={memory_mb * 1024 * 1024}",
        f"--cpu={timeout + 5}",
        "--fsize=67108864",
        "--nofile=512",
        "--",
        *args,
    ]
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=output,
            stderr=errors,
            start_new_session=True,
            env={
                **os.environ,
                "MALLOC_ARENA_MAX": "2",
                "PYTHONPATH": str(ROOT),
                "XDG_CACHE_HOME": str(cwd / ".cache"),
                "JAVA_TOOL_OPTIONS": f"-Duser.home={cwd} -Djava.io.tmpdir={cwd} -XX:ActiveProcessorCount=2",
            },
        )
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise TimeoutError(f"Analyzer exceeded {timeout}s") from None
        output.seek(0)
        errors.seek(0)
        result = output.read(64 * 1024 * 1024 + 1)
        if len(result) > 64 * 1024 * 1024:
            raise ValueError("Analyzer output exceeded limit")
        if process.returncode not in accepted_codes:
            raise RuntimeError(
                f"Analyzer exit {process.returncode}: " + errors.read(2000).decode(errors="replace")
            )
        return result.decode(errors="replace")


def json_tool(args: list[str], cwd: Path, timeout=None):
    return json.loads(run_tool(args, cwd, timeout))
