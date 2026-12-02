"""Broker orchestration with a fake `docker` binary; the merge step runs the real merge code."""

import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from tests.unit.test_sandbox_merge import parts

REPO = Path(__file__).resolve().parents[2]

FAKE_DOCKER = r"""#!{python}
import json, os, subprocess, sys, time
args = sys.argv[1:]
log = os.environ["FAKE_LOG"]
with open(log, "a") as f:
    f.write(json.dumps(args) + "\n")
if args[0] == "ps":
    sys.exit(0)
if args[0] == "rm":
    sys.exit(0)
phase = next((a.split("=", 1)[1] for a in args if a.startswith("AEGIS_PHASE=")), None)
if phase == "merge":
    env = {{**os.environ, "AEGIS_PHASE": "merge", "PYTHONPATH": "{repo}"}}
    sys.exit(subprocess.run([sys.executable, "{repo}/services/sandbox/android_guest.py"], env=env).returncode)
time.sleep(float(os.environ.get("FAKE_SLEEP", "1")))
if phase in os.environ.get("FAKE_FAIL", "").split(","):
    sys.stderr.write("emulator exploded in " + phase)
    sys.exit(1)
part = json.loads(os.environ["FAKE_PARTS"]).get(phase)
if part is None:
    sys.exit(3)
print(json.dumps({{"provenance": "sandbox_phase", "part": part}}))
"""


@pytest.fixture
def broker(tmp_path, monkeypatch):
    fake = tmp_path / "bin/docker"
    fake.parent.mkdir()
    fake.write_text(FAKE_DOCKER.format(python=sys.executable, repo=REPO))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(fake.parent) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "docker.log"))
    monkeypatch.setenv("FAKE_PARTS", json.dumps(parts()))
    source = (REPO / "scripts/sandbox_broker.py").read_text()
    source = source.replace('Path("/etc/aegis-sandbox/token").read_text().strip()', '"test-token"')
    source = source.replace('ROOT = Path("/var/lib/aegis-sandbox")', f'ROOT = Path("{tmp_path}/state")')
    source = source.split('if __name__ == "__main__":')[0]
    monkeypatch.setenv("AEGIS_ANDROID_SDK", str(tmp_path / "sdk"))
    namespace: dict = {"__name__": "broker_under_test"}
    exec(compile(source, "sandbox_broker.py", "exec"), namespace)
    job = tmp_path / "state/0f6b2c1e-1111-4222-8333-944445555666"
    job.mkdir(parents=True)
    (job / "sample").write_bytes(b"apk")
    return namespace, job, tmp_path / "docker.log"


def calls(log):
    return [json.loads(line) for line in log.read_text().splitlines()]


def test_parallel_phases_run_concurrently_and_merge(broker, monkeypatch):
    ns, job, log = broker
    monkeypatch.setenv("FAKE_SLEEP", "2")
    started = time.monotonic()
    ns["execute"](job)
    elapsed = time.monotonic() - started
    state = json.loads((job / "state.json").read_text())
    assert state["status"] == "completed", state
    assert elapsed < 5, elapsed  # three 2-second phases in parallel, not 6+ seconds in sequence
    data = state["data"]
    assert data["info"]["execution"] == "parallel_containers"
    assert data["containment"]["guest_discarded"] is True
    runs = [c for c in calls(log) if c[0] == "run"]
    phases = sorted(a.split("=", 1)[1] for c in runs for a in c if a.startswith("AEGIS_PHASE="))
    assert phases == ["baseline", "instrumented", "merge", "synthetic-http"]
    for c in runs:  # every container keeps the hardening flags
        assert {"--network", "none"} <= set(c) and "--read-only" in c and "ALL" in c
        assert "no-new-privileges" in c
    guests = [c for c in runs if "AEGIS_PHASE=merge" not in c]
    assert ns["VM_MEMORY"] == "5g" and all("/dev/kvm" in c and "5g" in c for c in guests)
    merge = next(c for c in runs if "AEGIS_PHASE=merge" in c)
    assert "/dev/kvm" not in merge and not any("dst=/input" in a for a in merge)
    assert not (job / "sample").exists()  # sample removed after the job


@pytest.mark.parametrize("phase", ["baseline", "instrumented"])
def test_mandatory_phase_failure_fails_the_job(broker, monkeypatch, phase):
    ns, job, _ = broker
    monkeypatch.setenv("FAKE_FAIL", phase)
    ns["execute"](job)
    state = json.loads((job / "state.json").read_text())
    assert state["status"] == "failed"
    assert f"{phase} phase failed" in state["reason"] and "emulator exploded" in state["reason"]


def test_failed_simulation_phase_is_inconclusive_not_clean(broker, monkeypatch):
    ns, job, _ = broker
    monkeypatch.setenv("FAKE_FAIL", "synthetic-http")
    ns["execute"](job)
    state = json.loads((job / "state.json").read_text())
    assert state["status"] == "completed"
    assert state["data"]["scenarios"]["network_simulation"]["status"] == "inconclusive"
    assert any("Synthetic HTTP phase failed" in w for w in state["data"]["coverage_warnings"])


def test_sequential_mode_is_still_available(broker, monkeypatch):
    ns, job, log = broker
    merged = __import__("services.sandbox.android_guest", fromlist=["merge"]).merge(parts())
    fake = Path(os.environ["PATH"].split(os.pathsep)[0]) / "docker"
    fake.write_text(
        f"#!{sys.executable}\nimport sys\nif sys.argv[1]=='run': print({json.dumps(json.dumps(merged))})\n"
    )
    ns["PARALLEL"] = False
    ns["execute"](job)
    state = json.loads((job / "state.json").read_text())
    assert state["status"] == "completed"
    assert state["data"]["info"]["execution"] == "sequential"
