import subprocess

import pytest

from services.sandbox import scenarios as m


def clock(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(m.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(m.time, "sleep", lambda n: now.__setitem__(0, now[0] + n))
    return now


def test_boot_completed_before_storage_mount(monkeypatch, tmp_path):
    clock(monkeypatch)
    calls = []
    replies = iter(["", "", "AEGIS_STORAGE_READY\n"])

    def adb(*a, **kw):
        calls.append((a, kw))
        return next(replies) if a[0] == "shell" else ""

    hashes = m.prepare(adb, tmp_path)
    assert len(calls) == 6 and len(hashes) == 3
    assert all(c[0][0] == "shell" for c in calls[:3])
    assert all(c[0][0] == "push" for c in calls[3:])


def test_storage_never_mounts_does_not_push_or_complete(monkeypatch, tmp_path):
    now = clock(monkeypatch)
    calls = []

    def adb(*a, **kw):
        calls.append(a)
        return ""

    with pytest.raises(TimeoutError, match="shared storage"):
        m.prepare(adb, tmp_path)
    assert now[0] == 30 and all(c[0] == "shell" for c in calls)


def test_temporary_adb_timeout_is_bounded(monkeypatch):
    now = clock(monkeypatch)

    def adb(*a, **kw):
        raise subprocess.TimeoutExpired("adb", 3)

    with pytest.raises(TimeoutError, match="shared storage"):
        m.wait_for_storage(adb, seconds=4)
    assert now[0] == 4


def test_readiness_requires_file_creation_not_only_mkdir(monkeypatch, tmp_path):
    # API 36 guests allow mkdir several seconds before files may be created.
    clock(monkeypatch)
    probes = []

    def adb(*a, **kw):
        if a[0] == "shell":
            probes.append(a[1])
            return "AEGIS_STORAGE_READY"
        return ""

    m.prepare(adb, tmp_path)
    assert "> /sdcard/Download/AegisFixtures/.aegis-probe" in probes[0]
    assert "rm /sdcard/Download/AegisFixtures/.aegis-probe" in probes[0]
