import time
from pathlib import Path

import pytest

from services.analysis import antivirus
from services.analysis.extract import score


def test_antivirus_detected_exit_and_signature_provenance(tmp_path, monkeypatch):
    (tmp_path / "daily.cvd").write_bytes(b"ClamAV-VDB:fixture-only:1:1")
    monkeypatch.setattr(antivirus.settings(), "clamav_database", tmp_path)
    monkeypatch.setattr(antivirus.shutil, "which", lambda _: "/usr/bin/clamscan")
    calls = []

    def run(args, cwd, **kwargs):
        calls.append((args, kwargs))
        return "ClamAV contract fixture" if "--version" in args else "/sample: Test.Signature FOUND\n"

    monkeypatch.setattr(antivirus, "run_tool", run)
    result = antivirus.scan(Path("/sample"))
    assert result["detections"] == ["Test.Signature"]
    assert result["status"] == "detected"
    assert result["databases"][0]["file"] == "daily.cvd"
    assert calls[-1][1]["accepted_codes"] == (0, 1)
    assert "--remove" not in calls[-1][0]
    assert score({}, {}, result)["score"] == 85


def test_scan_limits_are_not_malware_detection(tmp_path, monkeypatch):
    (tmp_path / "daily.cvd").write_bytes(b"ClamAV-VDB:fixture-only:1:1")
    monkeypatch.setattr(antivirus.settings(), "clamav_database", tmp_path)
    monkeypatch.setattr(antivirus.shutil, "which", lambda _: "/usr/bin/clamscan")
    monkeypatch.setattr(
        antivirus,
        "run_tool",
        lambda *args, **kwargs: "/sample: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n",
    )
    result = antivirus.scan(Path("/sample"))
    assert result["detections"] == []
    assert result["status"] == "incomplete"
    assert result["limits_hit"]
    assert score({}, {}, result)["score"] == 0


@pytest.mark.parametrize("label", ["Heuristics.Encrypted.Zip", "Heuristics.Broken.Executable"])
def test_uninspected_contents_are_not_malware(tmp_path, monkeypatch, label):
    (tmp_path / "daily.cvd").write_bytes(b"ClamAV-VDB:fixture-only:1:1")
    monkeypatch.setattr(antivirus.settings(), "clamav_database", tmp_path)
    monkeypatch.setattr(antivirus.shutil, "which", lambda _: "/usr/bin/clamscan")
    monkeypatch.setattr(antivirus, "run_tool", lambda *a, **kw: f"/sample: {label} FOUND\n")
    result = antivirus.scan(Path("/sample"))
    assert result["status"] == "incomplete"
    assert result["uninspected"] == [label]
    assert not result["detections"]
    assert score({}, {}, result)["score"] == 0


@pytest.mark.parametrize("age,state", [(1, "current"), (73, "stale"), (-2, "unknown")])
def test_signature_age_uses_database_publication_time(tmp_path, monkeypatch, age, state):
    timestamp = int(time.time() - age * 3600)
    (tmp_path / "daily.cvd").write_text(f"ClamAV-VDB:date:123:10:90:hash:signature:builder:{timestamp}")
    monkeypatch.setattr(antivirus.settings(), "clamav_database", tmp_path)
    result = antivirus.database_status()
    assert result["freshness"] == state
    assert result["age_hours"] == pytest.approx(age, abs=0.01)


def test_stale_signature_no_match_is_incomplete(tmp_path, monkeypatch):
    (tmp_path / "main.cvd").write_text("ClamAV-VDB:fixture-only:1:1")
    monkeypatch.setattr(antivirus.settings(), "clamav_database", tmp_path)
    monkeypatch.setattr(antivirus.shutil, "which", lambda _: "/usr/bin/clamscan")
    monkeypatch.setattr(antivirus, "run_tool", lambda *a, **kw: "/sample: OK\n")
    result = antivirus.scan(Path("/sample"))
    assert result["status"] == "incomplete"
    assert result["signature_freshness"] == "unknown"
