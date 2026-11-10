import json

from services.analysis import protection


def test_packer_fingerprint_is_review_evidence_not_malware(tmp_path, monkeypatch):
    p = tmp_path / "sample.apk"
    p.write_bytes(b"fixture")
    monkeypatch.setattr(
        protection,
        "run_tool",
        lambda *args, **kwargs: json.dumps(
            {
                "apkid_version": "3.1.0",
                "files": [
                    {
                        "filename": "/private/quarantine/hash!classes.dex",
                        "matches": {
                            "compiler": ["r8"],
                            "packer": ["Fixture protector"],
                            "anti_vm": ["Build check"],
                        },
                    }
                ],
            }
        ),
    )
    r = protection.inspect(p)
    assert r["status"] == "completed"
    assert {m["category"] for m in r["matches"]} == {"packer", "anti_vm"}
    assert all(m["member"] == "classes.dex" for m in r["matches"])
    assert "score" not in r and "malware" not in r
    assert r["rules_sha256"]


def test_missing_protection_engine_is_visible(tmp_path, monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError("APKiD unavailable")

    monkeypatch.setattr(protection, "run_tool", unavailable)
    r = protection.inspect(tmp_path / "sample.apk")
    assert r["status"] == "unavailable" and r["coverage_warnings"]
