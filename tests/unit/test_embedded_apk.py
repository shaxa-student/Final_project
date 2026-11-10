import io
import zipfile

from services.analysis.embedded_apk import inspect


def apk_bytes():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("AndroidManifest.xml", b"inert fixture manifest")
        z.writestr("classes.dex", b"dex\n035\x00inert fixture")
    return out.getvalue()


def run(member="res/raw/image.png", depth=0, elevated=False, packages=0):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(member, apk_bytes())
    called = []

    def analyze(path, **kwargs):
        called.append((path.read_bytes(), kwargs))
        return {
            "manifest": {"package": "fixture"},
            "behavior_findings": [{"id": "fixture.behavior", "points": 75}] if elevated else [],
            "learned_classifier": {"detected": False},
            "known_malware": {"detected": True},
            "coverage_warnings": [],
        }

    with zipfile.ZipFile(io.BytesIO(out.getvalue())) as z:
        result = inspect(z, z.infolist(), depth, {"bytes": 0, "packages": packages, "seen": set()}, analyze)
    return result, called


def test_nested_apk_identification_uses_magic_not_name():
    for name in ["res/raw/image.png", "lib/arm64-v8a/fake.so", "assets/fake.dex"]:
        (records, findings, warnings), called = run(name, elevated=True)
        assert len(called) == len(records) == len(findings) == 1
        assert called[0][0] == apk_bytes()
        assert records[0]["member"] == name
        assert not warnings


def test_reputation_alone_does_not_become_independent_nested_detection():
    (records, findings, warnings), called = run()
    assert called and records and not findings and not warnings


def test_nested_depth_and_count_limits_remain_explicit():
    for options in [{"depth": 2}, {"packages": 4}]:
        (records, findings, warnings), called = run(**options)
        assert not called and not records and not findings
        assert "budget reached" in warnings[0]
