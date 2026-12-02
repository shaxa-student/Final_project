"""Split-APK bundles (.apks/.apkm/.xapk): detection, static view and sandbox install plan."""

import io
import zipfile

from services.analysis import apk_bundle
from services.analysis.android import is_apk
from services.analysis.apk_repair import analysis_view_for
from services.analysis.storage import inspect_zip

DEX = b"dex\n035\0" + b"\0" * 112


def apk(members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return out.getvalue()


def bundle(path, extra=None, abis=("arm64_v8a",)):
    members = {
        "base.apk": apk(
            {
                "AndroidManifest.xml": b"\x03\x00\x08\x00manifest",
                "classes.dex": DEX,
                "resources.arsc": b"base",
            }
        ),
        "split_config.en.apk": apk({"AndroidManifest.xml": b"split", "resources.arsc": b"english"}),
        "split_config.xhdpi.apk": apk({"AndroidManifest.xml": b"split", "res/a.png": b"png"}),
        "split_feature.apk": apk({"AndroidManifest.xml": b"split", "classes.dex": DEX + b"feature"}),
        "info.json": b"{}",
    }
    for abi in abis:
        members[f"split_config.{abi}.apk"] = apk(
            {"AndroidManifest.xml": b"split", f"lib/{abi}/libx.so": b"\x7fELF"}
        )
    members.update(extra or {})
    path.write_bytes(apk(members))
    return path


def test_bundle_is_recognised_as_an_android_app(tmp_path):
    p = bundle(tmp_path / "app.apks")
    assert apk_bundle.is_bundle(p) and is_apk(p)
    assert inspect_zip(p)  # intake accepts it
    plain = tmp_path / "plain.apk"
    plain.write_bytes(apk({"AndroidManifest.xml": b"m", "classes.dex": DEX}))
    assert not apk_bundle.is_bundle(plain)


def test_static_view_merges_split_code_and_native_libraries_only(tmp_path):
    p = bundle(tmp_path / "app.apks")
    view, report = analysis_view_for(p, 1 << 28)
    names = zipfile.ZipFile(view).namelist()
    assert {"AndroidManifest.xml", "classes.dex", "classes2.dex", "lib/arm64_v8a/libx.so"} <= set(names)
    assert zipfile.ZipFile(view).read("resources.arsc") == b"base"  # split resource tables not merged
    assert "res/a.png" not in names
    assert report["bundle"]["base"] == "base.apk" and report["bundle"]["abis"] == ["arm64_v8a"]
    assert report["findings"] == []  # a bundle is not evidence of anything


def test_xapk_base_is_the_largest_apk_when_there_is_no_base_apk(tmp_path):
    names = ["com.example.apk", "config.arm64_v8a.apk"]
    assert (
        apk_bundle.base_name(names, {"com.example.apk": 900, "config.arm64_v8a.apk": 50}) == "com.example.apk"
    )
    assert apk_bundle.split_kind("config.arm64_v8a.apk") == ("abi", "arm64_v8a")
    assert apk_bundle.split_kind("split_config.ru.apk") == ("language", "ru")
    assert apk_bundle.split_kind("split_config.xxhdpi.apk") == ("density", "xxhdpi")


def test_install_plan_takes_one_abi_split_the_guest_can_run():
    names = ["base.apk", "split_config.en.apk", "split_config.arm64_v8a.apk", "split_config.x86_64.apk"]
    assert apk_bundle.choose_install(names, "base.apk", "default") == [
        "base.apk",
        "split_config.en.apk",
        "split_config.x86_64.apk",
    ]
    arm_only = ["base.apk", "split_config.arm64_v8a.apk", "split_config.armeabi_v7a.apk"]
    assert apk_bundle.choose_install(arm_only, "base.apk", "google_apis") == [
        "base.apk",
        "split_config.arm64_v8a.apk",
    ]
    assert apk_bundle.bundle_abis(arm_only) == {"arm64-v8a", "armeabi-v7a"}


def test_arm_only_bundle_selects_the_arm_translation_guest():
    from services.sandbox.android_guest import native_abis, select_guest_profile

    files = [f"lib/{abi}/split.so" for abi in apk_bundle.bundle_abis(["split_config.arm64_v8a.apk"])]
    assert select_guest_profile(24, 34, native_abis(files)) == (30, "google_apis")


def test_sandbox_installs_bundles_with_install_multiple(monkeypatch, tmp_path):
    from services.sandbox import android_guest

    calls = []

    def fake_adb(*args, **_):
        calls.append(args)
        return "Success"

    monkeypatch.setattr(android_guest, "adb", fake_adb)
    monkeypatch.setattr(android_guest, "INSTALL_FILES", ["/work/bundle/000.apk", "/work/bundle/001.apk"])
    assert android_guest.install_sample("com.example", "x")[0] == "com.example"
    assert calls[-1][:3] == ("install-multiple", "-r", "-g") and calls[-1][3:] == (
        "/work/bundle/000.apk",
        "/work/bundle/001.apk",
    )


def test_extract_never_uses_archive_names_as_paths(tmp_path):
    p = bundle(tmp_path / "app.apks")
    paths, base = apk_bundle.extract(p, tmp_path / "out")
    assert base == "base.apk"
    assert all(path.parent == tmp_path / "out" and path.name.endswith(".apk") for path in paths.values())
