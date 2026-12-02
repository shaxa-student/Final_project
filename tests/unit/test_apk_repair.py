"""Tolerant APK reader: synthetic malformed archives (no real malware involved)."""

import struct
import zipfile

import pytest

from services.analysis import apk_repair
from services.analysis.storage import inspect_zip


def axml(body=b"", padding=0):
    """Minimal binary-XML manifest: string pool, start/end namespace, then optional padding."""
    pool = struct.pack("<HHI", 0x0001, 28, 28) + b"\0" * 20
    ns = struct.pack("<HHI", 0x0100, 16, 24) + b"\0" * 16
    end = struct.pack("<HHI", 0x0101, 16, 24) + b"\0" * 16
    chunks = pool + ns + body + end
    blob = b"\x03\x00\x08\x00" + struct.pack("<I", 8 + len(chunks) + padding) + chunks + b"\x99" * padding
    return blob


def build(path, members, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression=compression) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def patch_entries(path, name, *, flag=None, method=None, crc=None, csize=None, local_method=None):
    """Rewrite central/local header fields of one entry in place."""
    data = bytearray(path.read_bytes())
    eocd = data.rfind(b"PK\x05\x06")
    count, _size, pos = struct.unpack("<HII", data[eocd + 10 : eocd + 20])
    for _ in range(count):
        nlen, elen, clen = struct.unpack("<HHH", data[pos + 28 : pos + 34])
        lho = struct.unpack("<I", data[pos + 42 : pos + 46])[0]
        if data[pos + 46 : pos + 46 + nlen] == name.encode():
            if flag is not None:
                struct.pack_into("<H", data, pos + 8, flag)
                struct.pack_into("<H", data, lho + 6, flag)
            if method is not None:
                struct.pack_into("<H", data, pos + 10, method)
                struct.pack_into("<H", data, lho + 8, method if local_method is None else local_method)
            if crc is not None:
                struct.pack_into("<I", data, pos + 16, crc)
                struct.pack_into("<I", data, lho + 14, crc)
            if csize is not None:
                struct.pack_into("<I", data, pos + 20, csize)
                struct.pack_into("<I", data, lho + 18, csize)
        pos += 46 + nlen + elen + clen
    path.write_bytes(bytes(data))


DEX = b"dex\n035\0" + b"\0" * 24 + struct.pack("<I", 120) + b"\0" * 84


def test_clean_apk_is_not_repaired(tmp_path):
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": axml(), "classes.dex": DEX})
    assert not apk_repair.needs_repair(p)
    view, report = apk_repair.analysis_view_for(p, 1 << 28)
    assert view == p and report is None


def test_false_encryption_flag_and_garbage_method_are_recovered_exactly(tmp_path):
    manifest = axml()
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": manifest, "classes.dex": DEX})
    patch_entries(p, "AndroidManifest.xml", flag=0x0809, method=64160, local_method=36214)
    with pytest.raises(Exception):
        zipfile.ZipFile(p).read("AndroidManifest.xml")
    entries, anomalies = apk_repair.read_archive(p, 1 << 28)
    assert dict(entries)["AndroidManifest.xml"] == manifest
    assert {"false_encryption_flag", "invalid_compression_method", "header_method_mismatch"} <= set(anomalies)
    report = apk_repair.repaired_view(p, tmp_path / "view.apk", 1 << 28)
    assert report["findings"][0]["id"] == "android.malformed_archive"
    assert zipfile.ZipFile(tmp_path / "view.apk").read("AndroidManifest.xml") == manifest


def test_stored_entry_with_falsified_crc_and_size_needs_self_consistent_content(tmp_path):
    manifest = axml(b"\0" * 120)
    p = build(
        tmp_path / "a.apk", {"AndroidManifest.xml": manifest, "junk.bin": b"x" * 200}, zipfile.ZIP_STORED
    )
    patch_entries(p, "AndroidManifest.xml", method=45738, crc=0x12345678, csize=10)
    patch_entries(p, "junk.bin", method=45738, crc=0x12345678, csize=10)
    entries, anomalies = apk_repair.read_archive(p, 1 << 28)
    names = dict(entries)
    assert names["AndroidManifest.xml"] == manifest  # its own header states the exact length
    assert "junk.bin" not in names  # unverifiable bytes are never guessed
    assert anomalies["falsified_crc"] == 1


def test_padded_manifest_is_trimmed_in_the_view_only(tmp_path):
    manifest = axml(padding=5_000_000)
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": manifest, "classes.dex": DEX})
    patch_entries(p, "classes.dex", flag=0x0001)
    report = apk_repair.repaired_view(p, tmp_path / "view.apk", 1 << 28)
    kept = zipfile.ZipFile(tmp_path / "view.apk").read("AndroidManifest.xml")
    assert report["manifest_trimmed"]["original_bytes"] == len(manifest)
    assert kept == apk_repair.trim_manifest(manifest) and struct.unpack("<I", kept[4:8])[0] == len(kept)
    assert "padded_manifest" in report["anomalies"]


def test_weak_oddities_alone_score_nothing():
    findings, notes = apk_repair.evidence({"declared_size_mismatch": 3, "duplicate_entry_name": 1})
    assert findings == [] and len(notes) == 2


def test_tolerant_intake_still_enforces_path_and_bomb_policy(tmp_path):
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": axml(), "../../escape": b"x"})
    patch_entries(p, "AndroidManifest.xml", flag=0x0001)
    # Decoy/traversal names in a real APK are skipped (never extracted) and recorded as tampering.
    assert {e["filename"] for e in inspect_zip(p)} == {"AndroidManifest.xml"}
    assert "decoy_entry_names" in apk_repair.read_archive(p, 1 << 28)[1]
    plain = build(tmp_path / "plain.zip", {"../../escape": b"x"})
    with pytest.raises(ValueError, match="Unsafe"):
        inspect_zip(plain)  # no recoverable APK: the strict policy error stands
    bomb = build(tmp_path / "b.apk", {"AndroidManifest.xml": axml(), "pad": b"0" * 2_000_000})
    patch_entries(bomb, "pad", flag=0x0001)
    entries, anomalies = apk_repair.read_archive(bomb, 1 << 28)
    assert "pad" not in dict(entries) and anomalies["compression_ratio_padding"] == 1
    with pytest.raises(apk_repair.ArchiveError, match="expansion"):
        apk_repair.read_archive(bomb, 1_000)


def test_malformed_apk_is_recognised_and_accepted_at_intake(tmp_path):
    from services.analysis.android import is_apk

    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": axml(), "classes.dex": DEX})
    patch_entries(p, "classes.dex", method=999)
    assert is_apk(p)
    assert {e["filename"] for e in inspect_zip(p)} == {"AndroidManifest.xml", "classes.dex"}


def test_analysis_view_is_cached_and_versioned(tmp_path):
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": axml(), "classes.dex": DEX})
    patch_entries(p, "classes.dex", flag=0x0001)
    view, report = apk_repair.analysis_view_for(p, 1 << 28)
    assert view.exists() and report["version"] == apk_repair.REPAIR_VERSION
    again, cached = apk_repair.analysis_view_for(p, 1 << 28)
    assert again == view and cached == report


def test_hugely_padded_manifest_is_streamed_and_trimmed(tmp_path, monkeypatch):
    monkeypatch.setattr(apk_repair, "MANIFEST_PREFIX", 100_000)
    manifest = axml(padding=3_000_000)
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": manifest, "classes.dex": DEX})
    assert apk_repair.needs_repair(p)
    entries, anomalies = apk_repair.read_archive(p, 1 << 28)
    assert dict(entries)["AndroidManifest.xml"] == apk_repair.trim_manifest(manifest)
    assert anomalies["oversized_manifest"] == 1
    monkeypatch.setattr(apk_repair, "MANIFEST_STREAM_LIMIT", 1_000_000)
    with pytest.raises(apk_repair.ArchiveError, match="expansion"):
        apk_repair.read_archive(p, 1 << 28)


def utf8_pool_manifest(strings):
    """Binary manifest whose UTF-8 string pool holds the given strings, then namespace chunks."""
    data, offsets = bytearray(), []
    for text in strings:
        raw = text.encode()
        offsets.append(len(data))
        n = len(raw)
        prefix = bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])
        data += prefix + prefix + raw + b"\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, start + len(data), len(strings), 0, 0x100, start, 0)
    pool += struct.pack(f"<{len(strings)}I", *offsets) + data
    ns = struct.pack("<HHI", 0x0100, 16, 24) + b"\0" * 16
    end = struct.pack("<HHI", 0x0101, 16, 24) + b"\0" * 16
    body = pool + ns + end
    return b"\x03\x00\x08\x00" + struct.pack("<I", 8 + len(body)) + body


def pool_strings(blob):
    count, _styles, _flags, start = struct.unpack("<IIII", blob[16:32])
    offsets = struct.unpack(f"<{count}I", blob[36 : 36 + 4 * count])
    out = []
    for o in offsets:
        at = 8 + start + o
        n = blob[at + 1]
        out.append(blob[at + 2 : at + 2 + n].decode() if n < 0x80 else None)
    return out


def test_padding_inside_the_string_pool_is_dropped_but_real_strings_stay_exact(tmp_path, monkeypatch):
    monkeypatch.setattr(apk_repair, "MANIFEST_PREFIX", 2_000)
    monkeypatch.setattr(apk_repair, "STRING_WINDOW", 1_000)
    manifest = utf8_pool_manifest(["manifest", "x" * 30_000, "com.example.app"])
    p = build(tmp_path / "a.apk", {"AndroidManifest.xml": manifest, "classes.dex": DEX})
    entries, anomalies = apk_repair.read_archive(p, 1 << 28)
    rebuilt = dict(entries)["AndroidManifest.xml"]
    assert anomalies["oversized_manifest"] == 1
    assert pool_strings(rebuilt) == ["manifest", "", "com.example.app"]
    assert len(rebuilt) < 500 and rebuilt.endswith(manifest[-48:])  # XML chunks kept byte-exact
