import io
import struct
import zipfile

import pytest
import pyzipper

from services.analysis.apk_archive import read_member
from services.analysis.storage import inspect_zip


def flagged_zip(data=b"original bytes"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("classes.dex", data)
    raw = bytearray(out.getvalue())
    for marker, position in [(b"PK\x03\x04", 6), (b"PK\x01\x02", 8)]:
        offset = raw.index(marker) + position
        struct.pack_into("<H", raw, offset, struct.unpack_from("<H", raw, offset)[0] | 1)
    return bytes(raw)


def test_false_encryption_flag_is_verified_without_mutating_source(tmp_path):
    original = flagged_zip()
    path = tmp_path / "sample.apk"
    path.write_bytes(original)
    assert inspect_zip(path)[0]["size"] == len(b"original bytes")
    with zipfile.ZipFile(path) as z:
        assert read_member(z, "classes.dex") == b"original bytes"
        assert z.getinfo("classes.dex").flag_bits & 1
    assert path.read_bytes() == original


def test_corruption_and_member_limits_are_not_bypassed(tmp_path):
    raw = flagged_zip().replace(b"original bytes", b"corrupt! bytes")
    path = tmp_path / "bad.apk"
    path.write_bytes(raw)
    with pytest.raises(pyzipper.BadZipFile):
        inspect_zip(path)
    with zipfile.ZipFile(io.BytesIO(flagged_zip())) as z:
        with pytest.raises(ValueError, match="size limit"):
            read_member(z, "classes.dex", limit=2)


def test_real_aes_requires_password(tmp_path):
    path = tmp_path / "encrypted.apk"
    with pyzipper.AESZipFile(path, "w", encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"test-only")
        z.writestr("classes.dex", b"private contents")
    with pytest.raises(RuntimeError, match="passphrase"):
        inspect_zip(path)
    assert inspect_zip(path, b"test-only")[0]["size"] == 16
    with pytest.raises(RuntimeError):
        inspect_zip(path, b"wrong")


def test_static_reader_derivative_preserves_original_payload_and_provenance(tmp_path):
    import hashlib

    from services.analysis.apk_archive import analysis_view

    source = tmp_path / "original.apk"
    source.write_bytes(flagged_zip())
    target = tmp_path / "reader.apk"
    before = source.read_bytes()
    provenance = analysis_view(source, target)
    assert provenance["normalized"]
    assert provenance["original_sha256"] == hashlib.sha256(before).hexdigest()
    assert source.read_bytes() == before
    with zipfile.ZipFile(target) as z:
        assert not z.getinfo("classes.dex").flag_bits & 1
        assert z.read("classes.dex") == b"original bytes"
    assert target.stat().st_mode & 0o777 == 0o600
