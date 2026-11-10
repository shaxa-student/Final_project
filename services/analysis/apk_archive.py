"""Read false-encryption ZIP flags without changing original APK bytes.

Android APKs can contain unencrypted members with the ZIP encrypted bit set as
an inspection obstacle. Clearing that metadata on a copy is safe only when the
entire bounded stream passes the ZIP reader's decompression and CRC checks.
Actual encryption, corruption, unsupported methods and expansion limits remain
errors. This does not imply malware merely because an archive is unusual.
"""

import copy
import hashlib
import zipfile


def open_member(archive, member, password=None):
    info = archive.getinfo(member) if isinstance(member, str) else member
    if info.flag_bits & 1 and not password:
        if getattr(info, "wz_aes_strength", None) or info.compress_type == 99:
            raise RuntimeError("Encrypted archive requires a passphrase")
        info = copy.copy(info)
        info.flag_bits &= ~1
    return archive.open(info, pwd=password)


def read_member(archive, member, limit=32 * 1024 * 1024):
    info = archive.getinfo(member) if isinstance(member, str) else member
    if info.file_size > limit:
        raise ValueError("APK member size limit exceeded")
    with open_member(archive, info) as stream:
        data = stream.read(limit + 1)
    if len(data) != info.file_size or len(data) > limit:
        raise ValueError("APK member expansion/length mismatch")
    return data


def analysis_view(source, target):
    """Private, non-installable reader derivative only when flags prevent parsing."""
    with zipfile.ZipFile(source) as archive:
        if not any(info.flag_bits & 1 for info in archive.infolist()):
            target.symlink_to(source.resolve())
            return {"normalized": False}
        from services.analysis.storage import inspect_zip

        inspect_zip(source)  # All original members must pass bounds and CRC first.
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as output:
            for info in archive.infolist():
                output.writestr(info.filename, read_member(archive, info))
    target.chmod(0o600)
    return {
        "normalized": True,
        "original_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "analysis_view_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "purpose": "CRC-verified member bytes repackaged for a static reader; signatures are not preserved. Never install this derivative.",
    }
