"""Private content-addressed quarantine; uploaded objects are never executable."""

import asyncio
import hashlib
import os
import re
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

import pyzipper
from fastapi import HTTPException, Request

from apps.api.aegis.config import settings
from services.analysis.apk_archive import open_member


def safe_filename(name: str) -> str:
    name = name.replace("\\", "/").split("/")[-1]
    return re.sub(r"[^\w.() -]", "_", name)[:200].strip(" .") or "sample.bin"


def object_path(key: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{2}/[0-9a-f]{64}", key):
        raise ValueError("Invalid object key")
    root = settings().storage_root.resolve()
    path = root / key
    if not path.resolve().is_relative_to(root):
        raise ValueError("Object escaped quarantine")
    return path


def inspect_zip(path: Path, password: bytes | None = None) -> list[dict]:
    """Inspect bounded archive entries without writing/executing any member.

    Deliberately malformed APKs (false encryption flags, invalid methods, falsified sizes or
    checksums) fail the strict reader; they are re-checked with the tolerant reader, which
    enforces the same entry and expansion limits on the real decompressed sizes.
    """
    try:
        return _inspect_strict(path, password)
    except ValueError as exc:
        if str(exc).startswith(POLICY_ERRORS):
            raise  # safety-policy rejections never fall back to the tolerant reader
        strict_error: Exception = exc
    except (NotImplementedError, zipfile.BadZipFile, pyzipper.BadZipFile) as exc:
        strict_error = exc  # RuntimeError (real encryption / wrong passphrase) never falls back
    # Fallback for deliberately malformed APKs. Unsafe, decoy or symlink entries are skipped by
    # the tolerant reader (never extracted, never analysed); a recoverable manifest is required.
    from services.analysis.apk_repair import ArchiveError, read_archive

    try:
        entries, _anomalies = read_archive(path, settings().max_apk_expanded_bytes)
    except ArchiveError as exc:
        raise ValueError(str(exc)) from None
    if len(entries) > settings().max_apk_entries:
        raise ValueError("Archive entry limit exceeded")
    if not any(n == "AndroidManifest.xml" for n, _ in entries):
        raise strict_error  # nothing recoverable: keep the strict reader's verdict (corruption etc.)
    return [{"filename": name, "size": len(content), "compressed_size": None} for name, content in entries]


# Hard safety policy. Expansion limits are re-checked on real sizes by the tolerant reader,
# because malformed APKs often declare fake sizes; real zip bombs are still rejected there.
POLICY_ERRORS = ("Archive entry limit",)


def _inspect_strict(path: Path, password: bytes | None = None) -> list[dict]:
    result = []
    total = 0
    with pyzipper.AESZipFile(path) as z:
        entries = z.infolist()
        if len(entries) > settings().max_apk_entries:
            raise ValueError("Archive entry limit exceeded")
        for entry in entries:
            p = PurePosixPath(entry.filename.replace("\\", "/"))
            if (
                p.is_absolute()
                or ".." in p.parts
                or ":" in entry.filename
                or stat.S_ISLNK(entry.external_attr >> 16)
            ):
                raise ValueError("Unsafe archive path or symlink")
            total += entry.file_size
            if (
                total > settings().max_apk_expanded_bytes
                or entry.file_size / max(entry.compress_size, 1) > 100
            ):
                raise ValueError("Archive expansion limit exceeded")
            # Stream to verify actual expansion/CRC under the same bounds; never recursively expand.
            if not entry.is_dir():
                read = 0
                with open_member(z, entry, password) as member:
                    while chunk := member.read(65536):
                        read += len(chunk)
                        if read > entry.file_size or read > settings().max_apk_expanded_bytes:
                            raise ValueError("Archive expanded beyond declared limit")
                if read != entry.file_size:
                    raise ValueError("Archive expanded length mismatch")
            result.append(
                {"filename": entry.filename, "size": entry.file_size, "compressed_size": entry.compress_size}
            )
    return result


async def ingest(request: Request, accept=None):
    """Website upload: stream the request body to a temporary file, then store_file()."""
    config = settings()
    root = config.storage_root
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    declared = request.headers.get("content-length")
    if declared:
        try:
            length = int(declared)
        except ValueError:
            raise HTTPException(422, "Invalid content length") from None
        if length < 0:
            raise HTTPException(422, "Invalid content length")
        if length > config.max_upload_bytes:
            raise HTTPException(413, "Sample exceeds size limit")
    size = 0
    fd, temp = tempfile.mkstemp(prefix="upload-", dir=root)
    try:
        with os.fdopen(fd, "wb") as output:
            try:
                async with asyncio.timeout(120):
                    async for chunk in request.stream():
                        size += len(chunk)
                        if size > config.max_upload_bytes:
                            raise HTTPException(413, "Sample exceeds size limit")
                        output.write(chunk)
            except TimeoutError:
                raise HTTPException(408, "Upload time limit exceeded") from None
            output.flush()
            os.fsync(output.fileno())
        return store_file(
            Path(temp),
            request.headers.get("x-filename", "sample.bin"),
            request.headers.get("x-archive-password", "").encode() or None,
            accept,
        )
    finally:
        Path(temp).unlink(missing_ok=True)


def store_file(temp: Path, filename: str, password: bytes | None = None, accept=None):
    """Check an uploaded file and store it under its SHA-256 (website and Telegram bot).

    `temp` must be inside the storage root (it is hard-linked into place); the caller deletes it.
    """
    config = settings()
    size = temp.stat().st_size
    if size > config.max_upload_bytes:
        raise HTTPException(413, "Sample exceeds size limit")
    hashes = {name: hashlib.new(name) for name in ("sha256", "sha1", "md5")}
    with temp.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            for h in hashes.values():
                h.update(chunk)
    if not size:
        raise HTTPException(422, "Empty sample")
    from services.analysis.android import is_apk

    if not is_apk(Path(temp)):
        raise HTTPException(
            422,
            "Only Android APK packages are supported; upload an APK containing AndroidManifest.xml and DEX/resources.",
        )
    mime = "application/vnd.android.package-archive"
    if zipfile.is_zipfile(temp):
        try:
            inspect_zip(Path(temp), password)
        except (
            ValueError,
            RuntimeError,
            NotImplementedError,
            zipfile.BadZipFile,
            pyzipper.BadZipFile,
        ) as exc:
            raise HTTPException(422, str(exc)) from None
    values = {name: h.hexdigest() for name, h in hashes.items()}
    if accept:
        accept({**values, "size": size})
    key = f"{values['sha256'][:2]}/{values['sha256']}"
    target = object_path(key)
    target.parent.mkdir(mode=0o700, exist_ok=True)
    try:
        os.link(temp, target)
    except FileExistsError:
        if target.stat().st_size != size:
            raise RuntimeError("Quarantine integrity mismatch")
    os.chmod(target, 0o600)
    return {
        **values,
        "size": size,
        "mime": mime,
        "object_key": key,
        "filename": safe_filename(filename),
    }
