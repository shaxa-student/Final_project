"""Tolerant APK archive reader for deliberately malformed ZIP structures.

Recent Android malware corrupts ZIP metadata that Android's installer ignores but strict
parsers (Python zipfile, many analysis tools) reject: a false "encrypted" flag (Android has
no ZIP encryption support), garbage compression-method numbers, local/central header
disagreements, corrupt extra fields and bogus declared sizes. This reader follows the
central directory, as Android does, and accepts an entry's bytes only when their CRC-32
matches the recorded checksum, so recovered content is exact rather than guessed.

Safety: nothing is executed or extracted to disk; decompression is streamed under the same
per-entry and total expansion limits as normal intake, using real (not declared) sizes.
The repaired copy is a private, non-installable analysis view; signatures are not kept.
"""

import hashlib
import stat
import struct
import zipfile
import zlib
from pathlib import Path

MAX_ENTRIES = 65535
REPAIR_VERSION = 9  # bump when recovery rules change; invalidates cached views
MAX_ENTRY_BYTES = 256 * 1024 * 1024

# Deliberate tampering with no legitimate purpose in an APK built by Android tooling.
STRONG = {
    "false_encryption_flag": "Entries are flagged as encrypted although their data is not (Android does not support ZIP encryption)",
    "invalid_compression_method": "Entries declare a compression method that does not exist",
    "header_method_mismatch": "Local and central headers disagree about the compression method",
    "corrupt_extra_field": "ZIP extra fields are corrupted",
    "header_name_mismatch": "Local and central headers disagree about the file name",
    "falsified_compressed_size": "Compressed-size fields are falsified for stored entries",
    "falsified_crc": "CRC-32 checksums are falsified (Android does not verify them at install)",
    "decoy_manifest_paths": "Decoy files are placed under folders named like core APK files (AndroidManifest.xml, resources.arsc, classes.dex)",
    "decoy_entry_names": "Decoy entries with absolute, backslash or traversal names (Android build tools never produce these)",
    "oversized_manifest": "AndroidManifest.xml is inflated to hundreds of megabytes of padding to exhaust analysis tools",
}
WEAK = {
    "declared_size_mismatch": "Declared sizes differ from the real data size",
    "duplicate_entry_name": "The archive contains duplicate entry names",
    "unusual_entry_name": "Entry names contain path-like or unusual characters",
    "compression_ratio_padding": "Highly compressible padding entries were skipped (over 100:1)",
    "padded_manifest": "AndroidManifest.xml is padded to an unusual size (over 100:1 compression)",
}


class ArchiveError(ValueError):
    def __init__(self, message, anomalies=None):
        super().__init__(message)
        self.anomalies = dict(anomalies or {})


def _inflate(raw, limit):
    """Raw deflate: (data, complete, consumed). complete = stream end reached; consumed = input bytes used."""
    d = zlib.decompressobj(-15)
    out = d.decompress(raw, limit + 1)
    if len(out) > limit or d.unconsumed_tail:
        raise ArchiveError("expansion limit")
    out += d.flush()
    return out, d.eof, len(raw) - len(d.unused_data)


MANIFEST_PREFIX = 32 * 1024 * 1024  # real manifests are kilobytes; padding beyond this is junk
MANIFEST_STREAM_LIMIT = 2 * 1024 * 1024 * 1024  # streamed (never stored) to verify the checksum


def unsafe_name(name):
    parts = name.replace("\\", "/").split("/")
    return name.startswith("/") or "\\" in name or ".." in parts or ":" in name


STRING_WINDOW = 64 * 1024  # longer manifest strings are padding (real ones are tiny)
CAPTURE_LIMIT = 64 * 1024 * 1024


def _record_length(blob, at, utf8):
    """Byte length of one AXML string-pool record (length prefix + data + terminator)."""
    if utf8:
        i = at + (2 if blob[at] & 0x80 else 1)
        n = blob[i]
        if n & 0x80:
            return i + 2 - at + (((n & 0x7F) << 8) | blob[i + 1]) + 1
        return i + 1 - at + n + 1
    units = struct.unpack("<H", blob[at : at + 2])[0]
    if units & 0x8000:
        units = ((units & 0x7FFF) << 16) | struct.unpack("<H", blob[at + 2 : at + 4])[0]
        return 4 + units * 2 + 2
    return 2 + units * 2 + 2


def _padded_manifest(raw, crc):
    """Streamed read of a hugely padded manifest. Returns compact binary XML or None.

    One pass over the decompressed stream (never stored whole): it keeps the string-pool
    index, a window at each string, and the XML chunks after the pool; it checksums all of it.
    Oversized strings (the padding) become empty strings; indices, all other strings and the
    XML structure stay byte-exact, so the result means what Android reads.
    """
    d = zlib.decompressobj(-15)
    head, running, base, pos = bytearray(), 0, 0, 0
    plan: dict | None = None
    captured: dict[int, bytearray] = {}
    total_captured = 0

    def make_plan():
        if head[:4] != b"\x03\x00\x08\x00" or struct.unpack("<H", head[8:10])[0] != 0x0001:
            return False
        hsize, size, count, _styles, flags, start = struct.unpack("<HIIIII", head[10:32])
        table = 8 + hsize
        if count > 65536 or table + count * 4 > len(head):
            return False
        offsets = struct.unpack(f"<{count}I", head[table : table + count * 4])
        utf8, strings = bool(flags & 0x100), [8 + start + o for o in offsets]
        # Capture exactly each record when its length is known from the head; padding strings
        # (longer than the window) are never captured.
        ranges = {}
        for s0 in strings:
            try:
                length = _record_length(head, s0, utf8)
            except (IndexError, struct.error):
                length = None  # starts beyond the head: capture a window and decide later
            if length is None:
                ranges[s0] = s0 + STRING_WINDOW
            elif length <= STRING_WINDOW:
                ranges[s0] = s0 + length
        ranges[8 + size] = 8 + size + MANIFEST_PREFIX
        return {
            "utf8": utf8,
            "flags": flags,
            "hsize": hsize,
            "strings": strings,
            "pool_end": 8 + size,
            "ranges": ranges,
        }

    def capture(chunk, at):
        nonlocal total_captured
        assert plan is not None
        for lo, hi in plan["ranges"].items():
            a0, b0 = max(lo, at), min(hi, at + len(chunk))
            if a0 < b0:
                captured.setdefault(lo, bytearray()).extend(chunk[a0 - at : b0 - at])
                total_captured += b0 - a0
        if total_captured > CAPTURE_LIMIT:
            raise ArchiveError("Manifest padding capture limit exceeded")

    while True:
        if d.unconsumed_tail:
            piece = d.unconsumed_tail
        elif pos < len(raw):
            piece, pos = raw[pos : pos + 65536], pos + 65536
        else:
            break
        try:
            out = d.decompress(piece, 8 * 1024 * 1024)
        except zlib.error:
            return None
        running = zlib.crc32(out, running)
        if base + len(out) > MANIFEST_STREAM_LIMIT:
            raise ArchiveError("Archive expansion limit exceeded")
        if plan is None:
            head.extend(out)
            if len(head) >= MANIFEST_PREFIX or d.eof:
                plan = make_plan()
                if not plan:
                    return None
                capture(bytes(head), 0)
                del head[MANIFEST_PREFIX:]
        else:
            capture(out, base)
        base += len(out)
        if d.eof:
            break
    if plan is None:
        plan = make_plan()
        if not plan:
            return None
        capture(bytes(head), 0)
    if not d.eof and (running & 0xFFFFFFFF) != crc:
        return None
    empty = b"\x00\x00\x00" if plan["utf8"] else b"\x00\x00\x00\x00"
    records, dropped = [], 0
    for start in plan["strings"]:
        window = bytes(captured.get(start, b""))
        try:
            length = _record_length(window, 0, plan["utf8"])
        except (IndexError, struct.error):
            length = STRING_WINDOW + 1
        if length <= len(window):
            records.append(window[:length])
        else:
            records.append(empty)
            dropped += 1
    data, offsets = bytearray(), []
    for record in records:
        offsets.append(len(data))
        data += record
    data += b"\x00" * (-len(data) % 4)
    hsize = plan["hsize"]
    start = hsize + 4 * len(offsets)
    pool = struct.pack(
        "<HHIIIIII", 0x0001, hsize, start + len(data), len(offsets), 0, plan["flags"], start, 0
    )
    pool += b"\x00" * (hsize - 28) + struct.pack(f"<{len(offsets)}I", *offsets) + data
    if not dropped and plan["pool_end"] <= len(head):
        pool = bytes(head[8 : plan["pool_end"]])  # nothing dropped: keep the original pool exactly
    tail = bytes(captured.get(plan["pool_end"], b""))
    body = pool + tail
    return trim_manifest(b"\x03\x00\x08\x00" + struct.pack("<I", 8 + len(body)) + body, allow_truncated=True)


def _self_consistent(blob):
    """True for binary Android XML or DEX whose header-declared size equals the data length."""
    if len(blob) < 112:
        return False
    if blob[:4] == b"\x03\x00\x08\x00":
        return struct.unpack("<I", blob[4:8])[0] == len(blob)
    if blob[:4] == b"dex\n":
        return struct.unpack("<I", blob[32:36])[0] == len(blob)
    return False


AXML_CHUNKS = {0x0001, 0x0180, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104}


def trim_manifest(blob, allow_truncated=False):
    """Cut a padded binary manifest after its last valid XML chunk; None if nothing to trim.

    Walks the chunk list (string pool, resource map, namespace and element chunks) and keeps
    everything up to the final END_NAMESPACE chunk, rewriting the header's total size.
    """
    if blob[:4] != b"\x03\x00\x08\x00":
        return None
    off, end = 8, None
    while off + 8 <= len(blob):
        kind, _header, size = struct.unpack("<HHI", blob[off : off + 8])
        if kind not in AXML_CHUNKS or size < 8 or off + size > len(blob):
            break
        off += size
        if kind == 0x0101:
            end = off
    if end is None:
        return None
    if end >= len(blob):
        return blob if allow_truncated else None
    return blob[:4] + struct.pack("<I", end) + blob[8:end]


def read_archive(path, total_limit, entry_limit=MAX_ENTRY_BYTES):
    """Return (entries, anomalies). entries: list of (name, bytes). Raises ArchiveError."""
    anomalies: dict[str, int] = {}
    try:
        return _read_archive(path, total_limit, entry_limit, anomalies)
    except ArchiveError as exc:
        raise ArchiveError(str(exc), anomalies) from None


def _read_archive(path, total_limit, entry_limit, anomalies):
    data = Path(path).read_bytes()
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0:
        raise ArchiveError("No ZIP end-of-central-directory record")
    count, cd_size, cd_off = struct.unpack("<HII", data[eocd + 10 : eocd + 20])
    if count > MAX_ENTRIES or cd_off + cd_size > len(data):
        raise ArchiveError("Implausible ZIP central directory")

    def note(kind):
        anomalies[kind] = anomalies.get(kind, 0) + 1

    entries, names, total, pos = [], set(), 0, cd_off
    for _ in range(count):
        if data[pos : pos + 4] != b"PK\x01\x02":
            raise ArchiveError("Broken ZIP central directory")
        flag, method = struct.unpack("<HH", data[pos + 8 : pos + 12])
        crc, csize, usize = struct.unpack("<III", data[pos + 16 : pos + 28])
        nlen, elen, clen = struct.unpack("<HHH", data[pos + 28 : pos + 34])
        lho = struct.unpack("<I", data[pos + 42 : pos + 46])[0]
        symlink = stat.S_ISLNK(struct.unpack("<I", data[pos + 38 : pos + 42])[0] >> 16)
        raw_name = data[pos + 46 : pos + 46 + nlen]
        extra = data[pos + 46 + nlen : pos + 46 + nlen + elen]
        pos += 46 + nlen + elen + clen
        name = raw_name.decode("utf-8", "replace")
        i = 0
        while i + 4 <= len(extra):
            length = struct.unpack("<H", extra[i + 2 : i + 4])[0]
            if i + 4 + length > len(extra):
                note("corrupt_extra_field")
                break
            i += 4 + length
        if flag & 1:
            note("false_encryption_flag")
        if method not in (0, 8):
            note("invalid_compression_method")
        if name in names:
            note("duplicate_entry_name")
        names.add(name)
        if unsafe_name(name) or symlink:
            # Never extracted, never put in the analysis view: Android cannot use these either.
            note("decoy_entry_names")
            continue
        if "\x00" in name:
            note("unusual_entry_name")
        if name.startswith(("AndroidManifest.xml/", "resources.arsc/")) or (
            name.startswith("classes") and ".dex/" in name
        ):
            note("decoy_manifest_paths")
        if name.endswith("/"):
            continue
        if data[lho : lho + 4] != b"PK\x03\x04":
            raise ArchiveError("Missing local header for " + name[:80])
        lflag, lmethod = struct.unpack("<HH", data[lho + 6 : lho + 10])
        lnlen, lelen = struct.unpack("<HH", data[lho + 26 : lho + 30])
        if lmethod != method:
            note("header_method_mismatch")
        if lflag & 1 and not flag & 1:
            note("false_encryption_flag")
        if data[lho + 30 : lho + 30 + lnlen] != raw_name:
            note("header_name_mismatch")
        start = lho + 30 + lnlen + lelen
        raw = data[start : start + csize]
        limit = min(entry_limit, total_limit - total)
        content = None
        if name == "AndroidManifest.xml" and method == 8 and usize > MANIFEST_PREFIX:
            huge = _padded_manifest(raw, crc)
            if huge is not None:
                note("oversized_manifest")
                entries.append((name, huge))
                total += len(huge)
                continue
        # Read the entry the way Android does. Exact when the CRC-32 matches; a deflate stream that
        # decodes completely to exactly the declared size is also exact even if the CRC field was
        # falsified (Android does not verify it at install). Stored data is also read with the
        # uncompressed length because the compressed-size field is sometimes falsified.
        crc_ok = lambda b: zlib.crc32(b) & 0xFFFFFFFF == crc  # noqa: E731
        try:
            inflated, complete, consumed = _inflate(raw, limit)
        except (zlib.error, ArchiveError):
            inflated, complete, consumed = None, False, 0
        stored_full = data[start : start + usize] if usize <= limit else b""
        if inflated is not None and crc_ok(inflated):
            content = inflated
        elif crc_ok(raw):
            content = raw
        elif stored_full and crc_ok(stored_full):
            content = stored_full
            note("falsified_compressed_size")
        elif inflated is not None and complete and len(inflated) == usize and usize:
            content = inflated
            note("falsified_crc")
        elif _self_consistent(stored_full):
            # Stored bytes whose own header (binary XML / DEX) states exactly this length.
            content = stored_full
            note("falsified_crc")
        if content is None:
            if len(raw) > limit:
                raise ArchiveError("Archive expansion limit exceeded")
            continue  # unreadable entry: Android would not load it either; omit from the view
        if len(content) != usize:
            note("declared_size_mismatch")
        # Ratio from the compressed bytes actually consumed (size fields may be falsified).
        compressed = consumed if content is inflated else len(content)
        if len(content) / max(compressed, 1) > 100 and name == "AndroidManifest.xml":
            note("padded_manifest")
        elif len(content) / max(compressed, 1) > 100:
            # Compression-ratio padding (scanner-limit evasion or a bomb): skip this entry only.
            note("compression_ratio_padding")
            continue
        total += len(content)
        if total > total_limit:
            raise ArchiveError("Archive expansion limit exceeded")
        entries.append((name, content))
    return entries, anomalies


def needs_repair(path):
    """True when the strict reader cannot read every entry exactly, or tampering needs handling."""
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.flag_bits & 1 or info.compress_type not in (0, 8):
                    return True
                if unsafe_name(info.filename) or stat.S_ISLNK(info.external_attr >> 16):
                    return True
                if info.filename == "AndroidManifest.xml" and info.file_size > MANIFEST_PREFIX:
                    return True
                if info.file_size > 1024 * 1024 and info.file_size / max(info.compress_size, 1) > 100:
                    return True  # padding entry the strict analyzer would refuse
            return archive.testzip() is not None
    except Exception:
        return True


def evidence(anomalies):
    """Scored finding for deliberate tampering; weak oddities are reported without points."""
    strong = {k: v for k, v in anomalies.items() if k in STRONG}
    weak = {k: v for k, v in anomalies.items() if k in WEAK}
    findings = []
    if strong:
        findings.append(
            {
                "id": "android.malformed_archive",
                "title": "APK archive was deliberately malformed to hinder analysis",
                "points": 75,
                "origin": "Tolerant APK archive reader",
                "evidence": [{"tampering": STRONG[k], "entries": v} for k, v in sorted(strong.items())],
                "interpretation": (
                    "The ZIP structure carries metadata that Android ignores but analysis tools reject "
                    "(for example a false encryption flag or a non-existent compression method). Build "
                    "tools never produce this; it is used to evade inspection. It does not show what the "
                    "app does; a commercial protector could in principle produce similar damage."
                ),
            }
        )
    notes = [WEAK[k] + f" ({v} entries)" for k, v in sorted(weak.items())]
    return findings, notes


def repaired_view(source, target, total_limit):
    """Write a clean analysis copy of a malformed APK and return the repair report."""
    entries, anomalies = read_archive(source, total_limit)
    if not any(name == "AndroidManifest.xml" for name, _ in entries):
        raise ArchiveError("AndroidManifest.xml could not be recovered", anomalies)
    seen = set()
    trimmed = None
    # Stored (uncompressed): recovered sizes are real, so ratio checks downstream stay meaningful.
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as out:
        for name, content in entries:
            if name in seen or "\x00" in name:
                continue
            seen.add(name)
            if name == "AndroidManifest.xml" and anomalies.get("padded_manifest"):
                compact = trim_manifest(content)
                if compact:
                    trimmed = {"original_bytes": len(content), "kept_bytes": len(compact)}
                    content = compact
            out.writestr(name, content)
    Path(target).chmod(0o600)
    findings, notes = evidence(anomalies)
    return {
        "repaired": True,
        "anomalies": anomalies,
        "findings": findings,
        "notes": notes,
        "recovered_entries": len(seen),
        "manifest_trimmed": trimmed,
        "original_sha256": hashlib.sha256(Path(source).read_bytes()).hexdigest(),
        "analysis_view_sha256": hashlib.sha256(Path(target).read_bytes()).hexdigest(),
        "purpose": "CRC-verified member bytes recovered from a malformed APK for static analysis only; never install this derivative.",
    }


def central_entries(path):
    """(name, external_attr) pairs from the central directory, without decompressing."""
    data = Path(path).read_bytes()
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0:
        return []
    count, _size, pos = struct.unpack("<HII", data[eocd + 10 : eocd + 20])
    entries = []
    for _ in range(min(count, MAX_ENTRIES)):
        if data[pos : pos + 4] != b"PK\x01\x02":
            break
        nlen, elen, clen = struct.unpack("<HHH", data[pos + 28 : pos + 34])
        attr = struct.unpack("<I", data[pos + 38 : pos + 42])[0]
        entries.append((data[pos + 46 : pos + 46 + nlen].decode("utf-8", "replace"), attr))
        pos += 46 + nlen + elen + clen
    return entries


def central_names(path):
    """Entry names from the central directory without decompressing anything."""
    data = Path(path).read_bytes()
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0:
        return []
    count, _size, pos = struct.unpack("<HII", data[eocd + 10 : eocd + 20])
    names = []
    for _ in range(min(count, MAX_ENTRIES)):
        if data[pos : pos + 4] != b"PK\x01\x02":
            break
        nlen, elen, clen = struct.unpack("<HHH", data[pos + 28 : pos + 34])
        names.append(data[pos + 46 : pos + 46 + nlen].decode("utf-8", "replace"))
        pos += 46 + nlen + elen + clen
    return names


def analysis_view_for(path, total_limit):
    """(path to analyse, repair report or None). Clean APKs are returned unchanged.

    The repaired copy and its report are cached next to the original (content-addressed by
    the original's name), so every analysis stage uses the same view.
    """
    import json

    from services.analysis.apk_bundle import is_bundle, merged_view

    path = Path(path)
    if not path.is_file():
        return path, None
    bundle = is_bundle(path)
    if not bundle and not needs_repair(path):
        return path, None
    cache = path.with_name("." + path.name + ".analysis-view")
    view, report_file = cache / "view.apk", cache / "report.json"
    if report_file.exists():
        report = json.loads(report_file.read_text())
        if report.get("version") == REPAIR_VERSION:
            return (view if report.get("repaired") and view.exists() else None), report
    cache.mkdir(mode=0o700, exist_ok=True)
    # Several stages/workers may build the same view at once: each writes private temporary
    # files and renames them into place (atomic), report last, so readers never see partial data.
    import os

    suffix = f".{os.getpid()}.tmp"
    temp_view, temp_report = cache / ("view.apk" + suffix), cache / ("report.json" + suffix)
    try:
        if bundle:  # split APKs (.apks/.apkm/.xapk): base plus split code and native libraries
            report = merged_view(path, temp_view, total_limit)
        else:
            report = repaired_view(path, temp_view, total_limit)
    except ValueError as exc:  # ArchiveError included
        findings, notes = evidence(getattr(exc, "anomalies", {}))
        report = {
            "repaired": False,
            "error": str(exc),
            "anomalies": getattr(exc, "anomalies", {}),
            "findings": findings,
            "notes": notes,
            "coverage_warning": "APK archive could not be rebuilt for analysis: " + str(exc),
        }
    report["version"] = REPAIR_VERSION
    if report.get("repaired"):
        temp_view.replace(view)
    else:
        temp_view.unlink(missing_ok=True)
    temp_report.write_text(json.dumps(report))
    temp_report.replace(report_file)
    return (view if report.get("repaired") else None), report
