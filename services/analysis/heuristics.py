"""Signature-independent static correlations and bounded content decoding. Never executes input."""

import base64
import binascii
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

MAX_CONTENT = 2 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024

# Each rule requires a combination. Individual encoders, downloads and macro entry points are dual-use.
PATTERNS = [
    (
        "script.shell_pipeline",
        "Downloaded content is piped to a command interpreter",
        40,
        ["\\b(?:curl|wget)\\b[^\\n]{0,1000}\\|\\s*(?:sudo\\s+)?(?:ba)?sh\\b"],
    ),
    (
        "script.decoded_eval",
        "Script combines decoding and dynamic evaluation",
        30,
        ["\\b(?:eval|Function)\\s*\\(", "\\b(?:atob|fromCharCode|unescape)\\s*\\("],
    ),
]


def text_value(data):
    encodings = ["utf-16"] if data.startswith((b"\xff\xfe", b"\xfe\xff")) else ["utf-8", "utf-16le"]
    for encoding in encodings:
        try:
            text = data.decode(encoding)
        except UnicodeError:
            continue
        if text and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.94:
            return text, encoding
    return None


def analyze(path: Path, previous: dict) -> dict:
    findings, warnings = [], []
    layers: list[dict] = []
    seen = set()
    consumed = 0

    def emit(identifier, title, points, evidence, origin, transformations=None):
        if (identifier, origin) in seen:
            return
        seen.add((identifier, origin))
        findings.append(
            {
                "id": identifier,
                "title": title,
                "points": points,
                "origin": origin,
                "transformations": transformations or [],
                "evidence": evidence,
                "interpretation": "Static suspicious pattern; intent and execution are unconfirmed.",
            }
        )

    def inspect_text(text, origin, chain, depth=0):
        if len(layers) >= 64:
            warnings.append("Decoded-layer limit reached")
            return
        layers.append(
            {
                "origin": origin,
                "transformations": chain,
                "characters": len(text),
                "sha256": hashlib.sha256(text.encode()).hexdigest(),
            }
        )
        # Preserve character positions while excluding whole-line comments and C-style blocks.
        code = re.sub(r"(?m)^\s*(?:#|//|REM\s|').*$|/\*[\s\S]*?\*/", lambda m: " " * len(m[0]), text)
        for identifier, title, points, patterns in PATTERNS:
            matches = [re.search(pattern, code, re.I) for pattern in patterns]
            if all(matches):
                found = [m for m in matches if m is not None]
                if max(m.end() for m in found) - min(m.start() for m in found) > 4096:
                    continue
                evidence = [
                    {
                        "match": m[0],
                        "character_offset": m.start(),
                        "excerpt": text[max(0, m.start() - 60) : m.end() + 100],
                    }
                    for m in found
                ]
                emit(identifier, title, points, evidence, origin, chain)
        if depth >= 3:
            if re.search(r"[A-Za-z0-9+/]{80,}={0,2}", code):
                warnings.append("Base64 nesting limit reached")
            return
        tokens = list(re.finditer(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,8192}={0,2}(?![A-Za-z0-9+/])", code))
        if len(tokens) > 32:
            warnings.append("Encoded token limit reached")
        for match in tokens[:32]:
            try:
                decoded = base64.b64decode(match[0], validate=True)
            except (ValueError, binascii.Error):
                continue
            value = text_value(decoded)
            if value:
                inspect_text(
                    value[0],
                    origin + f" / base64@{match.start()}",
                    chain + [f"base64 → {value[1]} at character {match.start()}"],
                    depth + 1,
                )

    def content(data, origin, depth=0):
        nonlocal consumed
        consumed += len(data)
        if consumed > MAX_TOTAL or len(data) > MAX_CONTENT:
            warnings.append("Content inspection byte limit reached: " + origin)
            return
        if depth > 3:
            warnings.append("Archive nesting limit reached: " + origin)
            return
        if data.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    members = archive.infolist()
                    if len(members) > 100:
                        warnings.append("Archive member limit reached: " + origin)
                    for index, member in enumerate(members[:100]):
                        if member.is_dir():
                            continue
                        label = origin + f" / member[{index}]:" + member.filename[:150]
                        if member.flag_bits & 1:
                            warnings.append("Encrypted member not inspected: " + label)
                        elif member.file_size > MAX_CONTENT or consumed + member.file_size > MAX_TOTAL:
                            warnings.append("Archive expansion limit reached: " + label)
                        else:
                            with archive.open(member) as stream:
                                child = stream.read(MAX_CONTENT + 1)
                            content(child, label, depth + 1)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
                warnings.append("Archive parser: " + str(exc)[:150])
            return
        value = text_value(data)
        if value:
            inspect_text(value[0], origin, [value[1]])
        else:
            warnings.append("No supported content decoder for this opaque object: " + origin)

    with path.open("rb") as stream:
        content(stream.read(MAX_CONTENT + 1), "uploaded file")
    return {
        "engine": "aegis-static-correlations",
        "version": "1",
        "antivirus_independent": True,
        "findings": findings,
        "layers": layers,
        "coverage_warnings": list(dict.fromkeys(warnings)),
        "limitations": [
            "Heuristics infer suspicious capability, not malicious intent or observed behavior.",
            "No antivirus results, hashes or family signatures are used by this engine.",
            "Only bounded text/Base64, embedded ZIP content are inspected. Other encodings and runtime-only behavior can be missed.",
        ],
    }


if __name__ == "__main__":
    print(json.dumps(analyze(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text()))))
