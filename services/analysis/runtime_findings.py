"""Scored findings confirmed by isolated runtime observation.

Static analysis can only show that an app *could* do something. This module scores
behaviour the isolated Android VM actually *observed*, and only where the observation
is reproducible and hard to explain benignly. It is deliberately narrow: one rule,
derived from synthetic guest fixtures whose before/after hashes the sandbox records.

Inputs are the stored sandbox record (``SandboxTask.data``). Nothing is executed,
fetched or inferred from names of families, packages or domains.
"""

VERSION = "runtime-findings-1"
MIN_PHASES = 2  # the behaviour must reproduce in independent fresh guests
MIN_FILES = 2  # more than one user file must be affected


def _phase_replacements(changes: dict) -> list[dict]:
    """Originals that disappeared and reappeared as a derived file with different content."""
    before, after = changes.get("before") or {}, changes.get("after") or {}
    removed = set(changes.get("removed") or [])
    created = list(changes.get("created") or [])
    result = []
    for original in sorted(removed):
        for name in created:
            # name.ext -> name.ext.<suffix>: the original name is kept and extended.
            if not name.startswith(original + ".") or len(name) <= len(original) + 1:
                continue
            old_hash, new_hash = before.get(original), after.get(name)
            if not old_hash or not new_hash or old_hash == new_hash:
                continue  # unknown or identical content is a rename/copy, not a transformation
            result.append(
                {
                    "original": original,
                    "replacement": name,
                    "before_sha256": old_hash,
                    "after_sha256": new_hash,
                }
            )
            break
    return result


def assess_runtime(data: dict | None) -> dict:
    """Return scored runtime findings for one completed sandbox record."""
    data = data or {}
    scenarios = data.get("scenarios") or {}
    findings: list[dict] = []
    notes: list[str] = []
    verification = scenarios.get("reset_verification") or {}
    fresh = scenarios.get("fresh_state_per_phase") is True and all(
        v is not False for v in verification.values()
    )
    if scenarios and not fresh:
        notes.append("Fresh guest state was not verified for every phase; runtime findings were not scored")
    phases = {}
    if fresh:
        for phase, value in scenarios.items():
            changes = value.get("file_changes") if isinstance(value, dict) else None
            if isinstance(changes, dict):
                replaced = _phase_replacements(changes)
                if len(replaced) >= MIN_FILES:
                    phases[phase] = replaced
    if len(phases) >= MIN_PHASES:
        findings.append(
            {
                "id": "android.runtime_file_encryption_replacement",
                "title": "User files were destroyed and replaced by transformed copies in independent fresh guests",
                "points": 75,
                "origin": "Isolated Android VM — synthetic file fixtures",
                "evidence": [{"phase": p, "files": rows} for p, rows in sorted(phases.items())],
                "interpretation": (
                    f"In {len(phases)} separately cold-booted guests, harmless synthetic documents were deleted "
                    "and replaced by derived files with different content, without user consent being given. "
                    "This is observed ransomware-like behaviour, reproduced across phases. Hashes alone do not "
                    "prove encryption strength or recoverability; an explicitly user-driven encryption tool "
                    "could produce similar changes and needs contextual review."
                ),
            }
        )
    return {
        "version": VERSION,
        "findings": findings,
        "score": min(100, sum(f["points"] for f in findings)),
        "phases_evaluated": len(
            [v for v in scenarios.values() if isinstance(v, dict) and "file_changes" in v]
        ),
        "notes": notes,
    }
