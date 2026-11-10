"""Fail-closed review policy. A detection score is never a permission to install."""

REQUIRED = {"metadata", "android", "antivirus", "yara", "heuristics", "score"}


def assess(outputs, stages, runtime=None):
    gaps = []
    for name in sorted(REQUIRED - outputs.keys()):
        gaps.append({"name": name, "status": "missing", "reason": "No completed evidence"})
    for stage in stages:
        if stage.name not in REQUIRED:
            continue
        warnings = outputs.get(stage.name, {}).get("coverage_warnings", [])
        if stage.diagnostic.startswith("Limited coverage") and not warnings:
            warnings = [stage.diagnostic]
        for warning in warnings:
            gaps.append({"name": stage.name, "status": "limited", "reason": str(warning)})
    android = outputs.get("android", {})
    concealment = android.get("concealment", {})
    for signal in concealment.get("review_signals", []):
        gaps.append({"name": "concealment", "status": "review", "reason": signal["title"]})
    if not runtime:
        gaps.append({"name": "runtime", "status": "not_run", "reason": "APK behavior has not been observed"})
    elif runtime.status != "completed":
        gaps.append(
            {
                "name": "runtime",
                "status": runtime.status,
                "reason": runtime.diagnostic or "Runtime analysis is incomplete",
            }
        )
    else:
        for warning in runtime.data.get("coverage_warnings", []):
            gaps.append({"name": "runtime", "status": "limited", "reason": warning})
        instrumentation = runtime.data.get("instrumentation", {})
        if instrumentation.get("status") != "completed":
            gaps.append(
                {
                    "name": "instrumentation",
                    "status": "limited",
                    "reason": "No complete runtime API instrumentation pass",
                }
            )
    value = outputs.get("score", {}).get("score")
    detected = bool(outputs.get("antivirus", {}).get("detections"))
    if detected or (value is not None and value >= 70):
        decision, title = "quarantine", "Keep quarantined — high-risk evidence"
    elif value is not None and value >= 20:
        decision, title = "review", "Suspicious evidence — analyst review required"
    elif gaps or value is None:
        decision, title = "inconclusive", "Inconclusive — important coverage is missing"
    else:
        decision, title = "no_detection", "No detection in performed checks — safety unverified"
    return {
        "version": "assurance-1",
        "decision": decision,
        "title": title,
        "safe_to_install": False,
        "coverage_gaps": gaps,
        "recommendation": "Keep this APK isolated; do not install it on a personal or production device based on this scan alone.",
        "reliability": {
            "validated": False,
            "percentage": None,
            "reason": "No representative independent benchmark establishes a 90–98% detection or safety guarantee.",
        },
    }
