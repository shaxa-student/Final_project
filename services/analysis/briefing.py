"""Small, evidence-backed executive view shared by the API, automatic AI and reports."""

from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import select, true

from apps.api.aegis.models import Evidence, Investigation, Report, SandboxTask, Stage
from services.analysis.assurance import assess
from services.analysis.extract import score
from services.analysis.runtime_findings import assess_runtime

AUTO_QUESTION = "Automatic assessment: summarize the most important findings and recommended action."


def automatic_id(run_id):
    return str(uuid5(NAMESPACE_URL, f"aegis/automatic-summary/{run_id}"))


def automatic_report_id(run_id):
    return str(uuid5(NAMESPACE_URL, f"aegis/automatic-report/{run_id}"))


def progress(stages, run, ai, report):
    labels = {
        "metadata": "Identifying file",
        "antivirus": "Checking for malware",
        "android": "Inspecting Android code",
        "strings": "Extracting text",
        "indicators": "Checking indicators",
        "yara": "Matching threat rules",
        "heuristics": "Checking suspicious patterns",
        "score": "Assessing risk",
    }
    terminal = {"completed", "failed", "unavailable", "skipped", "cancelled"}
    processed = sum(s.status in terminal for s in stages)
    percent = round(80 * processed / max(1, len(stages)))
    if run and run.cancelled:
        return {"active": False, "percent": percent, "phase": "Cancelled", "detail": "Analysis was cancelled"}
    if run and run.status in {"queued", "running"}:
        current = next((s for s in stages if s.status == "running"), None)
        if current is None:
            current = next(
                (s for name in labels for s in stages if s.name == name and s.status == "queued"), None
            )
        label = labels.get(current.name, "Preparing analysis") if current else "Preparing analysis"
        return {
            "active": True,
            "percent": percent,
            "phase": label,
            "detail": f"{processed} of {len(stages)} checks processed",
        }
    if ai and ai.status in {"queued", "running"}:
        return {
            "active": True,
            "percent": 90,
            "phase": "AI analysis",
            "detail": "Reviewing Android code and preparing your assessment",
        }
    if report and report.status in {"queued", "running"}:
        return {"active": True, "percent": 95, "phase": "Preparing report", "detail": "Building your PDF"}
    return {
        "active": False,
        "percent": 100 if run else 0,
        "phase": "Complete" if run else "Not started",
        "detail": "Review findings and coverage below",
    }


def briefing(db, sample, run):
    stages = list(db.scalars(select(Stage).where(Stage.analysis_id == run.id))) if run else []
    outputs = {stage.name: stage.output for stage in stages if stage.status == "completed"}
    scoring = outputs.get("score", {})
    preliminary = not scoring and bool(outputs.get("antivirus", {}).get("detections"))
    if preliminary:
        scoring = score(
            outputs.get("metadata", {}),
            outputs.get("yara", {}),
            outputs["antivirus"],
        )
    android = outputs.get("android")
    android_required = outputs.get("metadata", {}).get("format") == "APK"
    value = scoring.get("score")
    risk = (
        "Not assessed" if value is None else "High" if value >= 70 else "Elevated" if value >= 20 else "Low"
    )
    if (
        value is not None
        and value < 20
        and (
            (android_required and not android)
            or not {"antivirus", "metadata", "yara", "heuristics"}.issubset(outputs)
            or any(
                stage.name in {"antivirus", "metadata", "yara", "heuristics", "android"}
                and stage.diagnostic.startswith("Limited coverage")
                for stage in stages
            )
        )
    ):
        risk = "Uncertain"
    metadata = outputs.get("metadata", {})
    findings = []
    if run:
        facts = list(
            db.scalars(
                select(Evidence).where(
                    Evidence.analysis_id == run.id, Evidence.kind.in_(["score", "yara", "heuristics"])
                )
            )
        )
        score_id = next((e.id for e in facts if e.kind == "score"), None)
        for item in sorted(scoring.get("contributions", []), key=lambda item: item["points"], reverse=True)[
            :5
        ]:
            findings.append(
                {
                    "text": f"{item['feature']}: {item['location']}",
                    "points": item["points"],
                    "evidence_id": score_id,
                }
            )
        if not findings and value is not None:
            findings.append(
                {
                    "text": "No configured high-risk static signals matched. This does not establish safety.",
                    "evidence_id": score_id,
                }
            )
    android_summary = None
    if android:
        android_evidence = db.scalar(
            select(Evidence).where(Evidence.analysis_id == run.id, Evidence.kind == "android")
        )
        android_summary = {
            "package": android["manifest"]["package"],
            "security_score": android["security_score"],
            "finding_count": len(android["security_findings"]),
            "findings": android["security_findings"][:4],
            "url_count": sum(i["type"] == "url" for i in android["indicators"]),
            "indicator_count": len(android["indicators"]),
            "dex_count": len(android["dex_files"]),
            "permission_count": len(android["manifest"]["permissions"]),
            "evidence_id": android_evidence.id if android_evidence else None,
            "learned_classifier": android.get("learned_classifier"),
        }
    ai = (
        db.scalar(
            select(Investigation)
            .where(
                Investigation.sample_id == sample.id,
                Investigation.question == AUTO_QUESTION,
                Investigation.result["analysis_id"].as_string() == run.id,
            )
            .order_by(Investigation.created_at.desc())
            .limit(1)
        )
        if run
        else None
    )
    report = (
        db.scalar(
            select(Report).where(Report.analysis_id == run.id).order_by(Report.created_at.desc()).limit(1)
        )
        if run
        else None
    )
    runtime = db.scalar(
        select(SandboxTask)
        .where(SandboxTask.sample_id == sample.id)
        .where(SandboxTask.created_at >= run.created_at if run else true())
        .order_by(SandboxTask.created_at.desc())
        .limit(1)
    )
    # Runtime-confirmed behaviour is scored separately and added on top of the static
    # score; the static score itself (and its regression figures) is left unchanged.
    runtime_result = (
        assess_runtime(runtime.data) if runtime is not None and runtime.status == "completed" else None
    )
    if runtime_result and runtime_result["findings"]:
        static_value = value or 0
        value = min(100, static_value + runtime_result["score"])
        scoring = {
            **scoring,
            "score": value,
            "static_score": static_value,
            "runtime_score": runtime_result["score"],
            "contributions": scoring.get("contributions", [])
            + [
                {"feature": "Runtime-confirmed behavior", "points": f["points"], "location": f["title"]}
                for f in runtime_result["findings"]
            ],
        }
        risk = "High" if value >= 70 else "Elevated" if value >= 20 else "Low"
        findings = [
            {
                "text": f"Runtime-confirmed behavior: {f['title']}",
                "points": f["points"],
                "evidence_id": None,
                "runtime_task_id": runtime.id,
            }
            for f in runtime_result["findings"]
        ] + findings[:4]
    assurance = assess({**outputs, "score": scoring} if scoring else outputs, stages, runtime)
    if ai and ai.status == "completed":
        from services.ai.reverse import apply_review

        assurance = apply_review(assurance, ai.result.get("reverse_review"))
    if value is not None and value < 20 and assurance["coverage_gaps"]:
        risk = "Uncertain"
    current_progress = progress(stages, run, ai, report)
    if (
        runtime
        and runtime.status in {"queued", "submitted", "running"}
        and run
        and run.status in {"completed", "partial"}
    ):
        current_progress = {
            "active": True,
            "percent": 85,
            "phase": "Android VM analysis",
            "detail": "Preparing a fresh guest and observing runtime behavior",
        }
    complete = sum(stage.status == "completed" for stage in stages)
    gaps = [
        {
            "name": stage.name,
            "status": "limited" if stage.status == "completed" else stage.status,
            "reason": stage.diagnostic,
        }
        for stage in stages
        if (
            stage.status in {"failed", "unavailable", "skipped"}
            and not stage.diagnostic.startswith("Not applicable")
        )
        or stage.diagnostic.startswith("Limited coverage")
    ]
    action = (
        "Keep this file quarantined. Escalate for isolated behavioral analysis before any use."
        if value is not None and value >= 20
        else "Keep untrusted files isolated. Verify the source; low static risk does not establish safety."
    )
    return {
        "assurance": assurance,
        "analysis_id": run.id if run else None,
        "android": android_summary,
        "progress": current_progress,
        "dynamic": {"id": runtime.id, "status": runtime.status} if runtime else None,
        "analyzed_at": run.created_at.isoformat() if run else None,
        "detection_label": "Ransomware-like file destruction observed at runtime"
        if runtime_result and runtime_result["findings"]
        else "Malware signature detected"
        if outputs.get("antivirus", {}).get("detections")
        else "Exact hash listed in public Android malware catalog"
        if android and android.get("known_malware", {}).get("match")
        else "Learned code model flags elevated risk"
        if android and android.get("learned_classifier", {}).get("detected")
        else "Suspicious patterns detected independently"
        if outputs.get("heuristics", {}).get("findings")
        else "Android security findings need review"
        if android and android.get("security_findings")
        else None,
        "antivirus": {
            key: outputs.get("antivirus", {}).get(key)
            for key in ("status", "signature_freshness", "signature_age_hours")
        },
        "report": {"id": report.id, "status": report.status} if report else None,
        "risk_score": value,
        "static_score": scoring.get("static_score", value),
        "runtime_findings": runtime_result,
        "preliminary": preliminary,
        "risk_level": risk,
        "score_label": "Heuristic risk",
        "score_explanation": ("Preliminary result; analysis is continuing. " if preliminary else "")
        + (
            "Malware triage score; Android security review priority is shown separately. Neither score is a probability."
            if android_required
            else "Percentage of the configured risk scale, not a statistical probability of malware."
        ),
        "intro": f"{metadata.get('format', 'Unidentified')} file · {sample.size:,} bytes. {complete} of {len(stages)} analysis stages completed.",
        "recommendation": action + " " + assurance["recommendation"],
        "findings": findings,
        "coverage": {"completed": complete, "total": len(stages), "gaps": gaps + assurance["coverage_gaps"]},
        "ai": {"id": ai.id, "status": ai.status, "result": ai.result, "model": ai.model}
        if ai
        else {
            "status": "waiting_for_analysis"
            if run and run.status in {"queued", "running"}
            else "not_generated"
        },
    }
