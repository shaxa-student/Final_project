import hashlib
import json
import os

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from weasyprint import HTML

from apps.api.aegis.config import ROOT, settings
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import (
    Analysis,
    Evidence,
    Investigation,
    Note,
    Observation,
    Report,
    Sample,
    SandboxTask,
    Stage,
    now,
)
from packages.shared_schemas.contracts import ReportRequest
from services.analysis.briefing import briefing
from services.analysis.evidence import belongs_to_run, lookup_external


def row_dict(row):
    result = {}
    for c in row.__table__.columns:
        if c.name in {"object_key", "password_hash", "csrf", "token_hash"}:
            continue
        value = getattr(row, c.name)
        result[c.name] = value.isoformat() if hasattr(value, "isoformat") else value
    return result


def snapshot(db, report):
    sections = report.data.get("sections", ReportRequest(sample_id=report.sample_id).sections)
    sample = db.get(Sample, report.sample_id)
    run = db.get(Analysis, report.analysis_id)
    narratives = list(
        db.scalars(
            select(Investigation)
            .where(
                belongs_to_run(Investigation, Investigation.result, run), Investigation.status == "completed"
            )
            .order_by(Investigation.created_at.desc())
            .limit(20)
        )
    )
    if "ai" not in sections:
        narratives = []
    cited_ids = {
        eid
        for narrative in narratives
        for claim in narrative.result.get("claims", [])
        for eid in claim.get("evidence_ids", [])
    }
    cited = (
        list(
            db.scalars(
                select(Evidence)
                .join(Sample, Sample.id == Evidence.sample_id)
                .where(Evidence.id.in_(cited_ids), Sample.workspace_id == sample.workspace_id)
            )
        )
        if cited_ids
        else []
    )
    external_cited = []
    for eid in cited_ids:
        external = lookup_external(db, eid)
        if external and db.get(Sample, external["sample_id"]).workspace_id == sample.workspace_id:
            external_cited.append(external)
    executive = briefing(db, sample, run)
    if "ai" not in sections:
        executive["ai"] = {"status": "excluded"}
    return {
        "schema_version": "1.2",
        "language": report.data.get("language", "en"),
        "briefing": executive,
        "included_sections": sections,
        "generated_at": now().isoformat(),
        # The Telegram bot shows each user the file name they sent, never another user's.
        "sample": {**row_dict(sample), "filename": report.data.get("display_filename") or sample.filename},
        "analysis": row_dict(run),
        "coverage": [
            {k: v for k, v in row_dict(r).items() if k != "output"}
            for r in db.scalars(select(Stage).where(Stage.analysis_id == run.id))
        ],
        "evidence": [
            row_dict(r)
            for r in db.scalars(
                select(Evidence)
                .where(
                    Evidence.analysis_id == run.id,
                    Evidence.kind.in_(
                        ["metadata", "score"]
                        + (["indicator", "string", "decoded_string"] if "indicators" in sections else [])
                        + (["yara", "antivirus", "heuristics", "android"] if "rules" in sections else [])
                    ),
                )
                .order_by(Evidence.id)
                .limit(20000)
            )
        ],
        "notes": [row_dict(r) for r in db.scalars(select(Note).where(Note.sample_id == sample.id))]
        if "notes" in sections
        else [],
        "provider_assertions": [
            row_dict(r) for r in db.scalars(select(Observation).where(Observation.sample_id == sample.id))
        ]
        if "intelligence" in sections
        else [],
        "dynamic_analysis": [
            row_dict(r)
            for r in db.scalars(select(SandboxTask).where(belongs_to_run(SandboxTask, SandboxTask.data, run)))
        ]
        if "dynamic" in sections
        else [],
        "ai_narratives": [row_dict(r) for r in narratives],
        "cited_evidence": [row_dict(r) for r in cited] + external_cited,
        "limitations": [
            "Extracted indicators are candidates, not observed contacts or attributed C2.",
            "No detection is not proof of safety. Unavailable stages were not performed.",
            "No external submission is implied by this report.",
            "Optional sections omitted by the analyst are not represented as negative findings.",
        ],
    }


def render_html(data):
    from services.reports.i18n import Translator

    env = Environment(
        loader=FileSystemLoader(ROOT / "services/reports"), autoescape=select_autoescape(["html"])
    )
    words = Translator(data.get("language", "en"))
    env.filters["t_"] = words.t
    return env.get_template("report.html").render(
        report=data, lang=words.lang, t=words.t, c=words.content, parts=words.parts, logo=logo()
    )


def logo():
    """The DroidLens logo, inlined: the renderer may not fetch files (deny_fetch)."""
    from markupsafe import Markup

    return Markup((ROOT / "services/reports/assets/logo-light.svg").read_text(encoding="utf-8"))


def deny_fetch(url, *args, **kwargs):
    raise ValueError("Report rendering cannot fetch external or local resources")


def generate(report_id):
    try:
        with session_scope() as db:
            report = db.get(Report, report_id)
            if report.status == "completed":
                return
            report.status = "running"
            data = snapshot(db, report)
        root = settings().report_root / report_id
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        html = render_html(data)
        outputs = {
            "json": json.dumps(data, ensure_ascii=False, indent=2).encode(),
            "html": html.encode(),
            "pdf": HTML(string=html, url_fetcher=deny_fetch).write_pdf(),
        }
        checksums = {}
        for extension, content in outputs.items():
            target = root / f"report.{extension}"
            temp = target.with_suffix(".tmp")
            temp.write_bytes(content)
            temp.chmod(0o600)
            os.replace(temp, target)
            checksums[extension] = hashlib.sha256(content).hexdigest()
        with session_scope() as db:
            report = db.get(Report, report_id)
            report.status = "completed"
            report.data = {"snapshot": data, "sha256": checksums}
    except Exception as exc:
        with session_scope() as db:
            report = db.get(Report, report_id)
            report.status = "failed"
            report.diagnostic = f"{type(exc).__name__}: {exc}"[:1000]
        raise
