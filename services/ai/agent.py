import json
import time

from sqlalchemy import Text, select, update

from apps.api.aegis.config import settings
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import (
    Analysis,
    Evidence,
    Indicator,
    Investigation,
    Observation,
    Sample,
    SandboxTask,
)
from packages.shared_schemas.contracts import AgentAction, Conclusion
from services.analysis.briefing import AUTO_QUESTION
from services.analysis.evidence import external_evidence

from .ollama import SYSTEM, Ollama

PROMPT_VERSION = "evidence-agent-v3-android-reverse"
KIND = {
    "metadata": "metadata",
    "android": "android",
    "strings": "string",
    "indicators": "indicator",
    "yara": "yara",
    "heuristics": "heuristics",
}


def validate_conclusion(value, evidence):
    conclusion = Conclusion.model_validate(value)
    for claim in conclusion.claims:
        if not set(claim.evidence_ids) <= set(evidence):
            raise ValueError("Model cited nonexistent evidence")
        facts = "\n".join(
            json.dumps(evidence[e], ensure_ascii=False, sort_keys=True) for e in claim.evidence_ids
        )
        if not claim.supporting_fact.strip() or claim.supporting_fact not in facts:
            raise ValueError("Supporting fact is not a verbatim excerpt of cited evidence")
    return conclusion.model_dump()


def bounded_fact(kind: str, fact: dict) -> dict:
    # Keep the complete immutable evidence in storage; give CPU models a useful bounded view.
    if kind == "metadata":
        result = {
            key: value
            for key, value in fact.items()
            if key not in {"sections", "imports", "exports", "resources"}
        }
        for key, limit in [("sections", 8), ("imports", 12), ("exports", 8), ("resources", 8)]:
            values = fact.get(key, [])
            if isinstance(values, list):
                result[key] = values[:limit]
                result[key + "_total"] = len(values)
        result["retrieval_limitation"] = (
            "Table excerpts are bounded; use the metadata view for complete stored tables"
        )
        return result
    if kind == "android":
        return {
            "manifest": fact.get("manifest"),
            "security_findings": fact.get("security_findings", [])[:12],
            "capabilities": [
                {"name": c["name"], "locations": c["locations"][:2]} for c in fact.get("capabilities", [])
            ],
            "url_count": fact.get("url_count"),
            "reverse_engineering": {
                "method_windows": fact.get("reverse_engineering", {}).get("method_windows", [])[:4],
                "limitations": "Selected excerpts only; static co-occurrence is not execution or data flow.",
            },
            "concealment": {
                "review_signals": fact.get("concealment", {}).get("review_signals", [])[:4],
            },
            "coverage_warnings": fact.get("coverage_warnings", []),
            "limitations": fact.get("limitations", []),
        }
    if kind == "heuristics":
        return {
            "findings": fact.get("findings", [])[:8],
            "coverage_warnings": fact.get("coverage_warnings", []),
            "limitations": fact.get("limitations", []),
        }
    return fact


def retrieve(db, sample, action):
    # Sample and workspace are fixed by the authenticated API; the model cannot choose another tenant.
    if action.tool in KIND:
        run = db.scalar(
            select(Analysis).where(Analysis.sample_id == sample.id).order_by(Analysis.created_at.desc())
        )
        if not run:
            return []
        query = select(Evidence).where(Evidence.analysis_id == run.id)
        query = query.where(
            Evidence.kind.in_(["string", "decoded_string"])
            if action.tool == "strings"
            else Evidence.kind == KIND[action.tool]
        )
        if action.query:
            query = query.where(
                Evidence.fact.cast(Text).ilike(
                    "%" + action.query.replace("%", "\\%").replace("_", "\\_") + "%", escape="\\"
                )
            )
        rows = list(db.scalars(query.order_by(Evidence.id).limit(action.limit)))
        return [
            {
                "evidence_id": e.id,
                "kind": e.kind,
                "fact": bounded_fact(e.kind, e.fact),
                "location": e.location,
            }
            for e in rows[: action.limit]
        ]
    if action.tool in {"intelligence", "dynamic"}:
        model = Observation if action.tool == "intelligence" else SandboxTask
        records = db.scalars(
            select(model)
            .where(model.sample_id == sample.id)
            .order_by(model.created_at.desc())
            .limit(action.limit)
        )
        result = []
        for record in records:
            row = external_evidence(record)
            fact = row["fact"]
            if action.tool == "dynamic":
                raw = record.data
                fact = {
                    "status": record.status,
                    "remote_task_id": record.remote_id,
                    "provenance": raw.get("provenance"),
                    "events": raw.get("events", [])[:10],
                    "network": {
                        key: value[:10]
                        for key, value in raw.get("network", {}).items()
                        if isinstance(value, list)
                    },
                    "limitations": raw.get("limitations", []),
                    "coverage_warnings": raw.get("coverage_warnings", [])[:6],
                    "instrumentation": {
                        "status": raw.get("instrumentation", {}).get("status"),
                        "payloads": raw.get("instrumentation", {}).get("payloads", [])[:3],
                        "interventions": raw.get("instrumentation", {}).get("interventions", [])[:3],
                    },
                }
            result.append(
                {
                    "evidence_id": row["id"],
                    "kind": row["kind"],
                    "fact": fact,
                    "location": row["location"],
                    "source_timestamp": row["created_at"],
                }
            )
        return result
    if action.tool == "related":
        values = select(Indicator.value).where(Indicator.sample_id == sample.id)
        rows = db.execute(
            select(Sample.id, Sample.sha256, Indicator.value)
            .join(Indicator, Indicator.sample_id == Sample.id)
            .where(
                Sample.workspace_id == sample.workspace_id,
                Sample.id != sample.id,
                Indicator.value.in_(values),
            )
            .distinct()
            .limit(action.limit)
        )
        return [
            {
                "sample_id": r[0],
                "sha256": r[1],
                "shared_indicator": r[2],
                "limitation": "Shared infrastructure does not establish family identity",
            }
            for r in rows
        ]
    return []


def run_investigation(investigation_id):
    with session_scope() as db:
        claimed = db.execute(
            update(Investigation)
            .where(Investigation.id == investigation_id, Investigation.status == "queued")
            .values(status="running")
        )
        if claimed.rowcount != 1:
            return

    def cancelled():
        with session_scope() as db:
            return db.get(Investigation, investigation_id).cancelled

    def persist(trace=None, result=None, status=None):
        with session_scope() as db:
            row = db.get(Investigation, investigation_id)
            if trace is not None:
                row.trace = trace
            if result is not None:
                # Failures/cancellation must remain attached to the original
                # analysis and runtime, so the overview can show their status.
                binding = {
                    key: row.result[key] for key in ("analysis_id", "runtime_task_id") if key in row.result
                }
                row.result = {**binding, **result}
            if status:
                row.status = status

    client = Ollama()
    trace: list[dict] = []
    evidence = {}
    start = time.monotonic()
    try:
        with session_scope() as db:
            run = db.get(Investigation, investigation_id)
            sample = db.get(Sample, run.sample_id)
            if run.cancelled:
                persist(status="cancelled")
                return
            question = run.question
            automatic = question == AUTO_QUESTION
            analysis_id = run.result.get("analysis_id") if automatic else None
            compared = db.get(Sample, run.compare_sample_id) if run.compare_sample_id else None
            if compared and compared.workspace_id != sample.workspace_id:
                raise ValueError("Comparison workspace mismatch")
        names = [m["name"] for m in client.models()]
        if settings().ollama_model not in names:
            raise ValueError(f"Model {settings().ollama_model} is not installed; pull it in Ollama")
        persist(status="running")
        messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question}]
        if automatic:
            from services.ai.automatic import summarize

            result, trace = summarize(client, analysis_id, cancelled, run.result.get("runtime_task_id"))
            result.update(
                model=settings().ollama_model,
                prompt_version="automatic-assessment-v6-bounded-embedded-review",
                elapsed_seconds=round(time.monotonic() - start, 2),
                machine_generated=True,
            )
            persist(trace=trace, result=result, status="completed")
            return
        # Initial deterministic retrieval guarantees evidence even on weak tool-planning models.
        for tool in ["android", "heuristics", "indicators", "dynamic"]:
            with session_scope() as db:
                rows = retrieve(db, sample, AgentAction.model_validate({"tool": tool, "limit": 12}))
            for row in rows:
                if "evidence_id" in row:
                    evidence[row["evidence_id"]] = row
            trace.append(
                {
                    "tool": tool,
                    "arguments": {"limit": 12},
                    "result": rows,
                    "elapsed": time.monotonic() - start,
                }
            )
        if compared:
            for tool in ["metadata", "indicators", "heuristics"]:
                with session_scope() as db:
                    rows = retrieve(db, compared, AgentAction.model_validate({"tool": tool, "limit": 12}))
                for row in rows:
                    row["sample_id"] = compared.id
                    if "evidence_id" in row:
                        evidence[row["evidence_id"]] = row
                trace.append({"tool": "compare_" + tool, "result": rows, "sample_id": compared.id})
        persist(trace=trace)
        for step in range(settings().agent_max_steps):
            if cancelled():
                raise InterruptedError("Cancelled")
            if time.monotonic() - start > settings().ollama_timeout * 2:
                raise TimeoutError("Investigation runtime budget exceeded")
            context = json.dumps(trace, ensure_ascii=False)[-22000:]
            action_raw, _ = client.structured(
                messages
                + [
                    {
                        "role": "user",
                        "content": "UNTRUSTED_TOOL_DATA:\n"
                        + context
                        + "\nChoose the next read-only evidence tool, or finish. Do not repeat a tool/query already used.",
                    }
                ],
                AgentAction.model_json_schema(),
                cancelled=cancelled,
            )
            action = AgentAction.model_validate(action_raw)
            if action.tool == "finish":
                break
            if any(
                t["tool"] == action.tool and t.get("arguments", {}).get("query", "") == action.query
                for t in trace
            ):
                break
            with session_scope() as db:
                rows = retrieve(db, sample, action)
            for row in rows:
                if "evidence_id" in row:
                    evidence[row["evidence_id"]] = row
            trace.append(
                {
                    "tool": action.tool,
                    "arguments": action.model_dump(),
                    "result": rows,
                    "elapsed": time.monotonic() - start,
                }
            )
            persist(trace=trace)
        # Only evidence included in the final bounded context may be cited.
        selected = {}
        size = 0
        for key, row in evidence.items():
            encoded = json.dumps(row, ensure_ascii=False, sort_keys=True)
            if size + len(encoded) > 24000:
                continue
            selected[key] = row
            size += len(encoded)
        draft = ""
        last_flush = time.monotonic()

        def on_chunk(chunk):
            nonlocal draft, last_flush
            draft += chunk
            if time.monotonic() - last_flush > 0.7:
                persist(result={"unvalidated_draft": draft, "machine_generated": True})
                last_flush = time.monotonic()

        raw, stats = client.structured(
            messages
            + [
                {
                    "role": "user",
                    "content": "UNTRUSTED_EVIDENCE_JSON:\n"
                    + json.dumps(selected, ensure_ascii=False, sort_keys=True)
                    + "\nReturn conclusions grounded in these facts. If insufficient, return no claims and list unknowns.",
                }
            ],
            Conclusion.model_json_schema(),
            on_chunk=on_chunk,
            cancelled=cancelled,
        )
        try:
            result = validate_conclusion(raw, selected)
        except ValueError:
            # One bounded repair, keeping the same evidence and strict validation.
            raw, stats = client.structured(
                messages
                + [
                    {
                        "role": "user",
                        "content": "UNTRUSTED_EVIDENCE_JSON:\n"
                        + json.dumps(selected, ensure_ascii=False, sort_keys=True)
                        + "\nPrevious output had invalid citations. Return at most three claims; copy each supporting_fact EXACTLY from a fact value and use its evidence_id. If uncertain return no claims and explain in unknowns.",
                    }
                ],
                Conclusion.model_json_schema(),
                cancelled=cancelled,
            )
            result = validate_conclusion(raw, selected)
        result.update(
            model=settings().ollama_model,
            prompt_version=PROMPT_VERSION,
            usage=stats,
            elapsed_seconds=round(time.monotonic() - start, 2),
            machine_generated=True,
        )
        persist(trace=trace, result=result, status="completed")
    except InterruptedError:
        persist(trace=trace, result={"reason": "Cancelled by analyst"}, status="cancelled")
    except Exception as exc:
        persist(trace=trace, result={"error": type(exc).__name__, "reason": str(exc)[:500]}, status="failed")
    finally:
        client.close()
