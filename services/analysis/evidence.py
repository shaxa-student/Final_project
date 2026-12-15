"""Stable citation records for persisted provider and sandbox observations."""

from sqlalchemy import and_, or_, select

from apps.api.aegis.models import Analysis, Observation, SandboxTask


def belongs_to_run(model, payload, run):
    """Prefer explicit analysis IDs. Match legacy records by the time between analyses."""
    bound = payload["analysis_id"].as_string()
    newer = (
        select(Analysis.id)
        .where(
            Analysis.sample_id == run.sample_id,
            Analysis.created_at > run.created_at,
            Analysis.created_at <= model.created_at,
        )
        .exists()
    )
    return and_(
        model.sample_id == run.sample_id,
        or_(bound == run.id, and_(bound.is_(None), model.created_at >= run.created_at, ~newer)),
    )


def external_evidence(row: Observation | SandboxTask) -> dict:
    provider = isinstance(row, Observation)
    return {
        "id": ("provider:" if provider else "sandbox:") + row.id,
        "sample_id": row.sample_id,
        "analysis_id": None,
        "kind": "provider_assertion" if provider else "sandbox_observation",
        "source_tool": row.provider if isinstance(row, Observation) else "Android isolated VM",
        "tool_version": "provider HTTP API"
        if provider
        else str(row.data.get("info", {}).get("guest", "Android VM")),
        "location": {"observation_id": row.id}
        if isinstance(row, Observation)
        else {"remote_task_id": row.remote_id},
        "fact": {
            "status": row.status,
            "data": row.data,
            **({"diagnostic": row.diagnostic} if isinstance(row, SandboxTask) else {}),
        },
        "created_at": row.created_at.isoformat(),
        "confidence": "provider_assertion" if provider else "sandbox_observed",
        "limitations": [
            "Provider statements require attribution."
            if provider
            else "Observed in the sandbox; not automatically attributed C2."
        ],
    }


def lookup_external(db, evidence_id: str) -> dict | None:
    prefix, separator, value = evidence_id.partition(":")
    model = {"provider": Observation, "sandbox": SandboxTask}.get(prefix)
    if not separator or model is None:
        return None
    row = db.get(model, value)
    return external_evidence(row) if row else None
