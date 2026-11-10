from apps.api.aegis.config import settings
from apps.api.aegis.db import SessionLocal
from apps.api.aegis.models import Investigation
from services.ai.agent import run_investigation


def test_bounded_agent_rejects_unapproved_tool(sample, user, monkeypatch):
    from services.ai.ollama import Ollama

    monkeypatch.setattr(Ollama, "models", lambda self: [{"name": settings().ollama_model}])
    monkeypatch.setattr(
        Ollama,
        "structured",
        lambda *a, **k: ({"tool": "shell", "query": "touch /tmp/escape", "limit": 1}, {}),
    )
    with SessionLocal() as db:
        run = Investigation(
            sample_id=sample["sample"]["id"],
            user_id=user["id"],
            question="Explain this sample",
            model=settings().ollama_model,
        )
        db.add(run)
        db.commit()
        iid = run.id
    run_investigation(iid)
    with SessionLocal() as db:
        run = db.get(Investigation, iid)
        assert run.status == "failed"
        assert run.result["error"] == "ValidationError"
