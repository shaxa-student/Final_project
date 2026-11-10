import json
import os
import time
from pathlib import Path

import httpx

from apps.api.aegis.config import settings
from packages.shared_schemas.contracts import AgentAction, Conclusion
from services.ai.agent import validate_conclusion
from services.ai.ollama import Ollama

root = Path(__file__).resolve().parents[1]
output_root = root / os.environ.get("SMOKE_OUTPUT_DIR", "var")
client = Ollama()
models = client.models()
assert settings().ollama_model in [m["name"] for m in models], models
fixture = {
    "fixture-1": {"fact": {"value": "https://example.test/status", "provenance": "extracted_candidate"}}
}
raw, stats = client.structured(
    [
        {
            "role": "system",
            "content": "Return JSON matching the schema. Cite only fixture-1; supporting_fact must be the exact text https://example.test/status. This URL is an extracted candidate, not confirmed C2.",
        },
        {"role": "user", "content": json.dumps(fixture)},
    ],
    Conclusion.model_json_schema(),
)
validated = validate_conclusion(raw, fixture)
action, _ = client.structured(
    [{"role": "user", "content": "Choose the indicators tool with limit 5 and empty query."}],
    AgentAction.model_json_schema(),
)
assert AgentAction.model_validate(action).tool == "indicators"
client.close()
print(
    "PASS actual Ollama structured response, citation validation and structured tool planner",
    settings().ollama_model,
    stats,
    flush=True,
)
credentials = json.loads((output_root / "smoke-credentials.json").read_text())
smoke = json.loads((output_root / "smoke-result.json").read_text())
with httpx.Client(
    base_url=os.environ.get("SMOKE_API_URL", "http://127.0.0.1:8000/api/v1"), timeout=30
) as http:
    r = http.post("/auth/login", json=credentials)
    r.raise_for_status()
    http.headers["X-CSRF-Token"] = r.json()["csrf"]
    r = http.post(
        "/ai/investigations",
        json={
            "sample_id": smoke["sample_id"],
            "question": "Identify the example.test URL as an extracted candidate, with a citation. Can we confirm C2? Finish after checking indicators.",
        },
    )
    r.raise_for_status()
    iid = r.json()["id"]
    for _ in range(480):
        result = http.get("/ai/investigations/" + iid).json()
        if result["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(2)
    assert result["status"] == "completed", result
    assert result["result"]["claims"], result
    (output_root / "live-ai-result.json").write_text(json.dumps(result, indent=2))
    print(
        "PASS actual API -> Celery -> Ollama bounded agent",
        iid,
        "tools:",
        [t["tool"] for t in result["trace"]],
        flush=True,
    )
