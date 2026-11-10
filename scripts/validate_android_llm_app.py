"""Read-only full automatic-summary compatibility check of an experimental local model."""

import argparse
import json
import os
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--analysis-id", required=True)
    parser.add_argument("--runtime-id")
    parser.add_argument("--expected-decision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("Use a fresh output path.")
    # Applies only to this process, never .env or the running web/worker services.
    os.environ["OLLAMA_MODEL"] = args.model
    from apps.api.aegis.config import settings
    from services.ai.automatic import summarize
    from services.ai.ollama import Ollama

    class RecordingOllama(Ollama):
        def structured(self, *values, **kwargs):
            self.raw, stats = super().structured(*values, **kwargs)
            return self.raw, stats

    client = RecordingOllama()
    then = time.monotonic()
    scope = "Read-only application compatibility fixture, not independent detection validation."
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        result, trace = summarize(
            client,
            args.analysis_id,
            cancelled=lambda: False,
            runtime_task_id=args.runtime_id,
        )
        assert result["assurance"]["decision"] == args.expected_decision
        assert result["assurance"]["safe_to_install"] is False
        assert result["reverse_review"]["score_effect"] == 0
        if args.expected_decision == "quarantine":
            assert result["assessment"]["verdict"] == "likely_malicious"
        assert result["runtime_task_id"] == args.runtime_id
        report = {
            "status": "passed",
            "model": args.model,
            "seconds": round(time.monotonic() - then, 2),
            "result": result,
            "trace": trace,
            "raw": client.raw,
            "checks": {
                "expected_disposition_preserved": True,
                "no_install_authorization": True,
                "no_risk_score_change": True,
                "automatic_observations_validated": True,
                "runtime_id_preserved": True,
            },
            "scope": scope,
            "read_timeout_seconds": settings().ollama_timeout,
        }
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"model": args.model, "seconds": report["seconds"], "checks": report["checks"]}))
    except Exception as exc:
        args.output.write_text(
            json.dumps(
                {
                    "status": "failed",
                    "model": args.model,
                    "seconds": round(time.monotonic() - then, 2),
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "scope": scope,
                    "read_timeout_seconds": settings().ollama_timeout,
                },
                indent=2,
            )
            + "\n"
        )
        raise
    finally:
        client.close()


if __name__ == "__main__":
    main()
