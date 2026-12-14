"""Publish the benign-control regression without treating missing coverage as clean."""

import hashlib
import html
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path

from weasyprint import HTML

from services.analysis.benchmark import evaluate

BASE = Path("var/android-benign-20261023")
OUTPUT = Path("docs/android-benign-evaluation")


def esc(value):
    return html.escape(str(value))


def main():
    freeze_path = BASE / "release-freeze.json"
    freeze = json.loads(freeze_path.read_text())
    freeze_hash = hashlib.sha256(freeze_path.read_bytes()).hexdigest()
    differences = [
        name
        for name, digest in freeze["files"].items()
        if hashlib.sha256(Path(name).read_bytes()).hexdigest() != digest
    ]
    if set(differences) - {"services/sandbox/scenarios.py"}:
        raise ValueError("Static detector changed after evaluation: " + str(differences))
    batches, rows = {}, []
    for name, expected in [("benign", 35), ("malware", 110)]:
        path = BASE / (name + "-final") / "summary.json"
        batch = json.loads(path.read_text())
        assert batch["detector_unchanged"] and batch["detector_freeze_sha256"] == freeze_hash
        assert len(batch["samples"]) == expected
        batches[name] = {
            "path": str(path),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "deep_analysis_enabled": name == "benign",
            "wall_seconds": batch["wall_seconds"],
            "median_sample_seconds": batch["sample_median_seconds"],
        }
        rows.extend(batch["samples"])
    assert len(rows) == len({r["sha256"] for r in rows}) == 145
    assert all(r["prior_overlap"] and r["split"] == "regression" for r in rows)
    baseline = json.loads(Path("docs/android-flow-evaluation.json").read_text())["samples"]
    old = {r["sha256"]: r for r in baseline}
    benign = [r for r in rows if r["label"] == "benign"]
    malware = [r for r in rows if r["label"] == "malware"]
    core_projection = []
    for row in benign:
        deep_warnings = set(row["deep_analysis"].get("coverage_warnings", []))
        warnings = {
            k: [w for w in values if not (k == "heuristics" and w in deep_warnings)]
            for k, values in row["coverage_warnings"].items()
        }
        warnings = {k: v for k, v in warnings.items() if v}
        core_projection.append(
            {
                **row,
                "coverage_warnings": warnings,
                "analysis_complete": row["input_valid"] and not row["failures"] and not warnings,
            }
        )
    metrics = {
        "previous_static_benign": evaluate([r for r in baseline if r["label"] == "benign"]),
        "current_static_benign_without_deep_gaps_projection": evaluate(core_projection),
        "current_benign_with_deep_analysis": evaluate(benign),
        "malware_scoring_regression": evaluate(malware),
        "malware_signature_independent": evaluate(malware, "independent_score"),
    }
    lost = {
        key: [
            r["sha256"] for r in malware if (old[r["sha256"]].get(key) or 0) >= 70 and (r.get(key) or 0) < 70
        ]
        for key in ["score", "independent_score"]
    }
    validation_path = BASE / "final-validation.json"
    validation = json.loads(validation_path.read_text()) if validation_path.exists() else None
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Previously used regression controls; no independent accuracy or safety estimate.",
        "metrics": metrics,
        "batches": batches,
        "lost_prior_malware_positives": lost,
        "static_freeze_sha256": freeze_hash,
        "post_benchmark_runtime_only_changes": differences,
        "model_weights_changed": False,
        "identity_rules_added": False,
        "threshold": 70,
        "technical_references": [
            "https://github.com/secure-software-engineering/FlowDroid/blob/v2.15.1/soot-infoflow-summaries/src/soot/jimple/infoflow/methodSummary/taintWrappers/ReportMissingSummaryWrapper.java",
            "https://www.slf4j.org/api/org/slf4j/simple/SimpleLogger.html",
        ],
        "validation": validation,
        "limitations": [
            "All 145 APKs were previously used. Labels and representativeness are not independently established.",
            "Comparable static completeness is a projection excluding only the newly enabled deep-analysis gaps; production keeps those gaps.",
            "The 110-malware regression disables the score-neutral deep pass. It measures scoring preservation, not runtime/AI accuracy.",
            "Benign deep passes use production settings. No-output, missing-model, native, size and timeout gaps remain inconclusive.",
            "Timings were measured under concurrent benchmark and runtime/CPU-AI load, not a controlled latency comparison.",
            "Zero high-risk alerts is not proof of safety, specificity or absence of false negatives.",
        ],
        "samples": rows,
        "comparable_static_projection": core_projection,
    }
    OUTPUT.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n")
    css = """
    @page {size:A4;margin:17mm;@bottom-right{content:counter(page) ' / ' counter(pages);font-size:8px;color:#64748b}}
    body{font:11px/1.5 sans-serif;color:#17253b}h1{font-size:30px;line-height:1.15}h2{font-size:18px;margin-top:24px}
    .eyebrow{color:#2563eb;font-size:10px;letter-spacing:2px}.hero{padding:22px;background:#eff6ff;border-top:5px solid #2563eb}
    .note{padding:12px;background:#fff7ed;border-left:3px solid #f59e0b}table{width:100%;border-collapse:collapse;margin:14px 0}
    th{background:#17253b;color:white;text-align:left}td,th{padding:7px;border-bottom:1px solid #dbe4ef;vertical-align:top}
    tr:nth-child(even){background:#f5f8fc}tr{break-inside:avoid}code{font:8px monospace;overflow-wrap:anywhere}.muted{color:#53647c}
    .ledger{font-size:9px}.complete{color:#166534}.gap{color:#9a3412}.page{break-before:page}
    """
    document = f"<!doctype html><html><head><meta charset='utf-8'><title>Android benign-control validation</title><style>{css}</style></head><body>"
    document += "<div class='hero'><div class='eyebrow'>AEGISRE · OCTOBER 23, 2026</div><h1>Benign-control<br>validation</h1><p>Parser fixes, bounded analysis and honest coverage reporting.</p></div>"
    document += "<h2>Measured outcomes</h2><table><tr><th>Check</th><th>Result</th><th>Meaning</th></tr>"
    display = [
        (
            "Previous static controls",
            metrics["previous_static_benign"]["true_negatives"],
            "Original checks completed without reported gaps.",
        ),
        (
            "Current comparable static checks",
            metrics["current_static_benign_without_deep_gaps_projection"]["true_negatives"],
            "Projection for comparison only; excludes deep-pass gaps, not a production verdict.",
        ),
        (
            "Current checks including deep analysis",
            metrics["current_benign_with_deep_analysis"]["true_negatives"],
            "Production static/deep completeness; runtime assessed separately.",
        ),
    ]
    for title, value, meaning in display:
        document += f"<tr><td>{esc(title)}</td><td>{value}/35</td><td>{esc(meaning)}</td></tr>"
    document += f"<tr><td>Benign high-risk alerts</td><td>{metrics['current_benign_with_deep_analysis']['false_positives']}/35</td><td>Threshold remains 70/100.</td></tr>"
    document += f"<tr><td>Malware detections retained</td><td>{metrics['malware_scoring_regression']['true_positives']}/110</td><td>{metrics['malware_signature_independent']['true_positives']}/110 without signatures/reputation; prior positives lost: {len(lost['score'])} combined, {len(lost['independent_score'])} independent.</td></tr></table>"
    document += "<div class='note'>These are regression results. A low score with missing coverage remains inconclusive. No APK is certified safe to install.</div>"
    document += "<h2>What changed</h2><p>Resource-backed manifest booleans resolve only when all packaged configurations agree. Larger initializers retain bounded field-write evidence. Reverse graph reachability removes unrelated branches and roots before applying path-search limits. Empty missing-summary XML is no longer reported as missing library models. FlowDroid abort reasons are preserved.</p><p>Upload and broker limits are aligned at 128 MiB, with a separate 256 MiB expanded-data cap. Entry, member, compression-ratio and CRC checks remain. Fresh Android guests wait for writable shared storage before seeding and verifying synthetic fixtures.</p>"
    document += "<h2>Timing and scope</h2>"
    for name, batch in batches.items():
        seconds = [r["seconds"] for r in rows if r["label"] == name]
        document += f"<p>{esc(name.title())}: median {statistics.median(seconds):.1f}s per APK; range {min(seconds):.1f}–{max(seconds):.1f}s. Deep analysis {'enabled' if batch['deep_analysis_enabled'] else 'disabled for scoring regression'}. Runtime and CPU AI are excluded from these per-APK figures.</p>"
    if validation:
        document += (
            "<h2>Live upload and report</h2><p>"
            + esc(
                validation.get("workflow_summary", "See validation JSON for the complete runtime/AI record.")
            )
            + "</p>"
        )
    document += (
        "<h2>Limitations</h2><ul>"
        + "".join("<li>" + esc(t) + "</li>" for t in report["limitations"])
        + "</ul>"
    )
    document += "<h2 class='page'>All 35 benign controls</h2><table class='ledger'><tr><th>Control / SHA-256 prefix</th><th>Score</th><th>Static + deep result</th><th>Remaining gaps</th></tr>"
    for row in benign:
        gaps = sorted(set(w for values in row["coverage_warnings"].values() for w in values))
        gaps.extend(row["failures"].values())
        status = "Complete within configured checks" if row["analysis_complete"] else "Inconclusive"
        color = "complete" if row["analysis_complete"] else "gap"
        document += f"<tr><td>{esc(row.get('package') or row['family'])}<br><code>{row['sha256'][:16]}</code></td><td>{esc(row['score'])}</td><td class='{color}'>{status}</td><td>{'<br>'.join(esc(g) for g in gaps) or 'None reported'}</td></tr>"
    document += "</table><h2>Audit trail</h2><p class='muted'>The accompanying JSON retains all 145 original hashes, per-stage times, failures, evidence and the explicitly labelled completeness projection. Original benchmark and report versions remain unchanged.</p>"
    document += f"<p>Static detector freeze: <code>{freeze_hash}</code></p>"
    document += (
        "<p>Integration references: <a href='"
        + report["technical_references"][0]
        + "'>FlowDroid missing-summary XML format</a>; <a href='"
        + report["technical_references"][1]
        + "'>SLF4J diagnostic output configuration</a>.</p></body></html>"
    )
    OUTPUT.with_suffix(".html").write_text(document)
    destination = Path.home() / "Downloads/DroidLens-Benign-Validation-20261023.pdf"
    HTML(string=document, base_url=str(Path.cwd())).write_pdf(destination)
    print(json.dumps({"metrics": metrics, "lost_positives": lost, "pdf": str(destination)}, indent=2))


if __name__ == "__main__":
    main()
