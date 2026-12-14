"""Publish frozen Android object-flow regression with complete case accounting."""

import hashlib
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from weasyprint import HTML

from scripts.benchmark_android_holdout import verify_freeze
from services.analysis.benchmark import evaluate

BASE = Path("var/android-flow-20261022")
OUTPUT = Path("docs/android-flow-evaluation")


def esc(value):
    return html.escape(str(value))


def main():
    freeze = json.loads((BASE / "detector-freeze.json").read_text())
    verify_freeze(freeze)
    freeze_hash = hashlib.sha256((BASE / "detector-freeze.json").read_bytes()).hexdigest()
    rows, batches = [], {}
    for name, folder in [
        ("malware-a", "malware-a-results"),
        ("malware-b", "malware-b-results"),
        ("benign", "benign-results"),
        ("fresh10", "fresh10/results"),
    ]:
        p = BASE / folder / "summary.json"
        batch = json.loads(p.read_text())
        assert batch["detector_unchanged"] and batch["detector_freeze_sha256"] == freeze_hash
        batches[name] = {
            "path": str(p),
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "wall_seconds": batch["wall_seconds"],
        }
        rows.extend(batch["samples"])
    assert len(rows) == len({r["sha256"] for r in rows}) == 145
    old = {
        r["sha256"]: r for r in json.loads(Path("docs/android-deep-evaluation.json").read_text())["samples"]
    }
    prior = [r for r in rows if r["sha256"] in old]
    fresh = [r for r in rows if r["sha256"] not in old]
    assert len(prior) == 135 and len(fresh) == 10 and not any(r["prior_overlap"] for r in fresh)
    groups = {
        "Main 40 — development regression": [r for r in prior if r.get("evaluation_group") == "previous_40"],
        "Earlier 30 — regression": [r for r in prior if r.get("evaluation_group") == "original_30"],
        "Previous 20 — regression": [r for r in prior if r.get("evaluation_group") == "previous_20"],
        "Previous ten-sample check — now regression": [
            r for r in prior if r["label"] == "malware" and r.get("evaluation_group") == "previous_fresh10"
        ],
        "35 selected benign controls": [r for r in prior if r["label"] == "benign"],
        "Ten additional APKs — post-freeze check": fresh,
    }
    assert [len(x) for x in groups.values()] == [40, 30, 20, 10, 35, 10]
    recovered = [
        r
        for r in prior
        if r["label"] == "malware"
        and (r.get("score") or 0) >= 70
        and (old[r["sha256"]].get("score") or 0) < 70
    ]
    lost = {
        key: [r["sha256"] for r in prior if (r.get(key) or 0) < 70 and (old[r["sha256"]].get(key) or 0) >= 70]
        for key in ["score", "independent_score"]
    }
    metrics = {
        name: {"combined": evaluate(rs), "signature_independent": evaluate(rs, "independent_score")}
        for name, rs in groups.items()
    }
    malware = [r for r in prior if r["label"] == "malware"]
    totals = {"combined": evaluate(malware), "signature_independent": evaluate(malware, "independent_score")}
    oldfreeze = json.loads((BASE / "baseline-freeze.json").read_text())
    assert all(freeze["files"][n] == h for n, h in oldfreeze["files"].items() if n.startswith("rules/"))
    workflow_path = BASE / "live-simplocker/workflow.json"
    workflow = json.loads(workflow_path.read_text()) if workflow_path.exists() else None
    audit = {
        "scope": "135-case development regression plus ten post-freeze research APKs; not a population accuracy estimate",
        "metrics": metrics,
        "prior_100_malware": totals,
        "recovered": [
            {
                "family": r["family"],
                "sha256": r["sha256"],
                "before": old[r["sha256"]]["score"],
                "after": r["score"],
                "independent_after": r["independent_score"],
                "findings": r["behavior_findings"],
            }
            for r in recovered
        ],
        "lost_positives": lost,
        "batches": batches,
        "freeze_sha256": freeze_hash,
        "tests": (BASE / "tests.log").read_text(),
        "workflow": workflow,
        "investigation": json.loads((BASE / "investigation.json").read_text()),
        "samples": rows,
        "model_weights_changed": False,
        "identity_rules_added": False,
        "threshold": 70,
    }
    css = re.search(r"<style>(.*?)</style>", Path("services/reports/report.html").read_text(), re.S)[1]
    css += "\n@page{@top-left{content:'AEGISRE / DETECTION EVALUATION'}@bottom-left{content:'Frozen Android object-flow evaluation'}}.ledger td{font-size:8px}.hash{font:7px monospace;overflow-wrap:anywhere}.case{margin:14px 0;padding:12px;border-left:3px solid #9bb7f3;background:#f4f8ff}"
    target = next(iter(metrics.values()))
    doc = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>DroidLens Android flow evaluation</title><style>'
        + css
        + "</style></head><body>"
    )
    doc += '<div class="brand">AEGISRE / ANDROID INTELLIGENCE</div><div class="edition">October 22, 2026 · Frozen detector evaluation</div><h1>Recovering<br>missed behavior</h1><p class="cover-subtitle">Object-field tracking, cloud writes and loaded ransomware screens.</p>'
    doc += f'<div class="metrics"><div class="metric"><div class="eyebrow">Main development set</div><div class="score">{target["combined"]["true_positives"]}<span class="score-denominator">/40</span></div></div><div class="metric"><div class="eyebrow">Signatures excluded</div><div class="score">{target["signature_independent"]["true_positives"]}<span class="score-denominator">/40</span></div></div><div class="metric"><div class="eyebrow">All prior malware</div><div class="score">{totals["combined"]["true_positives"]}<span class="score-denominator">/100</span></div></div></div>'
    doc += '<div class="notice">40/40 and 90–98% deployment reliability remain unvalidated. Previous samples are development regression. Additional APKs exclude known exact training/prior hashes, but family overlap, old research labels and selection bias remain. Inconclusive results and failures stay in the denominator.</div>'
    doc += "<h2>Complete results</h2><table><thead><tr><th>Sample group</th><th>All layers</th><th>Signatures excluded</th><th>Abstentions<br>all / independent</th></tr></thead><tbody>"
    for name, m in metrics.items():
        a, b = m["combined"], m["signature_independent"]
        count = a["malware"] or a["benign"]
        field = "true_positives" if a["malware"] else "false_positives"
        qualifier = " alerts" if a["benign"] else ""
        doc += f"<tr><td>{esc(name)}</td><td>{a[field]}/{count}{qualifier}</td><td>{b[field]}/{count}{qualifier}</td><td>{a['abstentions']} / {b['abstentions']}</td></tr>"
    doc += '</tbody></table><p class="section-note">Threshold remains 70/100. Model weights and rules/catalog data are unchanged. Benign alerts are not verified-clean counts. Static benchmark scores exclude runtime and AI. Additional selection policy: SHA256(object-flow-v1:family), then first eligible sample SHA per family, cap ten. No detector changes after viewing those results.</p>'
    doc += "<h2>Newly detected cases</h2>"
    for r in recovered:
        titles = "; ".join(f["title"] for f in r["behavior_findings"] if f.get("points", 0) >= 70)
        doc += f'<div class="finding"><strong>{esc(r["family"])} · {old[r["sha256"]]["score"]} → {r["score"]}</strong><p>{esc(titles)}</p><span class="citation">{r["sha256"]}</span></div>'
    doc += "<p>Lost prior positives: " + esc({k: len(v) for k, v in lost.items()}) + ".</p>"
    doc += "<h2>Why these were missed</h2><p>The cloud-write miss required values to survive branches and pass through Java object setters/getters. The former analyzer recognized private-data and networking APIs but did not resolve that object path. The ransomware miss required an actually loaded layout and concrete background Thread callbacks to connect payment-to-unlock text with file-operation capabilities.</p><p>These checks do not use sample hashes, package identities or family labels. Unknown calls invalidate object fields; overwritten values and mismatched branch values are discarded. Ransomware requires a loaded payment screen plus background enumeration, encryption-mode initialization, encrypted-stream writes and deletion. Ordinary cloud use, encryption or payment text alone does not qualify.</p>"
    doc += '<p class="section-note">API semantics: <a href="https://firebase.google.com/docs/database/android/read-and-write">Firebase object serialization and writes</a>; <a href="https://developer.android.com/reference/android/service/notification/NotificationListenerService">Android notification callbacks and dismissal</a>. Local instruction offsets and immutable parent evidence remain the detection witnesses.</p>'
    doc += "<h2>Validation and scope</h2><p>260 backend tests passed; backend lint and type checks passed. Controls cover overwritten fields, wrong receivers, private getters, unknown mutators, branch disagreement, unstarted Threads, decryption-only code, unloaded layouts, ordinary payment pages and no-op UI overrides. These unit scenarios are not counted as real malware detections.</p>"
    if workflow:
        doc += "<h3>Fresh upload through automatic AI and report</h3><table><tbody>"
        for label, key in [
            ("Sample", "family"),
            ("Static analysis", "static_seconds"),
            ("VM complete, from upload", "runtime_complete_seconds"),
            ("Report downloaded, from upload", "report_downloaded_seconds"),
            ("Final triage score / 100", "risk_score"),
            ("Automatic AI", "ai_status"),
            ("AI bound to this runtime", "runtime_ai_binding_verified"),
            ("PDF pages", "pdf_pages"),
        ]:
            value = workflow.get(key, "Unavailable")
            if key.endswith("seconds") and isinstance(value, (int, float)):
                value = f"{value:.1f} seconds"
            doc += f"<tr><th>{esc(label)}</th><td>{esc(value)}</td></tr>"
        doc += "</tbody></table>"
        for note in workflow.get("review_notes", []):
            doc += "<p>" + esc(note) + "</p>"
    doc += '<h2 class="section-start">Remaining gaps</h2>'
    for case in audit["investigation"]["cases"]:
        doc += (
            '<div class="case"><h3>'
            + esc(case["family"])
            + "</h3><p>"
            + esc(case["finding"])
            + "</p><p><strong>Next evidence needed:</strong> "
            + esc(case["next_step"])
            + "</p></div>"
        )
    for name, rs in groups.items():
        doc += (
            '<h2 class="section-start">'
            + esc(name)
            + '</h2><table class="ledger"><thead><tr><th style="width:39%">Sample</th><th style="width:13%">Before</th><th style="width:14%">Now<br>all / independent</th><th>Coverage</th></tr></thead><tbody>'
        )
        for r in sorted(rs, key=lambda x: (x["family"], x["sha256"])):
            before = old.get(r["sha256"], {})
            warnings = [w for ws in r["coverage_warnings"].values() for w in ws]
            detail = (
                "Complete within implemented static scope"
                if r["analysis_complete"]
                else "Inconclusive coverage"
            )
            if r["failures"]:
                detail += ": " + "; ".join(r["failures"].values())
            elif warnings:
                detail += ": " + "; ".join(warnings[:2])
            doc += f'<tr><td>{esc(r["family"])}<br><span class="hash">{r["sha256"]}</span></td><td>{esc(before.get("score", "—"))}</td><td>{esc(r.get("score"))} / {esc(r.get("independent_score"))}</td><td>{esc(detail)}</td></tr>'
        doc += "</tbody></table>"
    doc += (
        "<h2>Reproduction</h2><p>All samples, timing records, failures, manifests and frozen source are retained under var/android-flow-20261022. APK bytes remain in private quarantine. The report JSON includes all 145 results.</p><pre>"
        + esc(json.dumps({"freeze_sha256": freeze_hash, "batches": batches}, indent=2))
        + "</pre></body></html>"
    )
    OUTPUT.with_suffix(".json").write_text(json.dumps(audit, indent=2) + "\n")
    OUTPUT.with_suffix(".html").write_text(doc)
    HTML(string=doc).write_pdf(OUTPUT.with_suffix(".pdf"))
    for source, destination in [
        (BASE / "detector-freeze.json", "android-flow-detector-freeze.json"),
        (BASE / "investigation.json", "android-flow-investigation.json"),
        (BASE / "fresh10/results/summary.json", "android-flow-fresh10.json"),
    ]:
        Path("docs", destination).write_bytes(source.read_bytes())
    regression = {
        "scope": "135 prior cases; development regression, not an untouched holdout",
        "detector_freeze_sha256": freeze_hash,
        "detector_unchanged": True,
        "metrics": {k: v for k, v in metrics.items() if not k.startswith("Ten additional")},
        "lost_positives": lost,
        "samples": prior,
    }
    Path("docs/android-flow-regression.json").write_text(json.dumps(regression, indent=2) + "\n")
    validation = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "scope": audit["scope"],
        "tests": {
            "backend": 260,
            "backend_test_log": (BASE / "tests.log").read_text(),
            "backend_lint": (BASE / "lint.log").read_text(),
            "backend_types": (BASE / "types.log").read_text(),
            "frontend": "No frontend changes in this release",
        },
        "detector_freeze": freeze,
        "deployed_hashes": json.loads((BASE / "deployed-hashes.json").read_text()),
        "workflow": workflow,
        "prior_100_malware": totals,
        "lost_positives": lost,
        "reports": {
            str(OUTPUT.with_suffix(suffix)): hashlib.sha256(
                OUTPUT.with_suffix(suffix).read_bytes()
            ).hexdigest()
            for suffix in [".pdf", ".html", ".json"]
        },
        "limitations": [
            "Prior 135 cases informed development; they are regression data.",
            "Fresh ten exclude known exact training/prior hashes, not family or lineage overlap.",
            "Research labels and sampling do not establish current deployment accuracy.",
            "Static metrics do not measure runtime or AI detection accuracy.",
            "Benign abstentions and failures are retained; zero alerts does not establish specificity.",
        ],
    }
    Path("docs/android-flow-release-validation.json").write_text(json.dumps(validation, indent=2) + "\n")
    print(
        json.dumps(
            {"prior_100": totals, "lost_positives": lost, "recovered": [r["family"] for r in recovered]},
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
