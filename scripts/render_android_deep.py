"""Render the complete deep-analysis regression and per-miss investigation."""

import argparse
import hashlib
import html
import json
from pathlib import Path

from weasyprint import HTML

from scripts.benchmark_android_holdout import verify_freeze
from services.analysis.benchmark import evaluate


def esc(value):
    return html.escape(str(value))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render(folder, output):
    freeze_path = folder / "detector-freeze.json"
    freeze = json.loads(freeze_path.read_text())
    verify_freeze(freeze)
    rows, batches = [], {}
    for name in ["malware70", "benign35", "previous20"]:
        path = folder / (name + "-results") / "summary.json"
        data = json.loads(path.read_text())
        assert data["detector_unchanged"] and data["detector_freeze_sha256"] == digest(freeze_path)
        rows.extend(data["samples"])
        batches[name] = {"path": str(path), "sha256": digest(path), "wall_seconds": data["wall_seconds"]}
    assert len(rows) == len({r["sha256"] for r in rows}) == 125
    fresh_path = folder / "fresh10/results/summary.json"
    fresh = json.loads(fresh_path.read_text())
    assert fresh["detector_unchanged"] and fresh["detector_freeze_sha256"] == digest(freeze_path)
    fresh_rows = fresh["samples"]
    assert len(fresh_rows) == 10 and not any(r["prior_overlap"] for r in fresh_rows)
    assert not {r["sha256"] for r in rows} & {r["sha256"] for r in fresh_rows}
    batches["fresh10"] = {
        "path": str(fresh_path),
        "sha256": digest(fresh_path),
        "wall_seconds": fresh["wall_seconds"],
    }
    before = {}
    for path in [
        "docs/android-recall-regression.json",
        "docs/android-recall-untouched.json",
        "docs/android-recall-functional-benign.json",
    ]:
        before.update({r["sha256"]: r for r in json.loads(Path(path).read_text())["samples"]})
    groups = {
        "Target 40 malware — development regression": [
            r for r in rows if r["evaluation_group"] == "previous_40"
        ],
        "Earlier 30 malware — regression": [r for r in rows if r["evaluation_group"] == "original_30"],
        "Previous 20-sample check — now regression": [
            r for r in rows if r["evaluation_group"] == "previous_20"
        ],
        "All 35 selected benign controls": [r for r in rows if r["label"] == "benign"],
        "Ten previously untested APKs — post-freeze check": fresh_rows,
    }
    metrics = {
        name: {"combined": evaluate(rs), "signature_independent": evaluate(rs, "independent_score")}
        for name, rs in groups.items()
    }
    recovered = [
        r
        for r in rows
        if r["label"] == "malware"
        and (r.get("score") or 0) >= 70
        and (before[r["sha256"]].get("score") or 0) < 70
    ]
    lost = {
        field: [
            r["sha256"]
            for r in rows
            if (r.get(field) or 0) < 70 and (before[r["sha256"]].get(field) or 0) >= 70
        ]
        for field in ["score", "independent_score"]
    }
    investigation = json.loads((folder / "miss-investigation.json").read_text())
    workflow_path = folder / "live-leakerlocker/workflow.json"
    workflow = json.loads(workflow_path.read_text()) if workflow_path.exists() else None
    benign = groups["All 35 selected benign controls"]
    target = groups["Target 40 malware — development regression"]
    c = sum((r.get("score") or 0) >= 70 for r in target)
    i = sum((r.get("independent_score") or 0) >= 70 for r in target)
    fp = sum((r.get("score") or 0) >= 70 for r in benign)
    audit = {
        "scope": "Static development regression; no independent 90–98% accuracy claim. Risk index is not a probability.",
        "groups": metrics,
        "recovered": [
            {
                "family": r["family"],
                "sha256": r["sha256"],
                "before": before[r["sha256"]]["score"],
                "after": r["score"],
                "independent_after": r["independent_score"],
                "findings": r["behavior_findings"],
            }
            for r in recovered
        ],
        "lost_positives": lost,
        "remaining_misses": [r["sha256"] for r in target if (r.get("score") or 0) < 70],
        "investigation": investigation,
        "batches": batches,
        "freeze_sha256": digest(freeze_path),
        "threshold": 70,
        "sample_identity_rules_added": False,
        "model_weights_changed": False,
        "tests": (folder / "tests.log").read_text(),
        "renamed_dex_check": json.loads((folder / "renamed-code-verification.json").read_text()),
        "workflow": workflow,
        "samples": rows + fresh_rows,
    }
    baseline_freeze = json.loads((folder / "baseline-freeze.json").read_text())
    assert all(freeze["files"][n] == h for n, h in baseline_freeze["files"].items() if n.startswith("rules/"))
    doc = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>DroidLens deeper Android evaluation</title><style>
@page{size:A4;margin:16mm;@bottom-right{content:counter(page);font:9pt sans-serif;color:#64748b}}
body{font:10pt sans-serif;color:#17243b;line-height:1.45}header{background:linear-gradient(120deg,#eff6ff,#dbeafe);padding:24px;border-left:6px solid #2563eb;border-radius:14px}h1{font-size:25pt;margin:5px 0}h2{font-size:15pt;color:#1d4ed8;margin-top:22px}h3{font-size:12pt;color:#334155}table{width:100%;border-collapse:collapse;font-size:9pt}th{background:#1e3a8a;color:white;text-align:left}td,th{padding:8px;border-bottom:1px solid #dbe4f0;vertical-align:top}tr:nth-child(even){background:#f1f5f9}tr{break-inside:avoid}thead{display:table-header-group}.note{background:#fff7ed;border-left:4px solid #ea580c;padding:12px;margin:16px 0}.cards{display:table;width:100%;margin:16px 0}.card{display:table-cell;width:33%;padding:12px;background:#eff6ff;color:#1e40af}.big{font-size:25pt;font-weight:bold}.page{break-before:page}.hash{font:7pt monospace;overflow-wrap:anywhere}.small{font-size:8pt;color:#475569}.fail{color:#b91c1c}a{color:#1d4ed8}pre{font:8pt monospace;white-space:pre-wrap;overflow-wrap:anywhere}.case{break-inside:avoid;margin:18px 0;padding:12px;border:1px solid #dbe4f0;border-radius:10px}
</style></head><body><header><small>AEGISRE / ANDROID / OCTOBER 21, 2026</small><h1>Deeper Android analysis</h1><p>Evidence recovery, all prior samples, and an explicit account of the remaining misses.</p></header>"""
    doc += f'<div class="cards"><div class="card"><span class="big">{c}/40</span><br>All detection layers</div><div class="card"><span class="big">{i}/40</span><br>Signatures and reputation excluded</div><div class="card"><span class="big">{fp}/35</span><br>Benign high-risk alerts</div></div>'
    doc += '<div class="note">40/40 has not been established. The 125 previously tested APKs are regression data. Ten additional APKs were selected after the detector freeze, excluding all known exact training/prior hashes. This small, older, family-overlapping research sample cannot establish general detection accuracy or bypass resistance. Inconclusive scans are retained and never counted as clean.</div>'
    doc += "<h2>Complete regression results</h2><table><thead><tr><th>Group</th><th>Combined</th><th>Independent</th><th>Abstentions<br>combined / independent</th></tr></thead><tbody>"
    for name, m in metrics.items():
        combined, independent = m["combined"], m["signature_independent"]
        field, total = ("true_positives", "malware") if combined["malware"] else ("false_positives", "benign")
        doc += f"<tr><td>{esc(name)}</td><td>{combined[field]}/{combined[total]}</td><td>{independent[field]}/{independent[total]}</td><td>{combined['abstentions']} / {independent['abstentions']}</td></tr>"
    doc += '</tbody></table><p class="small">Detection threshold remains 70/100. Model weights, signatures and reputation catalog are unchanged. All 125 regression cases and ten newly selected cases remain in their denominators, including tool failures and rejected oversized inputs. Benign labels are inherited from the corpus or official publishers, not independently recertified. Some controls overlap prior training/research; this is not a fresh specificity estimate. New APK selection: first SHA per eligible family, family order SHA256(deep-evidence-v1:family), cap ten; 1,008,381 LAMDA records and prior local hashes excluded. No changes after observing these outcomes.</p>'
    doc += "<h2>What changed</h2><ul><li>Resolve single-writer static provider URI fields and same-task AsyncTask lifecycle field correlations.</li><li>Require canonical Android callback signatures; unrelated overloads and conflicting field writes do not qualify.</li><li>Join loaded extortion-page content to its WebView bridge and native personal-data query path.</li><li>Recognize raw DEX headers even under misleading member filenames.</li><li>Expose unresolved loading/decryption/reflection as coverage gaps without assigning malware points.</li><li>Include newer deterministic behavior findings and their caveats in the automatic AI review. AI hypotheses retain zero score authority.</li></ul>"
    doc += "<h2>Newly recovered findings</h2><table><tr><th>Research label</th><th>Before → after</th><th>Independent</th><th>Evidence</th></tr>"
    for r in recovered:
        titles = "; ".join(f["title"] for f in r["behavior_findings"] if f.get("points", 0) >= 70)
        doc += f"<tr><td>{esc(r['family'])}</td><td>{before[r['sha256']]['score']} → {r['score']}</td><td>{r['independent_score']}</td><td>{esc(titles)}</td></tr>"
    doc += "</table><p>Lost prior positives: " + esc({k: len(v) for k, v in lost.items()}) + ".</p>"
    doc += "<h2>Validation</h2><p>230 tests passed. Full backend lint and type checks passed. The format-only check retains one pre-existing issue in services/analysis/storage.py; that file is unchanged. A real benign APK with renamed DEX members retained identical code hashes, parsed method counts, model output and findings; this altered static fixture was never executed. Unit controls cover overwritten fields, wrong receivers, unrelated callbacks, ordinary backup/payment pages, quoted threat examples, unused scripts and unsupported AI claims.</p>"
    if workflow:
        doc += "<h3>Fresh application workflow</h3><pre>" + esc(json.dumps(workflow, indent=2)) + "</pre>"
    else:
        doc += "<p>Full application workflow evidence is not included in this rendering.</p>"
    doc += '<div class="page"><h2>Investigation of all ten previous misses</h2><p>Manual code inspection explains the gaps below. Research identities organize this audit only; detector code does not use them. The proposed work for unresolved cases is not implemented or counted as detection.</p>'
    current = {r["sha256"]: r for r in rows}
    for case in investigation["cases"]:
        r = current[case["sha256"]]
        doc += f'<div class="case"><h3>{esc(case["family"])} · {esc(case["gap"])} · score {r["score"]}</h3><p>{esc(case["observed_in_bytes"])}</p><p><b>Change or remaining work:</b> {esc(case["change_or_next_work"])}</p><p class="hash">SHA-256 {case["sha256"]}</p>'
        doc += (
            '<p class="small">Code witnesses: '
            + "<br>".join(esc(m["method"]) for m in case["method_witnesses"][:3])
            + "</p>"
        )
        if case["research_context_url"]:
            doc += f'<p class="small"><a href="{esc(case["research_context_url"])}">Original researcher context</a>; '
            doc += (
                "exact sample hash corroborated in that report."
                if case["label_hash_corroboration"]
                else "exact sample hash was not newly corroborated against this primary report in this investigation."
            )
            doc += "</p>"
        doc += "</div>"
    doc += '</div><div class="page"><h2>Why a promised 40/40 would be misleading</h2><p>Remote page contents, server-supplied decryption values and native execution may not be recoverable from an APK alone. More complete data flow and controlled dynamic scenarios can close specific gaps; they cannot supply missing evidence or prove every possible path. Classifying all encrypted, advertising, notification or WebView apps as malware would inflate recall while harming legitimate apps.</p><p>The next validation must test newly implemented capabilities on unseen APKs and capability-matched legitimate apps. Keep the present set as a regression suite. A separate result of 40/40 would still require family-separated, time-separated and false-positive evaluation before supporting a broad reliability claim.</p></div>'
    for name, rs in groups.items():
        doc += f'<div class="page"><h2>{esc(name)}</h2><table><thead><tr><th>Sample / SHA-256</th><th>Before<br>all / independent</th><th>Now<br>all / independent</th><th>Coverage / failure</th></tr></thead><tbody>'
        for r in sorted(rs, key=lambda x: (x["family"], x["sha256"])):
            b = before.get(r["sha256"], {})
            warnings = [w for ws in r["coverage_warnings"].values() for w in ws]
            coverage = (
                "Complete within implemented static scope"
                if r["analysis_complete"]
                else "Inconclusive coverage"
            )
            if r["failures"]:
                coverage += ": " + "; ".join(r["failures"].values())
            elif warnings:
                coverage += ": " + "; ".join(warnings[:2])
            doc += f'<tr><td>{esc(r["family"])}<br><span class="hash">{r["sha256"]}</span></td><td>{b.get("score")} / {b.get("independent_score")}</td><td>{r.get("score")} / {r.get("independent_score")}</td><td class="small">{esc(coverage)}</td></tr>'
        doc += "</tbody></table></div>"
    doc += (
        "<h2>Reproduction</h2><p>The unchanged detector freeze covers "
        + str(len(freeze["files"]))
        + " files. Batch manifests, failures, timing records and per-sample evidence are retained in var/android-deep-20261021; this report JSON includes the complete sample ledger.</p><pre>"
        + esc(json.dumps({"freeze_sha256": digest(freeze_path), "batches": batches}, indent=2))
        + "</pre></body></html>"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.with_suffix(".json").write_text(json.dumps(audit, indent=2) + "\n")
    output.with_suffix(".html").write_text(doc)
    HTML(string=doc, base_url=str(Path.cwd())).write_pdf(output.with_suffix(".pdf"))
    print(
        json.dumps(
            {
                "target_combined": c,
                "target_independent": i,
                "benign_alerts": fp,
                "lost_positives": lost,
                "output": str(output),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=Path("var/android-deep-20261021"))
    parser.add_argument("--output", type=Path, default=Path("docs/android-deep-evaluation"))
    args = parser.parse_args()
    render(args.folder, args.output)
