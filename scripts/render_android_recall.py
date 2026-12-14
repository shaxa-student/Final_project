"""Report a recall regression separately from untouched post-freeze checks."""

import argparse
import hashlib
import html
import json
from pathlib import Path

from weasyprint import HTML

from services.analysis.benchmark import evaluate


def esc(value):
    return html.escape(str(value))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render(folder, output):
    paths = {
        "before_40": Path("docs/android-maleval-fresh.json"),
        "regression_100": folder / "results/summary.json",
        "untouched_20": folder / "untouched-20/results/summary.json",
        "functional_benign_5": folder / "functional-benign/results/summary.json",
        "freeze": folder / "detector-freeze.json",
        "manifest": folder / "manifest.json",
        "untouched_manifest": folder / "untouched-20/manifest.json",
        "benign_manifest": folder / "functional-benign/manifest.json",
    }
    data = {k: json.loads(p.read_text()) for k, p in paths.items()}
    prior_freeze = json.loads(Path("docs/android-maleval-release-detector-freeze.json").read_text())
    model_files = [name for name in prior_freeze["files"] if name.startswith("rules/android-model/")]
    if any(data["freeze"]["files"].get(name) != prior_freeze["files"][name] for name in model_files):
        raise ValueError("This report template requires unchanged learned model artifacts")
    for key in ("regression_100", "untouched_20", "functional_benign_5"):
        if not data[key]["detector_unchanged"] or data[key]["detector_freeze_sha256"] != digest(
            paths["freeze"]
        ):
            raise ValueError("Result does not belong to the unchanged candidate freeze")
    groups = {
        "Before: untouched 40-APK baseline": data["before_40"]["samples"],
        "After: same 40 APKs, now regression": [
            r for r in data["regression_100"]["samples"] if r["evaluation_group"] == "previous_40"
        ],
        "Earlier 30 malware: regression safeguard": [
            r for r in data["regression_100"]["samples"] if r["evaluation_group"] == "original_30"
        ],
        "Previously used 30 benign controls": [
            r for r in data["regression_100"]["samples"] if r["label"] == "benign"
        ],
        "Untouched 20 malware: post-freeze check": data["untouched_20"]["samples"],
        "Five functional benign apps: post-freeze check": data["functional_benign_5"]["samples"],
    }
    metrics = {
        name: {"combined": evaluate(rows), "signature_independent": evaluate(rows, "independent_score")}
        for name, rows in groups.items()
    }
    before = {r["sha256"]: r for r in data["before_40"]["samples"]}
    after = groups["After: same 40 APKs, now regression"]
    recovered = [
        r for r in after if (r.get("score") or 0) >= 70 and (before[r["sha256"]].get("score") or 0) < 70
    ]
    regressions = [
        r for r in after if (r.get("score") or 0) < 70 and (before[r["sha256"]].get("score") or 0) >= 70
    ]
    audit = {
        "scope": "Static-only risk detection. AI and sandbox accuracy are not measured. Development corpora cannot establish independent accuracy.",
        "groups": metrics,
        "recovered": [
            {
                "sha256": r["sha256"],
                "family": r["family"],
                "before": before[r["sha256"]]["score"],
                "after": r["score"],
                "independent_after": r["independent_score"],
                "findings": r["behavior_findings"],
            }
            for r in recovered
        ],
        "regressions": [r["sha256"] for r in regressions],
        "remaining_misses_40": [
            {
                "sha256": r["sha256"],
                "family": r["family"],
                "score": r["score"],
                "independent_score": r["independent_score"],
                "coverage_warnings": r["coverage_warnings"],
            }
            for r in after
            if (r.get("score") or 0) < 70
        ],
        "inputs": {k: {"path": str(p), "sha256": digest(p)} for k, p in paths.items()},
        "model_weights_changed": False,
        "risk_threshold": 70,
        "new_sample_specific_signatures": False,
    }
    document = """<!doctype html><html><head><meta charset="utf-8"><title>DroidLens Android recall evaluation</title><style>
@page{size:A4;margin:17mm;@bottom-right{content:counter(page);font-size:9pt;color:#64748b}}
body{font:10pt sans-serif;color:#17243b;line-height:1.45}header{background:linear-gradient(120deg,#eff6ff,#e0e7ff);border-left:6px solid #2563eb;padding:22px;border-radius:14px}h1{font-size:25pt;margin:6px 0}h2{color:#1d4ed8;font-size:14pt;margin-top:24px}table{border-collapse:collapse;width:100%;font-size:9pt}th{background:#1e3a8a;color:#fff;text-align:left}td,th{padding:8px;border-bottom:1px solid #dbe4f0}tr:nth-child(even){background:#f1f5f9}thead{display:table-header-group}tr{break-inside:avoid}b{color:#1d4ed8}.note{background:#fff7ed;border-left:4px solid #ea580c;padding:12px;margin:18px 0}.appendix{break-before:page}.hash{font:7pt monospace;overflow-wrap:anywhere;width:36%}.small{font-size:8pt}.bad{color:#b91c1c}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:7pt}
</style></head><body><header><small>AEGISRE / ANDROID / RECALL EVALUATION</small><h1>More evidence. Measured gains.</h1><p>Preserved baseline, complete regression, and post-freeze checks.</p></header>"""
    document += '<div class="note">The 40 samples used to guide these fixes are now regression data. Improved scores on them are not an independent accuracy estimate. A risk index is not malware probability. Incomplete scans and unsupported inputs remain visible.</div>'
    document += "<h2>Results at a glance</h2><table><tr><th>Corpus</th><th>All layers</th><th>Signatures/reputation excluded</th><th>Abstentions<br>all / independent</th></tr>"
    for name, pair in metrics.items():
        c, i = pair["combined"], pair["signature_independent"]
        field, total = ("true_positives", "malware") if c["malware"] else ("false_positives", "benign")
        label = " detected" if c["malware"] else " false alerts"
        document += f"<tr><td>{esc(name)}</td><td><b>{c[field]}/{c[total]}</b>{label}</td><td><b>{i[field]}/{i[total]}</b>{label}</td><td>{c['abstentions']} / {i['abstentions']}</td></tr>"
    document += '</table><p class="small">All 100 selected regression APKs are retained, including previously overlapping benign samples. Those 30 benign controls measure regression only. A below-threshold incomplete result is an abstention, not a clean outcome. The five functional controls and 20 additional malware samples were selected before their scans, after the detector freeze.</p>'
    document += "<h2>What improved</h2><ul><li>Private content-provider URI arguments are recognized when built from literal content URIs, including SMS and browser history.</li><li>Exact call paths include AsyncTask pre/post lifecycle callbacks and concrete Runnable scheduling through Handler, Executor and Activity APIs.</li><li>Connected SMS-to-device-lock/reset, real accessibility-service screen/network/control, concealed multi-provider collection, and synthetic press/release input combinations produce auditable risk findings.</li><li>Ordinary widget accessibility helpers no longer stand in for screen-reading services.</li></ul><p>Learned model weights and the ≥70 threshold are unchanged. No sample hash, family, package or C2 domain was added as a detector rule. Finding evidence distinguishes a direct call path from a common-caller correlation and does not claim argument taint, consent violations or runtime execution.</p>"
    document += f"<h2>Recovered samples: {len(recovered)}</h2><table><tr><th>Reference family</th><th>Before → after</th><th>New evidence</th></tr>"
    for r in recovered:
        findings = "<br>".join(esc(f["title"]) for f in r["behavior_findings"])
        document += f"<tr><td>{esc(r['family'])}</td><td>{before[r['sha256']]['score']} → {r['score']}</td><td>{findings}</td></tr>"
    document += "</table><h2>What the checks establish</h2><p>All samples are parsed as inert files; no APK is executed on the host. MalEval reference labels are research labels, not independently recertified ground truth. The extra 20 malware APKs exclude all previously tested hashes and available LAMDA training/evaluation hashes; family and code-lineage overlap remains possible. The archived malware corpus does not represent current deployment prevalence.</p><p>The five additional functional controls are official F-Droid suggested builds of KDE Connect, Fossify Messages, FairEmail, F-Droid and Termux, selected to exercise messaging, remote interaction and administrative features. They are publisher-sourced benign controls, not a representative specificity study. Size/expansion rejection and other coverage failures are retained in their ledger.</p><p>No 90–98% reliability claim follows from these measurements. Static capabilities can also appear in authorized management, automation, backup and remote-support software. Native code, reflection, encrypted/downloading payloads, general virtual dispatch and long-running behavior remain coverage limits. Automatic AI and isolated runtime are separate pipeline stages and were not included in these detection-rate calculations.</p>"
    live = folder / "live-callerspy"
    if (live / "timing.json").exists():
        timing = json.loads((live / "timing.json").read_text())
        brief = json.loads((live / "briefing.json").read_text())
        runtime = json.loads((live / "runtime.json").read_text())
        audit["browser_workflow"] = {
            "timing": timing,
            "risk_score": brief.get("risk_score"),
            "ai_status": brief.get("ai", {}).get("status"),
            "runtime_status": runtime.get("status"),
            "runtime_diagnostic": runtime.get("diagnostic"),
        }
        document += (
            "<h2>Actual browser upload and report</h2><p>CallerSpy sample SHA-256: "
            + esc(timing["sha256"])
            + f". The fresh web upload scored {brief.get('risk_score')}/100. AI status: {esc(brief.get('ai', {}).get('status'))}; "
            + f"runtime status: {esc(runtime.get('status'))}. PDF downloaded at {timing.get('report_downloaded_seconds', 'not completed')} seconds.</p>"
            + '<p class="note">The emulator rejected the native-library architecture (INSTALL_FAILED_NO_MATCHING_ABIS). '
            + "The completed static assessment must not be mistaken for observed runtime malware behavior. This failure is retained in the AI/report context.</p>"
        )
    for name, rows in groups.items():
        document += f'<section class="appendix"><h2>{esc(name)}</h2><table><thead><tr><th>SHA-256</th><th>Reference family / app</th><th>All / independent</th><th>Outcome / coverage</th></tr></thead><tbody>'
        for r in rows:
            score = r.get("score")
            independent = r.get("independent_score")
            status = (
                "High-risk evidence"
                if score is not None and score >= 70
                else "Abstained / incomplete"
                if not r.get("analysis_complete") or score is None
                else "Below threshold"
            )
            warnings = "; ".join(w for values in r.get("coverage_warnings", {}).values() for w in values)
            failures = "; ".join(f"{k}: {v}" for k, v in r.get("failures", {}).items())
            detail = (warnings + "; " + failures).strip("; ")
            document += f'<tr><td class="hash">{esc(r["sha256"])}</td><td class="small">{esc(r["family"])}</td><td>{esc(score)} / {esc(independent)}</td><td class="small">{esc(status)}<br>{esc(detail[:1400])}</td></tr>'
        document += "</tbody></table></section>"
    document += (
        '<section class="appendix"><h2>Evidence integrity</h2><pre>'
        + esc(json.dumps(audit["inputs"], indent=2))
        + "</pre></section></body></html>"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.with_suffix(".html").write_text(document)
    HTML(string=document).write_pdf(output.with_suffix(".pdf"))
    audit["report_pdf_sha256"] = digest(output.with_suffix(".pdf"))
    output.with_suffix(".json").write_text(json.dumps(audit, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    render(args.folder, args.output)
