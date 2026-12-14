"""Render auditable baseline, regression and fresh-corpus results into HTML/PDF."""

import argparse
import hashlib
import html
import json
from pathlib import Path

from weasyprint import HTML


def esc(value):
    return html.escape(str(value))


def pct(value):
    return "—" if value is None else f"{value * 100:.1f}%"


def render(baseline, regression, fresh, output, workflow=None):
    records = [
        ("Original independent baseline", baseline),
        ("After fixes: development regression", regression),
        ("Fresh archived malware: 40-family check", fresh),
    ]
    cards, tables, provenance, headline_rows = [], [], [], []
    for title, path in records:
        data = json.loads(path.read_text())
        provenance.append({"file": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        combined, independent = data["combined"], data["signature_independent"]
        headline_rows.append(
            f"<tr><td>{esc(title)}</td><td>{combined['true_positives']}/{combined['malware']}</td><td>{independent['true_positives']}/{independent['malware']}</td></tr>"
        )
        combined_fp = (
            f"{combined['false_positives']}/{combined['benign']}" if combined["benign"] else "Not measured"
        )
        independent_fp = (
            f"{independent['false_positives']}/{independent['benign']}"
            if independent["benign"]
            else "Not measured"
        )
        cards.append(f"""<section><h2>{esc(title)}</h2><table><tr><th>Measure</th><th>All detection layers</th><th>Signatures/reputation excluded</th></tr>
<tr><td>Malware flagged at ≥70</td><td><b>{combined["true_positives"]}/{combined["malware"]}</b> · {pct(combined["recall"])}</td><td><b>{independent["true_positives"]}/{independent["malware"]}</b> · {pct(independent["recall"])}</td></tr>
<tr><td>Recall 95% interval</td><td>{"–".join(pct(v) for v in combined["recall_95ci"])}</td><td>{"–".join(pct(v) for v in independent["recall_95ci"])}</td></tr>
<tr><td>Benign high-risk alerts</td><td>{combined_fp}</td><td>{independent_fp}</td></tr>
<tr><td>Abstentions (all labels)</td><td>{combined["abstentions"]}</td><td>{independent["abstentions"]}</td></tr>
<tr><td>Missed / abstained malware</td><td>{combined["missed_or_abstained_malware"]}</td><td>{independent["missed_or_abstained_malware"]}</td></tr></table>
<p>Batch wall time: {data["wall_seconds"]:.1f}s. Median individual static analysis: {data["sample_median_seconds"]:.1f}s. Concurrent CPU work affects these timings.</p></section>""")
        rows = []
        for row in data["samples"]:
            if row.get("prior_overlap"):
                status = "Excluded: prior overlap"
            elif row.get("score") is not None and row["score"] >= 70:
                status = "High-risk evidence"
            elif not row.get("analysis_complete"):
                status = "Abstained / incomplete"
            else:
                status = "Below threshold"
            all_score = row.get("score") if row.get("score") is not None else "—"
            independent_score = (
                row.get("independent_score") if row.get("independent_score") is not None else "—"
            )
            rows.append(
                f"<tr><td class='hash'>{esc(row['sha256'])}</td><td>{esc(row['label'])}<br>{esc(row['family'])}</td><td>{esc(all_score)}</td><td>{esc(independent_score)}</td><td>{esc(status)}</td></tr>"
            )
        tables.append(
            f"<section class='appendix'><h2>{esc(title)} · sample ledger</h2><table><thead><tr><th>Original SHA-256</th><th>Reference label / family</th><th>All</th><th>Independent</th><th>Outcome</th></tr></thead><tbody>{''.join(rows)}</tbody></table></section>"
        )
    document = """<!doctype html><html><head><meta charset="utf-8"><title>DroidLens Android detection evaluation</title><style>
@page{size:A4;margin:18mm;@bottom-right{content:counter(page);color:#64748b;font-size:9pt}}
body{font:10pt sans-serif;color:#17243b;line-height:1.5}header{padding:24px;background:linear-gradient(120deg,#eff6ff,#e0e7ff);border-radius:16px;border-left:6px solid #2563eb}h1{font-size:25pt;margin:5px 0}h2{font-size:14pt;color:#1e40af}section{margin:20px 0}table{width:100%;border-collapse:collapse;font-size:9pt}th{text-align:left;background:#1e3a8a;color:white}td,th{padding:9px;border-bottom:1px solid #dbe4f0}tr:nth-child(even){background:#f1f5f9}b{color:#1d4ed8;font-size:13pt}.note{padding:15px;background:#fff7ed;border-left:4px solid #ea580c}.hash{font:7pt monospace;width:38%;overflow-wrap:anywhere;word-break:break-all}.appendix{break-before:page}.appendix td{font-size:8pt;padding:6px}a{color:#1d4ed8}pre{white-space:pre-wrap;word-break:break-all;font-size:8pt}thead{display:table-header-group}tr{break-inside:avoid}
</style></head><body><header><small>AEGISRE / ANDROID / EVALUATION RECORD</small><h1>Detection, measured.</h1><p>Original baseline, development regression, and a separate fresh-corpus check.</p></header>
<div class="note"><strong>No 90–98% reliability claim.</strong> A risk score is a triage index, not a probability. A high-risk flag is not proof of malicious intent. A missed or incomplete scan never establishes safety. Improving results on samples used for development does not establish independent accuracy.</div>"""
    document += (
        "<section><h2>All three results at a glance</h2><table><tr><th>Evaluation</th><th>All layers</th><th>Signatures/reputation excluded</th></tr>"
        + "".join(headline_rows)
        + "</table></section>"
    )
    document += "".join(cards)
    document += """<section><h2>What changed</h2><ul><li>CRC-verified inspection of APK entries with false encryption flags, while retaining the original bytes and encryption/expansion checks.</li><li>Bounded embedded-APK discovery by file magic across resource paths and disguised filenames.</li><li>Declared call paths between network readers and accessibility control; register provenance for JSON-driven SMS, including one exact helper boundary.</li><li>Multiple private-provider collection paths to HTTP/Socket.IO alongside microphone and accessibility text collection.</li></ul><p>No benchmark hash, family name, package name, domain or reference label was added as a detection rule. Thresholds and learned model weights were unchanged.</p></section>
<section><h2>How to interpret these results</h2><p>The baseline used all 30 new-malware and 25 benign APKs from the pinned <a href="https://github.com/ZhengXR930/MalEval">MalEval research corpus</a>. Three benign exact-hash overlaps were excluded from independent denominators, leaving 30 malware and 22 benign samples. The same corpus became development regression data once its misses were inspected.</p><p>The fresh check selects one SHA-sorted APK per eligible archived family, ordered alphabetically, up to 40 families. Exact overlaps with the available LAMDA training/evaluation records and prior local result hashes were excluded before running the frozen detector. It contains older malware only: it cannot measure specificity or current-day population accuracy. Family and code-lineage overlap with training are not eliminated.</p><p>Labels come from the research corpus. Report-hash corroboration is recorded where available; benign labels were not independently recertified. This is a local external-corpus evaluation, not an independent laboratory audit. Runtime and AI are excluded from these detection metrics. Failures and incomplete negative results remain abstentions.</p><p>Static paths are bounded and do not prove full argument-level data flow, runtime reachability, lack of consent or malicious intent. Legitimate remote-support, automation and management apps may trigger high-risk review. Native code, reflection, delayed execution and unavailable downloaded payloads remain coverage limits.</p></section>"""
    if workflow:
        timing = json.loads(workflow.read_text())
        document += f"""<section><h2>Real browser workflow</h2><p>Original APK SHA-256: <code>{esc(timing["sha256"])}</code>. Size: {timing["size_bytes"]:,} bytes. A repeated upload created a fresh analysis; storage bytes were deduplicated.</p><p>Upload acknowledged in {timing["upload_ack_seconds"]:.2f}s. Full automatic workflow reached its terminal state in {timing["workflow_terminal_seconds"]:.1f}s; PDF downloaded at {timing["report_downloaded_seconds"]:.1f}s. Runtime-to-AI binding verified: {esc(timing["runtime_ai_binding_verified"])}. PDF sample hash verified: {esc(timing["pdf_sample_hash_verified"])}. Browser errors: {esc(timing["browser_errors"])}.</p><p>These timings include sandbox observation and CPU-local AI. The final retry ran after the static batches; an earlier attempt under shared CPU load timed out in AI and is preserved separately. No controlled speed comparison was performed. A completed workflow does not imply complete malware execution or full runtime coverage.</p></section>"""
        provenance.append(
            {"file": str(workflow), "sha256": hashlib.sha256(workflow.read_bytes()).hexdigest()}
        )
    document += "".join(tables)
    document += (
        '<section class="appendix"><h2>Evidence integrity</h2><pre>'
        + esc(json.dumps(provenance, indent=2))
        + "</pre></section></body></html>"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.with_suffix(".html").write_text(document)
    HTML(string=document).write_pdf(output.with_suffix(".pdf"))
    output.with_suffix(".json").write_text(
        json.dumps(
            {
                "inputs": provenance,
                "report_pdf_sha256": hashlib.sha256(output.with_suffix(".pdf").read_bytes()).hexdigest(),
            },
            indent=2,
        )
    )
    print(output.with_suffix(".pdf"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--regression", type=Path, required=True)
    parser.add_argument("--fresh", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workflow", type=Path)
    args = parser.parse_args()
    render(args.baseline, args.regression, args.fresh, args.output, args.workflow)
