"""Exercise a real APK upload/re-analysis, structured evidence, automatic AI, and PDF download."""

import argparse
import json
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from playwright.sync_api import expect, sync_playwright
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--compose", action="store_true")
args = parser.parse_args()
stack = "compose" if args.compose else "native"
port = 3001 if args.compose else 3000
base = f"http://localhost:{port}"
credentials = json.loads(
    (
        ROOT / ("var/compose/smoke-credentials.json" if args.compose else "var/smoke-credentials.json")
    ).read_text()
)
source = ROOT / "var/apk-validation/InsecureBankv2.apk"
output = ROOT / "var/apk-validation" / stack
output.mkdir(exist_ok=True)


def normal(url):
    p = urlsplit(url)
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path, p.query, ""))


known = {
    normal(u)
    for u in json.loads((ROOT / "var/apk-validation/dex-string-table-comparison.json").read_text())[
        "unique_urls"
    ]
}
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium", args=["--no-sandbox"])
    page = browser.new_page(viewport={"width": 1440, "height": 1050})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(base)
    page.get_by_label("Email", exact=True).fill(credentials["email"])
    page.get_by_label("Password", exact=True).fill(credentials["password"])
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.get_by_role("button", name="Library", exact=True).click()
    existing = page.request.get(base + "/api/v1/samples?q=InsecureBankv2.apk").json()["items"]
    if existing:
        sid = existing[0]["id"]
        previous = page.request.get(base + f"/api/v1/samples/{sid}/briefing").json()["analysis_id"]
        page.get_by_label("Search samples").fill("InsecureBankv2.apk")
        page.get_by_role("button", name="InsecureBankv2.apk", exact=True).click()
        page.get_by_role("button", name="Re-analyze", exact=True).click()
    else:
        previous = None
        with page.expect_response(
            lambda r: "/samples/upload" in r.url and r.request.method == "POST", timeout=90000
        ) as event:
            page.get_by_label("Upload samples").set_input_files(str(source))
        assert event.value.ok, event.value.status
        existing = page.request.get(base + "/api/v1/samples?q=InsecureBankv2.apk").json()["items"]
        assert len(existing) == 1
        sid = existing[0]["id"]
    print("SAMPLE", stack, sid, flush=True)
    phases = []
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        brief = page.request.get(base + f"/api/v1/samples/{sid}/briefing").json()
        if brief["analysis_id"] == previous:
            page.wait_for_timeout(500)
            continue
        progress = brief["progress"]
        phase = f"{progress['percent']}% {progress['phase']}"
        if phase not in phases:
            phases.append(phase)
            print(phase, flush=True)
        report = brief.get("report")
        if not progress["active"] and report and report["status"] in {"completed", "failed"}:
            break
        page.wait_for_timeout(1500)
    assert report and report["status"] == "completed", brief
    assert brief["ai"]["status"] == "completed", brief["ai"]
    assert brief["android"]["url_count"] == len(known), brief["android"]
    assert brief["android"]["finding_count"] >= 2
    assert brief["android"]["security_score"] > 0
    assert brief["risk_score"] == 0, "Do not inflate malware risk for security configuration findings"
    detail = page.request.get(base + f"/api/v1/samples/{sid}").json()
    android = page.request.get(base + f"/api/v1/samples/{sid}/evidence?kind=android").json()["items"][0]
    assert not android["fact"]["coverage_warnings"], android["fact"]["coverage_warnings"]
    indicators = page.request.get(base + f"/api/v1/samples/{sid}/evidence?kind=indicator&limit=500").json()
    assert len(indicators["items"]) == indicators["total"]
    urls = {e["fact"]["value"] for e in indicators["items"] if e["fact"]["type"] == "url"}
    assert known <= urls, known - urls
    assert all(e["location"]["sources"] for e in indicators["items"])
    for filename, data in [
        ("briefing.json", brief),
        ("detail.json", detail),
        ("android.json", android),
        ("indicators.json", indicators),
    ]:
        (output / filename).write_text(json.dumps(data, indent=2))
    expect(page.locator(".android-summary")).to_contain_text("57")
    expect(page.locator(".ai-assessment")).to_contain_text("Android inspection")
    expect(page.get_by_role("link", name="Download PDF", exact=True)).to_be_visible(timeout=20000)
    page.screenshot(path=str(ROOT / f"docs/android-{stack}-overview.png"), full_page=True)
    with page.expect_download() as event:
        page.get_by_role("link", name="Download PDF", exact=True).click()
    dest = Path("/home/arcanum/Downloads") / f"DroidLens-InsecureBankv2-Android-{stack}.pdf"
    event.value.save_as(str(dest))
    pdf = PdfReader(dest)
    pdf_text = "\n".join(p.extract_text() for p in pdf.pages)
    assert "Android application assessment" in pdf_text and "com.android.insecurebankv2" in pdf_text
    assert "Application is debuggable" in pdf_text and "http://www.google.com" in pdf_text
    for fmt in ["json", "html"]:
        response = page.request.get(base + f"/api/v1/reports/{report['id']}/download?format={fmt}")
        assert response.ok
        (output / f"report.{fmt}").write_bytes(response.body())
    snapshot = json.loads((output / "report.json").read_text())
    report_urls = {
        e["fact"]["value"]
        for e in snapshot["evidence"]
        if e["kind"] == "indicator" and e["fact"]["type"] == "url"
    }
    assert known <= report_urls
    page.get_by_role("button", name="More »", exact=True).click()
    page.get_by_role("tab", name="Android", exact=True).click()
    expect(page.get_by_role("heading", name="Security findings", exact=True)).to_be_visible()
    expect(page.get_by_text("SMS sending · 1 recorded source locations", exact=True)).to_be_visible()
    page.screenshot(path=str(ROOT / f"docs/android-{stack}-details.png"), full_page=True)
    for width in [320, 390, 768, 1440]:
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
    page.get_by_role("tab", name="Overview", exact=True).click()
    page.set_viewport_size({"width": 390, "height": 844})
    page.screenshot(path=str(ROOT / f"docs/android-{stack}-mobile.png"), full_page=True)
    assert not errors, errors
    result = {
        "passed": True,
        "sample_id": sid,
        "analysis_id": brief["analysis_id"],
        "report_id": report["id"],
        "expected_dex_urls": len(known),
        "app_urls": len(urls),
        "matched_urls": len(known & urls),
        "security_findings": brief["android"]["finding_count"],
        "security_review_priority": brief["android"]["security_score"],
        "malware_triage_score": brief["risk_score"],
        "ai_status": brief["ai"]["status"],
        "pdf_pages": len(pdf.pages),
        "download": str(dest),
        "phases": phases,
        "browser_errors": errors,
        "android_coverage_warnings": android["fact"]["coverage_warnings"],
    }
    (ROOT / f"docs/android-{stack}-validation.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2), flush=True)
    browser.close()
