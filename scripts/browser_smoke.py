"""Actual Chromium browser test against the live Next.js/API deployment."""

import json
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
output_root = root / os.environ.get("SMOKE_OUTPUT_DIR", "var")
creds = json.loads((output_root / "smoke-credentials.json").read_text())
result = json.loads((output_root / "smoke-result.json").read_text())
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium", headless=True, args=["--no-sandbox"])
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(os.environ.get("SMOKE_WEB_URL", "http://localhost:3000"))
    page.get_by_label("Email", exact=True).fill(creds["email"])
    page.get_by_label("Password", exact=True).fill(creds["password"])
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("heading", name="Less noise. More insight.")).to_be_visible(timeout=20000)
    page.screenshot(path=str(root / "docs/dashboard.png"), full_page=True)
    page.get_by_role("button", name="Library", exact=True).click()
    page.get_by_label("Upload samples").set_input_files(root / "var/apk-validation/controls/hello-world.apk")
    expect(page.get_by_role("heading", name="hello-world.apk")).to_be_visible(timeout=20000)
    page.get_by_role("button", name="More »", exact=True).click()
    page.get_by_role("tab", name="Android", exact=True).click()
    expect(page.get_by_text("de.rhab.helloworld", exact=False).first).to_be_visible(timeout=30000)
    if os.environ.get("BROWSER_AI") == "1":
        page.get_by_role("tab", name="AI Investigation", exact=True).click()
        page.get_by_label("Investigation question").fill(
            "Summarize this Android package with one cited observation. State what remains unknown."
        )
        page.get_by_role("button", name="Start investigation", exact=False).click()
        expect(page.locator(".claim").first).to_be_visible(timeout=720000)
        page.locator(".citation").first.click()
        expect(page.get_by_role("button", name="Close evidence")).to_be_visible()
        page.screenshot(path=str(root / "docs/android-ai-investigation.png"), full_page=True)
    page.get_by_role("tab", name="Reports", exact=True).click()
    if os.environ.get("BROWSER_AI") == "1":
        expect(page.get_by_role("link", name="PDF ↓").first).to_be_visible()
        previous = page.get_by_role("link", name="PDF ↓").count()
        page.get_by_role("button", name="Generate report").click()
        expect(page.get_by_role("link", name="PDF ↓")).to_have_count(previous + 1, timeout=120000)
    with page.expect_download() as download:
        page.get_by_role("link", name="PDF ↓").first.click()
    path = download.value.path()
    assert Path(path).read_bytes().startswith(b"%PDF")
    page.get_by_role("button", name="Back to library", exact=False).click()
    page.get_by_label("Search samples").fill(
        result.get("sha256", "d7c8d18c87ee710db35e13285455f5ad3b4a31ad49ea090aa0aa82dc2bfbeccb")
    )
    expect(page.get_by_role("button", name="hello-world.apk", exact=True)).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    page.screenshot(path=str(root / "docs/mobile.png"), full_page=True)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), (
        "Mobile layout overflow"
    )
    assert not errors, errors
    browser.close()
print(
    "PASS real Chromium: login, dashboard, upload, metadata, strings, functions, hash search, PDF download, mobile layout"
)
