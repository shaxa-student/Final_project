"""Exercise report options, Android details, profile and batch controls with our benign fixture account."""

import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from pypdf import PdfReader

root = Path(__file__).resolve().parents[1]
creds = json.loads((root / "var/smoke-credentials.json").read_text())
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium", headless=True, args=["--no-sandbox"])
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("http://localhost:3000")
    page.get_by_label("Email", exact=True).fill(creds["email"])
    page.get_by_label("Password", exact=True).fill(creds["password"])
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("heading", name="Less noise. More insight.")).to_be_visible(timeout=20000)
    page.get_by_role("button", name="Settings", exact=True).click()
    expect(page.get_by_label("Profile email")).to_have_value(creds["email"])
    page.get_by_role("button", name="Library", exact=True).click()
    page.get_by_text("Filters & sorting", exact=True).click()
    page.get_by_label("Sort samples", exact=True).select_option("name")
    page.get_by_label("Tag filter").fill("fixture")
    expect(page.get_by_role("button", name="hello-world.apk", exact=True)).to_be_visible()
    page.get_by_role("button", name="Select page", exact=True).click()
    page.get_by_label("Batch verdict").select_option("no_detection")
    page.get_by_role("button", name="Review selected", exact=True).click()
    expect(page.get_by_role("button", name="Review selected", exact=True)).to_be_disabled()
    page.get_by_role("button", name="hello-world.apk", exact=True).click()
    page.get_by_role("button", name="More »", exact=True).click()
    page.get_by_role("tab", name="Android", exact=True).click()
    page.screenshot(path=str(root / "docs/android-controls.png"), full_page=True)
    page.get_by_role("tab", name="Reports", exact=True).click()
    page.get_by_label("intelligence", exact=True).uncheck()
    expect(page.get_by_role("link", name="PDF ↓").first).to_be_visible()
    count = page.get_by_role("link", name="PDF ↓").count()
    page.get_by_role("button", name="Generate report").click()
    expect(page.get_by_role("link", name="PDF ↓")).to_have_count(count + 1, timeout=120000)
    with page.expect_download() as download:
        page.get_by_role("link", name="PDF ↓").first.click()
    content = Path(download.value.path()).read_bytes()
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(content)).pages)
    assert "External reputation" not in text
    assert "Analysis coverage" in text
    page.get_by_role("button", name="Back to library", exact=False).click()
    page.set_viewport_size({"width": 390, "height": 844})
    page.screenshot(path=str(root / "docs/mobile.png"), full_page=True)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert not errors, errors
    browser.close()
print(
    "PASS real browser: profile display, library sort/tag, batch review, clickable Android details, selected report sections and mobile layout"
)
