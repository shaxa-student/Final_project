"""Verify native and Compose sessions coexist in one real browser cookie jar."""

import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium", headless=True, args=["--no-sandbox"])
    context = browser.new_context()
    pages = []
    for port, directory in [(3000, "var"), (3001, "var/compose")]:
        credentials = json.loads((root / directory / "smoke-credentials.json").read_text())
        page = context.new_page()
        page.goto(f"http://localhost:{port}")
        page.get_by_label("Email", exact=True).fill(credentials["email"])
        page.get_by_label("Password", exact=True).fill(credentials["password"])
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Less noise. More insight.")).to_be_visible(timeout=20000)
        pages.append(page)
    assert {"aegis_session", "aegis_compose_session"} <= {c["name"] for c in context.cookies()}
    for page in pages:
        page.reload()
        expect(page.get_by_role("heading", name="Less noise. More insight.")).to_be_visible(timeout=20000)
    browser.close()
print("PASS native and Compose sessions coexist after login and reload in one browser context")
