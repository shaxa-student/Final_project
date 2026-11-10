"""Verify responsive navigation, upload failures, disclosures and downloads on both deployments."""

import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
out = root / "var/ui-redesign-validation"
out.mkdir(exist_ok=True)
results = []
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium", headless=True, args=["--no-sandbox"])
    for port, cred in [(3000, "var/smoke-credentials.json"), (3001, "var/compose/smoke-credentials.json")]:
        c = json.loads((root / cred).read_text())
        context = browser.new_context(viewport={"width": 1440, "height": 1000})
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"http://localhost:{port}")
        expect(page.get_by_role("button", name="Sign in", exact=True)).to_be_visible()
        page.screenshot(path=str(out / f"auth-final-{port}.png"), full_page=True, animations="disabled")
        page.get_by_label("Email", exact=True).fill(c["email"])
        page.get_by_label("Password", exact=True).fill(c["password"])
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Less noise. More insight.")).to_be_visible(timeout=30000)
        page.screenshot(path=str(out / f"dashboard-final-{port}.png"), full_page=True, animations="disabled")
        # Invalid files must produce a visible recoverable error, with no stalled button.
        page.get_by_label("Upload samples").set_input_files(
            {"name": "not-an-apk.txt", "mimeType": "text/plain", "buffer": b"UI rejection test only"}
        )
        expect(page.get_by_role("alert")).to_be_visible(timeout=15000)
        expect(page.get_by_role("button", name="Analyze an APK")).to_be_enabled()
        page.get_by_role("button", name="Library", exact=True).click()
        page.get_by_role("button", name="Open Zazdi-original.apk", exact=True).first.click()
        expect(page.get_by_role("button", name="More »", exact=True)).to_be_visible(timeout=30000)
        page.get_by_role("button", name="More »", exact=True).click()
        overview = page.get_by_role("tab", name="Overview", exact=True)
        overview.focus()
        page.keyboard.press("ArrowRight")
        expect(page.get_by_role("tab", name="Android", exact=True)).to_be_focused()
        expect(page.get_by_role("tab", name="Android", exact=True)).to_have_attribute("aria-selected", "true")
        page.keyboard.press("Home")
        expect(overview).to_be_focused()
        page.get_by_role("button", name="Less detail", exact=True).click()
        page.screenshot(path=str(out / f"assessment-final-{port}.png"), full_page=True, animations="disabled")
        for width in [1440, 1024, 768, 390, 320]:
            page.set_viewport_size({"width": width, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (port, width)
        expect(page.get_by_role("button", name="Log out", exact=True).last).to_be_visible()
        page.screenshot(
            path=str(out / f"assessment-mobile-final-{port}.png"), full_page=True, animations="disabled"
        )
        page.emulate_media(reduced_motion="reduce")
        assert page.locator(".content").evaluate("e=>getComputedStyle(e).animationName") == "none"
        with page.expect_download() as dl:
            page.get_by_role("link", name="Download PDF", exact=True).click()
        dest = out / f"ui-download-final-{port}.pdf"
        dl.value.save_as(str(dest))
        assert dest.read_bytes().startswith(b"%PDF")
        results.append(
            {
                "port": port,
                "browser_errors": errors,
                "widths": [1440, 1024, 768, 390, 320],
                "overflow": False,
                "keyboard_tabs": True,
                "mobile_logout": True,
                "upload_rejection": True,
                "pdf_download": True,
                "reduced_motion": True,
            }
        )
        assert not errors, errors
        context.close()
    browser.close()
(out / "ui-release-validation.json").write_text(json.dumps(results, indent=2))
print(json.dumps(results))
