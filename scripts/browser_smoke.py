"""Optional end-to-end dashboard smoke test against bundled Chromium.

Install the PDF extra and Playwright; run `python -m playwright install chromium` first.
The input fixtures are entirely synthetic. The test uses only a local loopback server.
"""
from pathlib import Path
from threading import Thread
import sys
from playwright.sync_api import expect, sync_playwright
from triageledger.ui import make_server

ROOT = Path(__file__).resolve().parents[1]


def main():
    with make_server(0) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 960}, accept_downloads=True)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{server.server_port}/")
                page.locator("#current").set_input_files([ROOT / "examples" / name for name in ("current.sarif", "semgrep.json", "bandit.json", "trivy.json")])
                page.locator("#baseline").set_input_files(ROOT / "examples/baseline.json")
                page.locator("#report-title").fill("Synthetic security review")
                page.locator("#build").click()
                expect(page.locator("#active")).to_have_text("6", timeout=15000)
                assert page.locator("#new").text_content() == "5"
                assert page.locator("#resolved").text_content() == "1"
                if len(sys.argv) > 1:
                    page.screenshot(path=sys.argv[1], full_page=True)
                page.locator("#severity-filter").select_option("high")
                assert page.locator("#rows tr").count() == 2
                with page.expect_download() as download:
                    page.locator("[data-format=csv]").click()
                csv = download.value.path().read_text(encoding="utf-8")
                assert "DEMO-0001" in csv and "EX001" in csv and "DEMO-CFG" not in csv
                with page.expect_download() as download:
                    page.locator("[data-format=pdf]").click()
                assert download.value.path().read_bytes().startswith(b"%PDF-")
                page.locator("#severity-filter").select_option("")
                page.locator("#search").fill("Synthetic package")
                assert page.locator("#rows tr").count() == 1
                page.locator("#search").fill("")
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.locator("main").bounding_box()["width"] <= 390
                assert page.locator("#build").is_visible()
                assert not errors, errors
                browser.close()
                print("Browser smoke test passed: upload, baseline, filters, exports, mobile width.")
        finally:
            server.shutdown()
            thread.join(timeout=5)

if __name__ == "__main__":
    main()
