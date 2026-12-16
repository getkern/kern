# /// script
# dependencies = ["kern-sandbox", "playwright"]
# ///
"""An agent's first step, in a Kern Browser: start it, drive it with Playwright over CDP, read a page.

    uv run 13-browser-playwright.py

Playwright only connects (no browser download): Chromium runs in a kern container. Any model can sit
in place of the fixed steps below: it picks the next action, Playwright performs it.
"""
from kern_sandbox import browser
from playwright.sync_api import sync_playwright

b = browser("ex-playwright")
try:
    with sync_playwright() as pw:
        page = pw.chromium.connect_over_cdp(b.cdp_url).contexts[0].new_page()
        page.goto("https://en.wikipedia.org/wiki/Alan_Turing")
        print(page.title())
        first = page.locator("#mw-content-text p:not(.mw-empty-elt)").first.inner_text()
        print(first[:200])
finally:
    b.close()
