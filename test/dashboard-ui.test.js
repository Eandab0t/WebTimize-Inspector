import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { chromium } from "playwright-core";
import { findChrome } from "../src/core/browser.js";
import { startDashboard } from "../src/ui/dashboard.js";

// The API tests cannot see the page. This drives the real dashboard in headless Chrome and checks
// the wiring those tests miss: a scan renders finding cards, a saved scan reopens from the
// previous-scans list, a site crawl shows metric rows, and the page raises nothing while doing it.
test("the dashboard renders findings, reopens a scan and shows crawl metrics without page errors", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const browser = await chromium.launch({ executablePath: findChrome(), headless: true });
  const pageErrors = [];
  const consoleErrors = [];
  try {
    const context = await browser.newContext({ viewport: { width: 1024, height: 900 } });
    const page = await context.newPage();
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    page.on("console", (message) => {
      if (message.type() === "error") consoleErrors.push(message.text());
    });
    await page.goto(dashboard.url, { waitUntil: "networkidle" });
    assert.equal(await page.title(), "WebTimize Inspector");
    assert.equal(await page.locator("#result-panel").isHidden(), true);

    // A single-page scan must render finding cards, not an empty findings panel.
    await page.fill("#local-dir", path.resolve("fixtures/local-site"));
    await page.click("#scan-form button[type=submit]");
    await page.waitForFunction(() => {
      const panel = document.querySelector("#result-panel");
      return panel && !panel.classList.contains("hidden");
    }, null, { timeout: 120_000 });
    await page.waitForSelector("#findings .finding", { timeout: 20_000 });
    const findings = await page.locator("#findings .finding").count();
    assert.ok(findings > 0, "the findings list must render at least one finding");
    const total = await page.locator("#summary div").first().innerText();
    assert.match(total, /\d/, "the summary must show a count");

    // Reopening from Previous scans must render the saved report again (issue #6). Clearing first
    // proves the second render comes from the history list, not from the panel still being open.
    await page.click("#clear");
    assert.equal(await page.locator("#result-panel").isHidden(), true);
    await page.click(".history-row button");
    await page.waitForSelector("#result-panel:not(.hidden)", { timeout: 20_000 });
    await page.waitForSelector("#findings .finding", { timeout: 20_000 });
    assert.equal(await page.locator("#findings .finding").count(), findings);

    // A site crawl must keep the performance metrics (issue #7) and show its page table.
    await page.fill("#local-dir", path.resolve("fixtures/local-site"));
    await page.check("#crawl");
    await page.fill("#max-pages", "2");
    await page.fill("#max-depth", "1");
    await page.click("#scan-form button[type=submit]");
    await page.waitForFunction(() => document.querySelector("#result-panel")?.classList.contains("hidden"),
      null, { timeout: 20_000 });
    await page.waitForSelector("#result-panel:not(.hidden)", { timeout: 120_000 });
    await page.waitForSelector("#site-pages .metrics-table", { timeout: 20_000 });
    const metricRows = await page.locator("#metrics tr").count();
    assert.ok(metricRows >= 2, `the crawl report must render metric rows, saw ${metricRows}`);
    const caveat = await page.locator("#metric-caveat").innerText();
    assert.doesNotMatch(caveat, /not selected or no browser data/,
      "a crawl with performance selected must not claim performance was not measured");

    assert.deepEqual(pageErrors, [], "the page must raise no uncaught errors");
    assert.deepEqual(consoleErrors, [], "the page must log no console errors");
  } finally {
    await browser.close().catch(() => {});
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});
