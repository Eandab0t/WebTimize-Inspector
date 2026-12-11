import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { test } from "node:test";
import { startDashboard, reports } from "../src/ui/dashboard.js";

// Poll a scan until it leaves "running". Cancelling first is the caller's decision, so this serves
// both the tests that stop a scan and the ones that let one finish.
async function waitForScan(origin, token, id) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const body = await (await fetch(`${origin}/api/scans/${id}`, {
      headers: { "x-inspector-token": token }
    })).json();
    if (body.job?.status !== "running") return body;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`scan ${id} did not reach a terminal state`);
}

// Raw request, so the body is exactly what the server wrote instead of a decoded fetch response.
function rawGet(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { headers }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }));
    });
    request.on("error", reject);
    request.end();
  });
}

test("dashboard is loopback-only, token-protected and returns a real local scan", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const base = dashboard.url;
  try {
    // README: the dashboard "binds to 127.0.0.1 only". Every other assertion here reaches the
    // server through dashboard.url, so binding every interface would leave them all green; assert
    // the listener itself, in both the address it reports and the URL it advertises.
    const listener = dashboard.server.address();
    assert.equal(listener.address, "127.0.0.1");
    assert.equal(listener.family, "IPv4");
    assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
    const page = await fetch(base);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /WebTimize Inspector/);
    assert.match(html, /data-token=/);

    // Assets answer gzip when the client offers it and identity otherwise, with the same bytes
    // under the encoding (issue #11).
    for (const assetPath of ["", "/style.css", "/app.js"]) {
      const identity = await rawGet(`${base}${assetPath}`, {});
      const compressed = await rawGet(`${base}${assetPath}`, { "accept-encoding": "gzip" });
      assert.equal(identity.headers["content-encoding"], undefined);
      assert.equal(compressed.headers["content-encoding"], "gzip");
      assert.equal(compressed.headers.vary, "accept-encoding");
      assert.ok(compressed.body.length < identity.body.length, `${assetPath} must be smaller gzipped`);
      assert.equal(zlib.gunzipSync(compressed.body).toString("utf8"), identity.body.toString("utf8"));
    }

    const noToken = await fetch(`${base}/api/health`);
    assert.equal(noToken.status, 403);

    const headers = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: base };
    const scan = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        localDir: path.resolve("fixtures/local-site"),
        categories: ["security"],
        runs: 1
      })
    });
    assert.equal(scan.status, 202);
    const { id } = await scan.json();
    const body = await waitForScan(base, dashboard.token, id);
    assert.equal(body.job.status, "done");
    assert.ok(body.report);
    assert.equal(body.report.status, "complete");
    assert.ok(body.report.findings.some((finding) => finding.ruleId === "security.no-https"));

    const report = await fetch(`${base}/api/report/${body.report.scanId}`, {
      headers: { "x-inspector-token": dashboard.token }
    });
    assert.equal(report.status, 200);
    assert.match(report.headers.get("content-type"), /application\/json/);
    assert.equal((await report.json()).scanId, body.report.scanId);

    // The report lives in this process for the session. Nothing reads the old on-disk archive,
    // so a scan must not add another file to the ignored directory.
    assert.equal(fs.existsSync(path.join("__development", "reports", `${body.report.scanId}.json`)), false);

    // The HTML route serves the standalone report, which styles itself with an inline <style>
    // block. A policy that only allows same-origin stylesheets strips it, so the document's own
    // policy has to permit that stylesheet and nothing else (no scripts, fetches or frames).
    const reportPage = await fetch(`${base}/api/report/${body.report.scanId}.html`, {
      headers: { "x-inspector-token": dashboard.token }
    });
    assert.equal(reportPage.status, 200);
    assert.match(reportPage.headers.get("content-type"), /text\/html/);
    const policy = reportPage.headers.get("content-security-policy");
    assert.match(policy, /default-src 'none'/);
    assert.match(policy, /style-src 'unsafe-inline'/);
    assert.match(await reportPage.text(), /<style>/);

    const history = await (await fetch(`${base}/api/scans`, {
      headers: { "x-inspector-token": dashboard.token }
    })).json();
    const historyEntry = history.scans.find((entry) => entry.scanId === body.report.scanId);
    assert.ok(historyEntry);
    assert.match(historyEntry.url, /^http:\/\/127\.0\.0\.1:/);

    const compare = await fetch(`${base}/api/compare?before=${body.report.scanId}&after=${body.report.scanId}`, {
      headers: { "x-inspector-token": dashboard.token }
    });
    assert.equal(compare.status, 200);
    const comparisonBody = await compare.json();
    assert.equal(comparisonBody.persistent.length, body.report.findings.length);
    // Both reports in this process share the current rule generation, so the response stays a
    // normal diff and does not carry the mismatch field.
    assert.equal(comparisonBody.generationMismatch, undefined);

    const crossOrigin = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { ...headers, origin: "http://evil.example" },
      body: JSON.stringify({ url: "https://example.com" })
    });
    assert.equal(crossOrigin.status, 403);
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("dashboard accepts a bounded site crawl and exposes its page coverage", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const headers = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: dashboard.url };
  try {
    const response = await fetch(`${dashboard.url}/api/scan`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        localDir: path.resolve("fixtures/local-site"),
        categories: ["security"],
        crawl: true,
        maxPages: 2,
        maxDepth: 2
      })
    });
    assert.equal(response.status, 202);
    const { id } = await response.json();
    const body = await waitForScan(dashboard.url, dashboard.token, id);
    assert.equal(body.job.kind, "crawl");
    assert.equal(body.job.status, "done");
    assert.ok(body.job.coverage.audited >= 2);
    assert.ok(body.job.coverage.discovered >= 2);
    assert.equal(body.report.target.scope, "site");
    assert.ok(body.report.crawl.pages.length >= 2);
    assert.ok(body.report.crawl.coverage.discovered >= 2);
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("a request-cap cutoff reaches the dashboard as partial coverage, not a completed scan", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "inspector-cap-"));
  const png = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64"
  );
  const images = Array.from({ length: 15 }, (_, index) =>
    `<img src="/asset-${index + 1}.png" alt="pixel ${index + 1}" width="8" height="8">`).join("");
  fs.writeFileSync(path.join(directory, "index.html"),
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>cap</title>" +
    "<meta name=\"description\" content=\"Fifteen subresources against a ten request cap.\"></head>" +
    `<body><h1>cap</h1>${images}</body></html>`);
  for (let index = 0; index < 15; index += 1) {
    fs.writeFileSync(path.join(directory, `asset-${index + 1}.png`), png);
  }
  const dashboard = await startDashboard({ port: 0 });
  const headers = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: dashboard.url };
  try {
    const response = await fetch(`${dashboard.url}/api/scan`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        localDir: directory,
        categories: ["reliability"],
        crawl: true,
        maxPages: 1,
        maxDepth: 0,
        maxTotalRequests: 10
      })
    });
    assert.equal(response.status, 202);
    const { id } = await response.json();
    const body = await waitForScan(dashboard.url, dashboard.token, id);
    assert.equal(body.job.status, "done");
    assert.equal(body.report.status, "partial", "a capped crawl must not be served as complete");
    assert.match(
      body.job.message,
      /partial/i,
      `the dashboard job message must not claim completeness: ${body.job.message}`
    );
    assert.equal(body.report.crawl.pages[0].state, "truncated");
    assert.equal(body.report.crawl.coverage.truncated, 1);
    assert.ok(body.report.crawl.pages[0].truncatedRequests > 0);
    const truncation = body.report.limitations.find((line) => /request limit/i.test(line));
    assert.match(
      truncation || "",
      /\d+ request\(s\) were not inspected/,
      "the served report must state how many requests were never inspected"
    );
    assert.ok(
      !body.report.categories.reliability.checks.some((check) => check.id === "reliability.request-limit"),
      "the removed cap check must not reappear in the report the dashboard serves"
    );
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("dashboard /api/compare refuses a cross-generation pair over HTTP", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const base = dashboard.url;
  const read = { "x-inspector-token": dashboard.token };
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: base };
  // Scans in this process always share the running rule generation, so seed one older report into
  // the same map /api/compare reads. There is no HTTP route that accepts a caller's report.
  const legacy = {
    scanId: "pre-fix-generation-report",
    tool: { name: "webtim-inspector", version: "0.1.0", ruleGeneration: 0 },
    target: { requestedUrl: "https://example.com/", scope: "single-page" },
    startedAt: "2026-01-01T00:00:00.000Z",
    findings: [{
      id: "cap", ruleId: "reliability.blocked-by-policy", title: "Blocked by policy",
      severity: "high", category: "reliability"
    }],
    categories: {}
  };
  reports.set(legacy.scanId, legacy);
  try {
    const scan = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: mutation,
      body: JSON.stringify({ localDir: path.resolve("fixtures/local-site"), categories: ["security"], runs: 1 })
    });
    assert.equal(scan.status, 202);
    const { id } = await scan.json();
    const current = (await waitForScan(base, dashboard.token, id)).report;
    assert.notEqual(current.tool.ruleGeneration, legacy.tool.ruleGeneration);

    // The refusal is symmetric, and in both directions the JSON must show it instead of counts.
    for (const [beforeId, afterId] of [[legacy.scanId, current.scanId], [current.scanId, legacy.scanId]]) {
      const response = await fetch(`${base}/api/compare?before=${beforeId}&after=${afterId}`, { headers: read });
      assert.equal(response.status, 200);
      const comparison = await response.json();
      assert.equal(comparison.generationMismatch, true);
      assert.match(comparison.reason, /different rule generations/);
      assert.deepEqual(comparison.added, []);
      assert.deepEqual(comparison.resolved, []);
      assert.deepEqual(comparison.persistent, []);
    }
  } finally {
    reports.delete(legacy.scanId);
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("dashboard compares two crawl reports page by page", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const base = dashboard.url;
  const read = { "x-inspector-token": dashboard.token };
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: base };
  const crawl = async (maxPages) => {
    const response = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: mutation,
      body: JSON.stringify({
        localDir: path.resolve("fixtures/local-site"),
        categories: ["security"],
        crawl: true,
        maxPages,
        maxDepth: 2
      })
    });
    assert.equal(response.status, 202);
    const { id } = await response.json();
    const body = await waitForScan(base, dashboard.token, id);
    assert.equal(body.job.status, "done");
    return body.report;
  };
  try {
    // The second crawl is capped at one page, so it never audits the linked /docs/ page. The
    // comparison must use the crawl branch (per-page fields and its caveat) instead of silently
    // comparing the two reports as single pages.
    const before = await crawl(2);
    const after = await crawl(1);
    assert.equal(before.crawl.pages.length, 2);
    assert.equal(after.crawl.pages.length, 1);

    const response = await fetch(`${base}/api/compare?before=${before.scanId}&after=${after.scanId}`, { headers: read });
    assert.equal(response.status, 200);
    const comparison = await response.json();
    assert.match(comparison.caveat, /pages absent from the second crawl are listed separately/);
    assert.deepEqual(comparison.notScanned.map((page) => new URL(page).pathname), ["/docs/"]);
    assert.ok(comparison.noLongerAffected.length > 0, "findings that lost the skipped page are listed");
    assert.deepEqual(
      [...new Set(comparison.noLongerAffected.flatMap((finding) => finding.pages.map((page) => new URL(page).pathname)))],
      ["/docs/"]
    );
    // Those findings still exist on the page the second crawl audited, so they must not be read as
    // resolved merely because the page that carried them was skipped.
    const persistentRules = new Set(comparison.persistent.map((finding) => finding.ruleId));
    for (const finding of comparison.noLongerAffected) assert.ok(persistentRules.has(finding.ruleId), finding.ruleId);
    assert.equal(comparison.persistent.length, after.findings.length);
    assert.equal(comparison.resolved.length, 0);
    assert.equal(comparison.added.length, 0);
    assert.equal(comparison.newlyAffected.length, 0);
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("dashboard cancellation stops a running crawl and saves a partial report", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const headers = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: dashboard.url };
  try {
    const response = await fetch(`${dashboard.url}/api/scan`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        localDir: path.resolve("fixtures/local-site"),
        categories: ["performance", "accessibility", "seo", "security", "reliability", "privacy"],
        crawl: true,
        maxPages: 25,
        maxDepth: 2
      })
    });
    assert.equal(response.status, 202);
    const { id } = await response.json();
    await new Promise((resolve) => setTimeout(resolve, 100));
    const cancel = await fetch(`${dashboard.url}/api/scans/${id}/cancel`, {
      method: "POST",
      headers,
      body: "{}"
    });
    assert.equal(cancel.status, 202);
    const body = await waitForScan(dashboard.url, dashboard.token, id);
    assert.equal(body.job.status, "cancelled");
    assert.equal(body.report.status, "partial");
    assert.equal(body.report.crawl.cancelled, true);
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});
test("cancelling a finished scan leaves it done and an unknown id is a 404", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const base = dashboard.url;
  const read = { "x-inspector-token": dashboard.token };
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: base };
  try {
    const response = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: mutation,
      body: JSON.stringify({ localDir: path.resolve("fixtures/local-site"), categories: ["security"], runs: 1 })
    });
    assert.equal(response.status, 202);
    const { id } = await response.json();
    const finished = await waitForScan(base, dashboard.token, id);
    assert.equal(finished.job.status, "done");
    const before = await (await fetch(`${base}/api/scans`, { headers: read })).json();

    // The handler only messages and aborts a running job; a finished one keeps every field.
    const cancel = await fetch(`${base}/api/scans/${id}/cancel`, { method: "POST", headers: mutation, body: "{}" });
    assert.equal(cancel.status, 202);
    const cancelled = (await cancel.json()).job;
    assert.equal(cancelled.status, "done", "a finished scan must not be marked cancelled");
    assert.equal(cancelled.message, finished.job.message);
    assert.equal(cancelled.reportId, finished.job.reportId);
    assert.equal(cancelled.progress, 100);

    // A second cancel is still a no-op, not a restart or a second job.
    const again = await fetch(`${base}/api/scans/${id}/cancel`, { method: "POST", headers: mutation, body: "{}" });
    assert.equal(again.status, 202);
    assert.equal((await again.json()).job.status, "done");
    const later = await (await fetch(`${base}/api/scans/${id}`, { headers: read })).json();
    assert.equal(later.job.status, "done");
    assert.equal(later.job.reportId, finished.job.reportId);

    const unknown = await fetch(`${base}/api/scans/00000000-0000-0000-0000-000000000000/cancel`, {
      method: "POST",
      headers: mutation,
      body: "{}"
    });
    assert.equal(unknown.status, 404);
    assert.deepEqual(await unknown.json(), { error: "scan not found" });

    const after = await (await fetch(`${base}/api/scans`, { headers: read })).json();
    assert.equal(after.scans.length, before.scans.length, "neither cancel may create a job");
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

function sendWithHost(port, host, { path = "/", method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host: "127.0.0.1", port, path, method, headers: { host, ...headers } },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => resolve({
          status: response.statusCode,
          text: Buffer.concat(chunks).toString("utf8")
        }));
      }
    );
    request.on("error", reject);
    if (body !== undefined) request.write(body);
    request.end();
  });
}

test("dashboard refuses DNS-rebinding Host headers and keeps every loopback literal working", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const { port, token } = dashboard;
  const tokenHeader = { "x-inspector-token": token };
  try {
    // Rebinding shape: the attacking page's Origin equals the non-loopback Host it chose.
    const reboundPage = await sendWithHost(port, `evil.com:${port}`, {
      headers: { origin: `http://evil.com:${port}` }
    });
    assert.equal(reboundPage.status, 403);
    assert.doesNotMatch(reboundPage.text, /data-token=/);

    const reboundRead = await sendWithHost(port, `evil.com:${port}`, {
      path: "/api/health",
      headers: { ...tokenHeader }
    });
    assert.equal(reboundRead.status, 403);

    // The token is a second control, so a rebound origin that somehow learned it still fails.
    const reboundMutation = await sendWithHost(port, `evil.com:${port}`, {
      path: "/api/scan",
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: `http://evil.com:${port}`,
        ...tokenHeader
      },
      body: JSON.stringify({ url: "https://example.com" })
    });
    assert.equal(reboundMutation.status, 403);

    const wrongPort = await sendWithHost(port, "127.0.0.1:1");
    assert.equal(wrongPort.status, 403);

    for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]) {
      const page = await sendWithHost(port, host);
      assert.equal(page.status, 200, host);
      assert.match(page.text, /data-token=/, host);
      const health = await sendWithHost(port, host, { path: "/api/health", headers: tokenHeader });
      assert.equal(health.status, 200, host);
      assert.equal(JSON.parse(health.text).ok, true, host);
    }
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("dashboard serves its own assets and refuses unknown routes, invalid evidence paths and unusable scan bodies", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const base = dashboard.url;
  const token = { "x-inspector-token": dashboard.token };
  try {
    // The other tests drive the page, the scan lifecycle, the report documents and the rebinding
    // guard. These routes are served by the same loopback server and were never exercised: the
    // asset paths the page loads, the evidence guard, the fall-through 404 and the scan-body
    // validation. A wrong content-type or an unguarded evidence route would have gone unnoticed.
    const css = await fetch(`${base}/style.css`);
    assert.equal(css.status, 200);
    assert.match(css.headers.get("content-type"), /^text\/css/);
    assert.match(css.headers.get("content-security-policy"), /default-src 'self'/);
    assert.equal(css.headers.get("x-content-type-options"), "nosniff");
    assert.match(await css.text(), /WebTimize Inspector/);

    const app = await fetch(`${base}/app.js`);
    assert.equal(app.status, 200);
    assert.match(app.headers.get("content-type"), /^text\/javascript/);
    assert.match(await app.text(), /dataset\.token/);

    const logo = await fetch(`${base}/webtimize-logo.png`);
    assert.equal(logo.status, 200);
    assert.equal(logo.headers.get("content-type"), "image/png");
    const logoBytes = Buffer.from(await logo.arrayBuffer());
    assert.equal(logoBytes.subarray(1, 4).toString("ascii"), "PNG", "the real logo file is served, not a placeholder");

    const favicon = await fetch(`${base}/favicon.ico`);
    assert.equal(favicon.status, 204);

    const unknown = await fetch(`${base}/nope`);
    assert.equal(unknown.status, 404);
    assert.deepEqual(await unknown.json(), { error: "not found" });

    // The encoded spelling is the one that reaches the evidence guard: an unencoded `../` is
    // normalised away by the URL parser, never matches the route, and would only re-assert the
    // fall-through 404 above.
    const traversal = await fetch(`${base}/api/evidence/..%2Fevil.png`, { headers: token });
    assert.equal(traversal.status, 400);
    assert.deepEqual(await traversal.json(), { error: "invalid evidence path" });

    const absolute = await fetch(`${base}/api/evidence/%2Fetc%2Fpasswd.png`, { headers: token });
    assert.equal(absolute.status, 400);
    assert.deepEqual(await absolute.json(), { error: "invalid evidence path" });

    const unguarded = await fetch(`${base}/api/evidence/${"a".repeat(32)}.png`);
    assert.equal(unguarded.status, 403, "the evidence route sits behind the token like the rest of /api");

    const missing = await fetch(`${base}/api/evidence/${"a".repeat(32)}.png`, { headers: token });
    assert.equal(missing.status, 404);
    assert.deepEqual(await missing.json(), { error: "evidence not found" });

    for (const [pathname, error] of [
      ["/api/scans/00000000-0000-0000-0000-000000000000", "scan not found"],
      ["/api/report/missing", "report not found"],
      ["/api/compare?before=a&after=b", "both reports must exist"]
    ]) {
      const response = await fetch(`${base}${pathname}`, { headers: token });
      assert.equal(response.status, 404, pathname);
      assert.deepEqual(await response.json(), { error }, pathname);
    }

    // Both refusals happen before a job exists, so no scan is started and nothing is fetched.
    const empty = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { ...token, origin: base, "content-type": "application/json" },
      body: "{}"
    });
    assert.equal(empty.status, 400);
    assert.deepEqual(await empty.json(), { error: "url or localDir is required" });

    const both = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { ...token, origin: base, "content-type": "application/json" },
      body: JSON.stringify({ url: "http://a.invalid/", localDir: path.resolve("fixtures/local-site") })
    });
    assert.equal(both.status, 400);
    assert.deepEqual(await both.json(), { error: "use either url or localDir" });
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("dashboard serves a browser scan's screenshot and only when it was captured", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const base = dashboard.url;
  const read = { "x-inspector-token": dashboard.token };
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: base };
  const start = async (categories) => {
    const response = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: mutation,
      body: JSON.stringify({ localDir: path.resolve("fixtures/local-site"), categories, runs: 1 })
    });
    assert.equal(response.status, 202);
    const { id } = await response.json();
    return { id, body: await waitForScan(base, dashboard.token, id) };
  };
  try {
    // A browser category is what makes the job capture a screenshot; the route has only ever been
    // tested against its guards, so a scan whose evidence never appears would have passed.
    const shot = await start(["performance"]);
    assert.equal(shot.body.job.status, "done");
    assert.equal(shot.body.report.status, "complete");
    assert.ok(shot.body.report.evidence.screenshot, "a browser-backed scan records its screenshot");
    assert.equal(path.basename(shot.body.report.evidence.screenshot), `${shot.id}.png`);

    const evidence = await fetch(`${base}/api/evidence/${shot.id}.png`, { headers: read });
    assert.equal(evidence.status, 200);
    assert.equal(evidence.headers.get("content-type"), "image/png");
    const bytes = Buffer.from(await evidence.arrayBuffer());
    assert.equal(bytes.subarray(1, 4).toString("ascii"), "PNG");
    assert.ok(bytes.length > 1000, "the route serves the captured file, not an empty body");

    const unguarded = await fetch(`${base}/api/evidence/${shot.id}.png`);
    assert.equal(unguarded.status, 403);

    // Without a browser category the job never captures one, so its id must stay a 404 rather than
    // serve another scan's file.
    const plain = await start(["security"]);
    assert.equal(plain.body.report.evidence.screenshot, null);
    const missing = await fetch(`${base}/api/evidence/${plain.id}.png`, { headers: read });
    assert.equal(missing.status, 404);
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("dashboard refuses a second scan while one is still running", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: dashboard.url };
  const read = { "x-inspector-token": dashboard.token };
  try {
    // The heavy payload is the point: the refusal is only reachable while a job is live, and the
    // first 202 is written after `activeJob` is assigned, so this second request is guaranteed to
    // meet a running job instead of racing a fast one. A cheap payload would make the assertion
    // timing-dependent rather than a pin.
    const first = await fetch(`${dashboard.url}/api/scan`, {
      method: "POST",
      headers: mutation,
      body: JSON.stringify({
        localDir: path.resolve("fixtures/local-site"),
        categories: ["performance", "accessibility", "seo", "security", "reliability", "privacy"],
        crawl: true,
        maxPages: 25,
        maxDepth: 2
      })
    });
    assert.equal(first.status, 202);
    const { id, job } = await first.json();
    assert.equal(job.status, "running");

    // The handler reads one module-level slot, so the second scan is refused with no job created:
    // the body carries only `error` and no id, and the first job is still the running one.
    const second = await fetch(`${dashboard.url}/api/scan`, {
      method: "POST",
      headers: mutation,
      body: JSON.stringify({ localDir: path.resolve("fixtures/local-site"), categories: ["security"] })
    });
    assert.equal(second.status, 429);
    assert.deepEqual(await second.json(), { error: "another scan is running; wait for it to finish" });

    const live = await (await fetch(`${dashboard.url}/api/scans/${id}`, { headers: read })).json();
    assert.equal(live.job.status, "running", "the refused request must not have replaced or queued a job");

    // Tear the crawl down the way a user would, so the server closes with nothing running.
    await fetch(`${dashboard.url}/api/scans/${id}/cancel`, { method: "POST", headers: mutation, body: "{}" });
    const body = await waitForScan(dashboard.url, dashboard.token, id);
    assert.notEqual(body.job.status, "running", "the started scan must reach a terminal state before teardown");
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

// A POST /api/scan whose body is written but never ended, so the server's `for await` over the
// request stream stays parked while another request is sent.
function slowScanPost(url, token, body) {
  let finish;
  let abort;
  const response = new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port: Number(url.port),
      path: "/api/scan",
      method: "POST",
      headers: { "content-type": "application/json", "x-inspector-token": token, origin: url.origin }
    }, (res) => {
      let text = "";
      res.on("data", (chunk) => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, text }));
    });
    request.on("error", reject);
    // The request reaches the server only once `end` is called; until then its body stream stays
    // open. `abort` is the teardown for a failed assertion: a parked request would otherwise hold
    // the server open and turn one failed expectation into a hung runner.
    finish = () => request.end();
    abort = () => request.destroy();
    request.write(body);
  });
  return { response, finish, abort };
}

test("dashboard reserves its single scan slot before reading the request body", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const origin = dashboard.url;
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin };
  const post = (body) => fetch(`${origin}/api/scan`, {
    method: "POST", headers: mutation, body: JSON.stringify(body)
  });
  const cheap = { localDir: path.resolve("fixtures/local-site"), categories: ["security"] };
  let slow = null;
  try {
    // Two small bodies sent back to back do not reproduce the race: Node buffers both and runs the
    // first handler to completion before it starts the second, so the slot is never observably
    // empty. It is empty only while a body is still arriving, so the first request keeps its body
    // stream open and the second is sent while the first is parked in `for await`.
    // The scan itself is a cheap complete one, so nothing here depends on crawl scheduling or on a
    // cancelled scan saving a partial report.
    slow = slowScanPost(new URL(origin), dashboard.token, JSON.stringify(cheap));
    await new Promise((resolve) => setTimeout(resolve, 50));
    const during = await post(cheap);
    assert.equal(during.status, 429, "a request whose body is still arriving must already hold the slot");
    assert.deepEqual(await during.json(), { error: "another scan is running; wait for it to finish" });
    slow.finish();
    const streamed = await slow.response;
    assert.equal(streamed.status, 202, "the request that owns the slot must still start once its body lands");
    const { id: firstId } = JSON.parse(streamed.text);
    // A 429 is returned before a job exists, so the refused request cannot have queued one; this
    // only proves the accepted request actually ran rather than merely returning a 202.
    assert.equal((await waitForScan(origin, dashboard.token, firstId)).job.status, "done");

    // And the same hold when both requests are issued together: exactly one may start.
    const [a, b] = await Promise.all([post(cheap), post(cheap)]);
    assert.deepEqual([a.status, b.status].sort(), [202, 429], "exactly one of two simultaneous scans may start");
    const accepted = a.status === 202 ? a : b;
    const refused = a.status === 202 ? b : a;
    assert.deepEqual(await refused.json(), { error: "another scan is running; wait for it to finish" });
    const { id: secondId } = await accepted.json();
    assert.equal((await waitForScan(origin, dashboard.token, secondId)).job.status, "done");
  } finally {
    // The assertion above throws before `finish` when the reservation regresses, so the parked
    // request is what would keep the server open; drop the socket, not a job that it can no longer
    // have refused.
    slow?.abort();
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("a rejected scan body releases the reserved slot instead of wedging the dashboard", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: dashboard.url };
  const post = (body) => fetch(`${dashboard.url}/api/scan`, { method: "POST", headers: mutation, body });
  try {
    // Each refusal happens while no scan runs, so each one has to hand the reservation back: a
    // wedged slot would answer 429 to the well-formed request below and to every later user.
    const malformed = await post("{not json");
    assert.equal(malformed.status, 400);
    assert.deepEqual(await malformed.json(), { error: "request body must be valid JSON" });

    const empty = await post("{}");
    assert.equal(empty.status, 400);
    assert.deepEqual(await empty.json(), { error: "url or localDir is required" });

    const both = await post(JSON.stringify({ url: "http://a.invalid/", localDir: path.resolve("fixtures/local-site") }));
    assert.equal(both.status, 400);
    assert.deepEqual(await both.json(), { error: "use either url or localDir" });

    const next = await post(JSON.stringify({ localDir: path.resolve("fixtures/local-site"), categories: ["security"] }));
    assert.equal(next.status, 202, "a rejected body must not leave the slot reserved");
    const { id } = await next.json();

    await fetch(`${dashboard.url}/api/scans/${id}/cancel`, { method: "POST", headers: mutation, body: "{}" });
    const body = await waitForScan(dashboard.url, dashboard.token, id);
    assert.notEqual(body.job.status, "running", "the started scan must reach a terminal state before teardown");
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});
