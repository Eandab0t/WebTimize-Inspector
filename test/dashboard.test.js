import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { test } from "node:test";
import { startDashboard } from "../src/ui/dashboard.js";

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
    let body;
    for (let attempt = 0; attempt < 50; attempt += 1) {
      const response = await fetch(`${base}/api/scans/${id}`, {
        headers: { "x-inspector-token": dashboard.token }
      });
      body = await response.json();
      if (body.job?.status !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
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
    assert.equal((await compare.json()).persistent.length, body.report.findings.length);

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
    let body;
    for (let attempt = 0; attempt < 100; attempt += 1) {
      body = await (await fetch(`${dashboard.url}/api/scans/${id}`, {
        headers: { "x-inspector-token": dashboard.token }
      })).json();
      if (body.job?.status !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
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
    let body;
    for (let attempt = 0; attempt < 100; attempt += 1) {
      body = await (await fetch(`${dashboard.url}/api/scans/${id}`, {
        headers: { "x-inspector-token": dashboard.token }
      })).json();
      if (body.job?.status !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.equal(body.job.status, "cancelled");
    assert.equal(body.report.status, "partial");
    assert.equal(body.report.crawl.cancelled, true);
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
    let status = "running";
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const body = await (await fetch(`${dashboard.url}/api/scans/${id}`, { headers: read })).json();
      status = body.job.status;
      if (status !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.notEqual(status, "running", "the started scan must reach a terminal state before teardown");
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

// A POST /api/scan whose body is deliberately left half-written, so the server's `for await` over
// the request stream stays parked while another request is sent.
function slowScanPost(origin, token, bodyText) {
  let finish;
  let abort;
  const response = new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port: Number(origin.port),
      path: "/api/scan",
      method: "POST",
      headers: { "content-type": "application/json", "x-inspector-token": token, origin: origin.origin }
    }, (res) => {
      let text = "";
      res.on("data", (chunk) => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, text }));
    });
    request.on("error", reject);
    const half = Math.floor(bodyText.length / 2);
    finish = () => request.end(bodyText.slice(half));
    // Teardown for a failed assertion: a parked request would otherwise hold the server open and
    // turn one failed expectation into a hung runner.
    abort = () => request.destroy();
    request.write(bodyText.slice(0, half));
  });
  return { response, finish: () => finish(), abort: () => abort() };
}

test("dashboard reserves its single scan slot before reading the request body", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const origin = dashboard.url;
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin };
  const read = { "x-inspector-token": dashboard.token };
  const post = (body) => fetch(`${origin}/api/scan`, {
    method: "POST", headers: mutation, body: JSON.stringify(body)
  });
  const settle = async (id) => {
    await fetch(`${origin}/api/scans/${id}/cancel`, { method: "POST", headers: mutation, body: "{}" });
    let status = "running";
    let reportId = null;
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const body = await (await fetch(`${origin}/api/scans/${id}`, { headers: read })).json();
      status = body.job.status;
      reportId = body.job.reportId;
      if (status !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.notEqual(status, "running", "the started scan must reach a terminal state before teardown");
    return reportId;
  };
  // The same heavy crawl the sequential-refusal and cancellation tests use, so a cancelled job still
  // saves its partial report - which is what makes the history comparison an observation of job
  // count rather than of timing.
  const crawlBody = {
    localDir: path.resolve("fixtures/local-site"),
    categories: ["performance", "accessibility", "seo", "security", "reliability", "privacy"],
    crawl: true, maxPages: 25, maxDepth: 2
  };
  let slow = null;
  let strayId = null;
  try {
    const before = (await (await fetch(`${origin}/api/scans`, { headers: read })).json())
      .scans.map((entry) => entry.scanId);

    // Two small bodies sent back to back do not reproduce the race: Node buffers both and runs the
    // first handler to completion before it starts the second, so the slot is never observably
    // empty. It is empty only while a body is still arriving, so the first request is streamed in
    // two halves and the second is sent while the first half is parked in `for await`.
    const bodyText = JSON.stringify(crawlBody);
    slow = slowScanPost(new URL(origin), dashboard.token, bodyText);
    await new Promise((resolve) => setTimeout(resolve, 50));
    const during = await post(crawlBody);
    const duringBody = await during.json();
    assert.equal(during.status, 429, "a request whose body is still arriving must already hold the slot");
    assert.deepEqual(duringBody, { error: "another scan is running; wait for it to finish" });
    // Only set when the reservation regressed, so the teardown below can stop the runaway crawl.
    strayId = duringBody.id ?? null;
    slow.finish();
    const streamed = await slow.response;
    assert.equal(streamed.status, 202, "the request that owns the slot must still start once its body lands");
    const { id: firstId } = JSON.parse(streamed.text);

    // History is keyed by the scanner's own `report.scanId`, not by the job id, so the accepted
    // job's `reportId` is what a second, smuggled-in job would show up beside.
    const reportId = await settle(firstId);
    const after = (await (await fetch(`${origin}/api/scans`, { headers: read })).json())
      .scans.map((entry) => entry.scanId);
    assert.deepEqual(after.filter((scanId) => !before.includes(scanId)), [reportId],
      "the refused request must not have produced a job of its own");

    // And the same hold when both requests are issued together: exactly one may start.
    const cheap = { localDir: path.resolve("fixtures/local-site"), categories: ["security"] };
    const [a, b] = await Promise.all([post(cheap), post(cheap)]);
    assert.deepEqual([a.status, b.status].sort(), [202, 429], "exactly one of two simultaneous scans may start");
    const accepted = a.status === 202 ? a : b;
    const refused = a.status === 202 ? b : a;
    assert.deepEqual(await refused.json(), { error: "another scan is running; wait for it to finish" });
    const { id: secondId } = await accepted.json();
    await settle(secondId);
  } finally {
    if (strayId) {
      await fetch(`${origin}/api/scans/${strayId}/cancel`, {
        method: "POST", headers: mutation, body: "{}"
      }).catch(() => {});
      await settle(strayId).catch(() => {});
    }
    slow?.abort();
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});

test("a rejected scan body releases the reserved slot instead of wedging the dashboard", async () => {
  const dashboard = await startDashboard({ port: 0 });
  const mutation = { "content-type": "application/json", "x-inspector-token": dashboard.token, origin: dashboard.url };
  const read = { "x-inspector-token": dashboard.token };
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
    let status = "running";
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const body = await (await fetch(`${dashboard.url}/api/scans/${id}`, { headers: read })).json();
      status = body.job.status;
      if (status !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.notEqual(status, "running", "the started scan must reach a terminal state before teardown");
  } finally {
    await new Promise((resolve) => dashboard.server.close(resolve));
  }
});
