import assert from "node:assert/strict";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { createFixtureServer } from "../fixtures/site-server.js";
import { createStaticServer } from "../src/core/local-server.js";
import { runScan } from "../src/core/scanner.js";
import { renderHtml } from "../src/report/report.js";

let fixture;
before(async () => { fixture = await createFixtureServer(); });
after(async () => { if (fixture) await fixture.close(); });

test("a scan records real browser, accessibility, SEO and security observations", async () => {
  const report = await runScan({
    url: fixture.url,
    allowPrivate: true,
    categories: ["performance", "accessibility", "seo", "security", "reliability", "privacy"],
    runs: 1,
    maxLinks: 10
  });
  assert.equal(report.status, "complete");
  assert.equal(report.tool.name, "webtim-inspector");
  assert.match(report.environment.browser.version, /^\d+\.\d+/);
  assert.equal(report.categories.accessibility.status, "ok");
  assert.equal(report.categories.performance.metrics.lcpMs.count, 1);
  assert.ok(report.categories.performance.metrics.lcpMs.median > 0);
  assert.ok(report.findings.some((finding) => finding.ruleId === "accessibility.image-alt"));
  assert.ok(report.findings.some((finding) => finding.ruleId === "accessibility.label"));
  assert.ok(report.findings.some((finding) => finding.ruleId === "seo.broken-internal-link"));
  assert.ok(report.findings.some((finding) => finding.ruleId === "security.no-https"));
  assert.ok(report.findings.some((finding) => finding.ruleId === "reliability.javascript-exception"));
  assert.ok(report.findings.some((finding) => finding.ruleId === "reliability.broken-image"));
  assert.ok(report.findings.every((finding) => finding.severity && finding.confidence && finding.remediation));
  assert.doesNotMatch(JSON.stringify(report), /fixture=1/);
  assert.match(renderHtml(report), /WebTimize Inspector/);
  assert.doesNotMatch(renderHtml(report), /<script>alert/);
});

test("multiple runs expose individual results and variation", async () => {
  const report = await runScan({
    url: fixture.url,
    allowPrivate: true,
    categories: ["performance"],
    runs: 2,
    viewport: "390x844"
  });
  assert.equal(report.configuration.runs, 2);
  assert.equal(report.categories.performance.metrics.lcpMs.count, 2);
  assert.equal(report.categories.performance.metrics.runs.length, 2);
  assert.equal(report.categories.performance.metrics.runs[1].run, 2);
  assert.ok(report.categories.performance.checks.some((check) => check.id === "performance.speed-index" && check.status === "skipped"));
});

test("the browser request guard blocks an SSRF metadata subresource", async () => {
  const report = await runScan({
    url: new URL("/ssrf.html", fixture.url).href,
    allowPrivate: true,
    categories: ["reliability"],
    runs: 1,
    timeoutMs: 20_000
  });
  assert.ok(report.findings.some((finding) => finding.ruleId === "reliability.blocked-by-policy"));
  assert.match(report.findings.find((finding) => finding.ruleId === "reliability.blocked-by-policy").evidence, /169\.254\.169\.254/);
});

test("the browser cannot send WebRTC STUN traffic outside the validating proxy", async () => {
  const udp = dgram.createSocket("udp4");
  let packets = 0;
  udp.on("message", () => { packets += 1; });
  await new Promise((resolve, reject) => {
    udp.once("error", reject);
    udp.bind(0, "127.0.0.1", resolve);
  });
  const stunPort = udp.address().port;
  const host = http.createServer((request, response) => {
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><script>
      (async () => { try {
        const peer = new RTCPeerConnection({ iceServers: [{ urls: "stun:127.0.0.1:${stunPort}" }] });
        peer.createDataChannel("probe");
        await peer.setLocalDescription(await peer.createOffer());
      } catch (error) {
        document.body.textContent = error.name;
      } })();
    </script>`);
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${host.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1
    });
    assert.equal(report.status, "complete");
    assert.equal(packets, 0, "a scanned page must not send a direct STUN packet");
    assert.equal(report.environment.networkBoundary.mode, "validating-proxy");
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
    await new Promise((resolve) => udp.close(resolve));
  }
});

test("the default policy rejects a local target", async () => {
  await assert.rejects(
    () => runScan({ url: fixture.url, categories: ["security"] }),
    /blocked|private/i
  );
});

test("a local-directory scan serves build assets with the types a real static host sends", async () => {
  const server = await createStaticServer(path.resolve("fixtures/local-assets"));
  try {
    const expectedTypes = {
      "/styles.css": "text/css",
      "/big.js": "text/javascript",
      "/module.mjs": "text/javascript",
      "/data.json": "application/json",
      "/bundle.js.map": "application/json",
      "/site.webmanifest": "application/manifest+json",
      "/module.wasm": "application/wasm",
      "/feed.xml": "application/xml",
      "/notes.txt": "text/plain",
      "/font.woff2": "font/woff2",
      "/image.avif": "image/avif",
      "/clip.mp4": "video/mp4"
    };
    for (const [requestPath, type] of Object.entries(expectedTypes)) {
      const response = await fetch(new URL(requestPath, server.url));
      await response.arrayBuffer();
      assert.equal(String(response.headers.get("content-type")).split(";")[0], type, requestPath);
    }

    const report = await runScan({
      url: server.url,
      allowPrivate: true,
      categories: ["reliability", "performance"],
      runs: 1
    });
    assert.deepEqual(
      report.findings.filter((finding) => finding.ruleId === "reliability.mime-mismatch"),
      [],
      "no served build asset may report a MIME mismatch"
    );
    const compression = report.findings.find((finding) => finding.ruleId === "performance.text-resources-without-compression");
    assert.ok(compression, "the deliberately uncompressed script must still be reported");
    assert.match(compression.evidence, /big\.js/);
    // Before the fix these two were listed purely because fetch() reports Chrome's resource type
    // as `fetch`; neither format can usefully be compressed.
    assert.doesNotMatch(compression.evidence, /\.woff2|\.avif|\.mp4/);
  } finally {
    server.server.closeAllConnections();
    await server.close();
  }
});

test("two uncaught exceptions keep their own source location", async () => {
  const report = await runScan({
    url: new URL("/throws-multi.html", fixture.url).href,
    allowPrivate: true,
    categories: ["reliability"],
    runs: 1
  });
  const exceptions = report.findings.filter((finding) => finding.ruleId === "reliability.javascript-exception");
  assert.equal(exceptions.length, 2, "each uncaught exception keeps its own finding");
  assert.deepEqual(
    exceptions.map((finding) => finding.element.replace(/:\d+:\d+$/, "")).sort(),
    ["/throws-a.js", "/throws-b.js"]
  );
  assert.equal(new Set(exceptions.map((finding) => finding.element)).size, 2, "identities differ");
  for (const finding of exceptions) {
    // Pathname plus line/column: stable across a new ephemeral port, unlike the message text.
    assert.match(finding.element, /^\/throws-[ab]\.js:\d+:\d+$/);
    assert.match(finding.evidence, /fixture (first|second) exception/);
  }
});

test("two policy-blocked requests on one page are reported separately", async () => {
  const report = await runScan({
    url: new URL("/ssrf-multi.html", fixture.url).href,
    allowPrivate: true,
    categories: ["reliability"],
    runs: 1,
    timeoutMs: 20_000
  });
  const blocked = report.findings.filter((finding) => finding.ruleId === "reliability.blocked-by-policy");
  assert.equal(blocked.length, 2, "each blocked path keeps its own finding");
  assert.deepEqual(
    blocked.map((finding) => finding.element).sort(),
    ["/latest/meta-data/", "/latest/user-data/"]
  );
  for (const finding of blocked) {
    // Both URLs are the same host and differ only by path, which is the discriminator.
    assert.equal(finding.element, new URL(finding.evidence).pathname);
    assert.match(finding.evidence, /^http:\/\/169\.254\.169\.254\//);
  }
});

test("two failed resources of the same type are reported separately", async () => {
  const server = await createStaticServer(path.resolve("fixtures/local-assets"));
  try {
    const report = await runScan({
      url: new URL("/failing.html", server.url).href,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1
    });
    const errors = report.findings.filter((finding) => finding.ruleId === "reliability.http-error-response");
    const missing = errors.filter((finding) => finding.element.startsWith("/missing-"));
    assert.equal(missing.length, 2, "each failing path keeps its own finding");
    assert.deepEqual(
      missing.map((finding) => finding.element).sort(),
      ["/missing-a.js", "/missing-b.js"]
    );
    for (const finding of missing) {
      // Same resource type, different paths: the path is what identifies the failure.
      assert.equal(finding.element, new URL(finding.evidence).pathname);
      assert.match(finding.description, /script responded with HTTP 404/);
    }
    // The fixture requests /missing-a.js twice: one resource, one finding.
    assert.equal(missing.filter((finding) => finding.element === "/missing-a.js").length, 1, "identical repeats deduplicate");
  } finally {
    server.server.closeAllConnections();
    await server.close();
  }
});

test("resources that differ only by query string keep separate findings", async () => {
  const server = await createStaticServer(path.resolve("fixtures/local-assets"));
  try {
    const report = await runScan({
      url: new URL("/failing.html", server.url).href,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1
    });
    const errors = report.findings.filter((finding) => finding.ruleId === "reliability.http-error-response");
    const query = errors.filter((finding) => finding.element.startsWith("/failing-query.js"));
    assert.deepEqual(
      query.map((finding) => finding.element).sort(),
      ["/failing-query.js?v=1", "/failing-query.js?v=2"],
      "the query string tells the two resources apart"
    );
    for (const finding of query) {
      // Identity is still path plus query: no origin, no ephemeral port.
      assert.equal(finding.element, new URL(finding.evidence).pathname + new URL(finding.evidence).search);
      assert.match(finding.description, /script responded with HTTP 404/);
    }
  } finally {
    server.server.closeAllConnections();
    await server.close();
  }
});

test("a host that mislabels xml, text, source map, manifest and wasm assets is reported", async () => {
  const root = path.resolve("fixtures/local-assets");
  // Plausible but wrong: every one of these would pass a sniffing check on its grammar.
  const wrongTypes = {
    "/feed.xml": "text/html; charset=utf-8",
    "/notes.txt": "application/json; charset=utf-8",
    "/bundle.js.map": "text/css; charset=utf-8",
    "/site.webmanifest": "image/png",
    "/module.wasm": "application/javascript; charset=utf-8"
  };
  const host = http.createServer((request, response) => {
    const file = request.url === "/" ? "/mislabelled.html" : request.url;
    const type = file === "/mislabelled.html" ? "text/html; charset=utf-8" : wrongTypes[file];
    let body;
    try {
      body = fs.readFileSync(path.join(root, file.slice(1)));
    } catch {
      body = null;
    }
    if (!body || !type) {
      response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
      response.end("not found");
      return;
    }
    response.writeHead(200, { "content-type": type, "content-length": body.length });
    response.end(body);
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${host.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1
    });
    const mismatches = report.findings.filter((finding) => finding.ruleId === "reliability.mime-mismatch");
    assert.equal(mismatches.length, Object.keys(wrongTypes).length, "one finding per mislabelled asset");
    const expected = {
      "/feed.xml": /Expected application\/xml or text\/xml, received text\/html/,
      "/notes.txt": /Expected text\/plain, received application\/json/,
      "/bundle.js.map": /Expected application\/json, received text\/css/,
      "/site.webmanifest": /Expected application\/manifest\+json or application\/json, received image\/png/,
      "/module.wasm": /Expected application\/wasm, received application\/javascript/
    };
    for (const [requestPath, pattern] of Object.entries(expected)) {
      const finding = mismatches.find((item) => item.evidence.endsWith(requestPath));
      assert.ok(finding, requestPath);
      assert.match(finding.description, pattern, requestPath);
    }
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
});

test("a genuinely mislabelled stylesheet is still reported", async () => {
  const host = http.createServer((request, response) => {
    if (request.url === "/") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end("<!doctype html><html lang=\"en\"><head><title>Misconfigured host</title>" +
        "<link rel=\"stylesheet\" href=\"/styles.css\"></head><body><h1>Misconfigured host</h1></body></html>");
      return;
    }
    if (request.url === "/styles.css") {
      response.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      response.end("body{color:#111}");
      return;
    }
    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    response.end("not found");
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${host.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1
    });
    const mismatch = report.findings.find((finding) => finding.ruleId === "reliability.mime-mismatch");
    assert.ok(mismatch, "a wrong Content-Type must still be reported");
    assert.match(mismatch.evidence, /\/styles\.css$/);
    assert.match(mismatch.description, /text\/css/);
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
});
