import assert from "node:assert/strict";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { after, before, test } from "node:test";
import { createFixtureServer } from "../fixtures/site-server.js";
import { createStaticServer } from "../src/core/local-server.js";
import { RULE_GENERATION } from "../src/core/meta.js";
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
  assert.equal(report.tool.ruleGeneration, RULE_GENERATION);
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
  const refusal = report.findings.find((finding) => finding.ruleId === "reliability.blocked-by-policy");
  assert.ok(refusal);
  assert.match(refusal.evidence, /169\.254\.169\.254/);
  assert.equal(refusal.severity, "high");
  assert.match(refusal.description, /blocked metadata address/);
  const entry = (report.runs?.[0]?.blockedRequests || []).find((item) => /169\.254\.169\.254/.test(item.url));
  assert.equal(entry?.cause, "policy");
});

test("an unresolvable hostname is a network failure, not a policy block", async () => {
  const host = http.createServer((request, response) => {
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>dns</title>` +
      `<meta name="description" content="One dead third-party hostname."></head>` +
      `<body><h1>dns</h1><img src="http://no-such-host.invalid/pixel.png" alt="dead" width="8" height="8"></body></html>`);
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${host.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1,
      timeoutMs: 20_000
    });
    assert.equal(report.status, "complete");
    const entry = (report.runs?.[0]?.blockedRequests || []).find((item) => /no-such-host\.invalid/.test(item.url));
    assert.ok(entry, "the dead hostname was not recorded");
    assert.equal(entry.cause, "network");
    assert.match(entry.reason, /DNS lookup failed/);
    const network = report.findings.filter((finding) => finding.title === "A browser request could not be resolved");
    assert.ok(network.length > 0, `the dead hostname produced no network finding: ${JSON.stringify(report.findings.map((finding) => finding.ruleId))}`);
    assert.equal(network[0].severity, "medium");
    assert.match(network[0].description, /network failure, not a policy refusal/);
    assert.ok(
      !report.findings.some((finding) => finding.ruleId === "reliability.blocked-by-policy"),
      "an unresolvable hostname must never be reported as a policy refusal"
    );
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
});

test("a WebSocket denied by policy never opens and the scan still writes a report", async () => {
  // A real WebSocket server proves the allowed socket actually opened, and that a denied socket
  // reaching a server would be visible rather than inferred from silence.
  const accepted = [];
  const upgraded = [];
  const wsServer = http.createServer((request, response) => response.end("websocket server"));
  wsServer.on("upgrade", (request, socket) => {
    upgraded.push(socket);
    const key = String(request.headers["sec-websocket-key"] || "");
    const accept = crypto.createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket",
      "Connection: Upgrade", `Sec-WebSocket-Accept: ${accept}`, "", ""].join("\r\n"));
    accepted.push(request.url);
    socket.on("error", () => {});
  });
  await new Promise((resolve) => wsServer.listen(0, "127.0.0.1", resolve));
  const wsPort = wsServer.address().port;

  // The page reports what happened to each socket by POSTing back, because a denied socket that
  // never opens produces no page-visible evidence on its own.
  const events = [];
  const pageServer = http.createServer((request, response) => {
    if (request.method === "POST") {
      let body = "";
      request.on("data", (chunk) => { body += chunk; });
      request.on("end", () => { events.push(body); response.writeHead(204).end(); });
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ws guard</title>` +
      `<meta name="description" content="WebSocket policy regression"></head><body><h1>ws</h1>` +
      `<p>fixture</p><script>
      const allowed = new WebSocket("ws://127.0.0.1:${wsPort}/allowed");
      allowed.onopen = () => fetch("/event", { method: "POST", body: "allowed-open" });
      allowed.onerror = () => fetch("/event", { method: "POST", body: "allowed-error" });
      const denied = new WebSocket("wss://169.254.169.254/denied");
      denied.onopen = () => fetch("/event", { method: "POST", body: "denied-open" });
      denied.onerror = () => fetch("/event", { method: "POST", body: "denied-error" });
    </script></body></html>`);
  });
  await new Promise((resolve) => pageServer.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${pageServer.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1,
      timeoutMs: 20_000
    });
    assert.equal(report.status, "complete");
    assert.deepEqual(accepted, ["/allowed"], "only the allowed socket may reach a server");
    assert.ok(events.includes("allowed-open"), `the allowed socket never opened: ${events.join(",")}`);
    assert.ok(!events.includes("denied-open"), "a policy-denied socket must never open");
    const blocked = report.findings.filter((finding) => finding.ruleId === "reliability.blocked-by-policy");
    assert.ok(
      blocked.some((finding) => /169\.254\.169\.254/.test(String(finding.evidence))),
      `the denied WebSocket was not recorded: ${JSON.stringify(blocked)}`
    );
    const metadata = blocked.find((finding) => /169\.254\.169\.254/.test(String(finding.evidence)));
    assert.equal(metadata.severity, "high");
    assert.match(metadata.description, /blocked metadata address/);
    const refusal = (report.runs?.[0]?.blockedRequests || [])
      .find((entry) => /169\.254\.169\.254/.test(entry.url));
    assert.equal(refusal?.cause, "policy");
  } finally {
    // An upgraded socket is not an HTTP connection, so closeAllConnections() does not end it and
    // the server would never close.
    for (const socket of upgraded) socket.destroy();
    wsServer.closeAllConnections();
    pageServer.closeAllConnections();
    await new Promise((resolve) => wsServer.close(resolve));
    await new Promise((resolve) => pageServer.close(resolve));
  }
});

test("a wss hostname that does not resolve is a network failure, not a policy block", async () => {
  // The WebSocket route runs policy.resolve before connecting, so a dead wss host is recorded just
  // like a dead http one and must not be sold as a security refusal.
  const events = [];
  const pageServer = http.createServer((request, response) => {
    if (request.method === "POST") {
      let body = "";
      request.on("data", (chunk) => { body += chunk; });
      request.on("end", () => { events.push(body); response.writeHead(204).end(); });
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>wss dns</title>` +
      `<meta name="description" content="A dead wss hostname against the policy."></head><body><h1>wss</h1>` +
      `<script>
      const socket = new WebSocket("wss://no-such-host.invalid/socket");
      socket.onopen = () => fetch("/event", { method: "POST", body: "wss-open" });
      socket.onclose = (event) => fetch("/event", { method: "POST", body: "wss-close-" + event.code });
    </script></body></html>`);
  });
  await new Promise((resolve) => pageServer.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${pageServer.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1,
      timeoutMs: 20_000
    });
    assert.equal(report.status, "complete");
    const entry = (report.runs?.[0]?.blockedRequests || [])
      .find((item) => /no-such-host\.invalid/.test(item.url));
    assert.ok(entry, "the dead wss hostname was not recorded");
    assert.equal(entry.cause, "network");
    assert.match(entry.reason, /DNS lookup failed/);
    const network = report.findings.filter((finding) => finding.title === "A browser request could not be resolved");
    assert.ok(network.length > 0, `the dead wss hostname produced no network finding: ${JSON.stringify(report.findings.map((finding) => finding.ruleId))}`);
    assert.equal(network[0].severity, "medium");
    assert.ok(!events.includes("wss-open"), "a denied wss socket must never open");
    assert.ok(
      events.some((event) => event.startsWith("wss-close-")),
      `the denied wss socket was not closed: ${events.join(",")}`
    );
    assert.ok(
      !report.findings.some((finding) => finding.ruleId === "reliability.blocked-by-policy"),
      "an unresolvable wss hostname must never be reported as a policy refusal"
    );
  } finally {
    pageServer.closeAllConnections();
    await new Promise((resolve) => pageServer.close(resolve));
  }
});

test("an allowed WebSocket is carried by the validating proxy, not dialled by the driver", async () => {
  // The proxy also sees CONNECTs from the browser's own traffic, so the socket's CONNECT is
  // measured as a delta against the same page without one. If Playwright ever dialled
  // `connectToServer()` from the Node driver, the socket would still reach its server but the
  // proxy count would not move.
  const accepted = [];
  const upgraded = [];
  const wsServer = http.createServer((request, response) => response.end("websocket server"));
  wsServer.on("upgrade", (request, socket) => {
    const key = String(request.headers["sec-websocket-key"] || "");
    const accept = crypto.createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket",
      "Connection: Upgrade", `Sec-WebSocket-Accept: ${accept}`, "", ""].join("\r\n"));
    accepted.push(request.url);
    upgraded.push(socket);
    socket.on("error", () => {});
  });
  await new Promise((resolve) => wsServer.listen(0, "127.0.0.1", resolve));
  const wsPort = wsServer.address().port;
  const pageServer = http.createServer((request, response) => {
    const socket = request.url.startsWith("/without")
      ? ""
      : `<script>new WebSocket("ws://127.0.0.1:${wsPort}/proxied");</script>`;
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ws proxy</title>` +
      `<meta name="description" content="WebSocket proxy coverage"></head><body><h1>ws</h1>` +
      `${socket}</body></html>`);
  });
  await new Promise((resolve) => pageServer.listen(0, "127.0.0.1", resolve));
  const scan = (pathname) => runScan({
    url: `http://127.0.0.1:${pageServer.address().port}${pathname}`,
    allowPrivate: true,
    categories: ["reliability"],
    runs: 1,
    timeoutMs: 20_000
  });
  try {
    const baseline = (await scan("/without")).environment.networkBoundary;
    const report = await scan("/with");
    const carried = report.environment.networkBoundary;
    assert.equal(report.status, "complete");
    assert.deepEqual(accepted, ["/proxied"], "the allowed socket never reached its server");
    assert.equal(carried.mode, "validating-proxy");
    assert.ok(
      carried.connections > baseline.connections,
      `the proxy did not carry the WebSocket (baseline ${baseline.connections}, ` +
      `with socket ${carried.connections}); a driver-side dial would look like this`
    );
    assert.ok(carried.httpRequests >= 1, `the page itself did not use the proxy: ${JSON.stringify(carried)}`);
  } finally {
    for (const socket of upgraded) socket.destroy();
    wsServer.closeAllConnections();
    pageServer.closeAllConnections();
    await new Promise((resolve) => wsServer.close(resolve));
    await new Promise((resolve) => pageServer.close(resolve));
  }
});

test("an oversized response is a byte-limit cutoff, never a policy block", async () => {
  // Plain-HTTP response bytes are capped by the validating proxy, which a route cannot see. No
  // route-level size check may record a cutoff, and none may surface as a policy refusal.
  const host = http.createServer((request, response) => {
    if (request.url === "/big.js") {
      const body = Buffer.from("/* big */\n" + "var filler = 1;\n".repeat(15000));
      response.writeHead(200, { "content-type": "text/javascript", "content-length": body.length });
      response.end(body);
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>byte cap</title>` +
      `<meta name="description" content="An oversized response against a 64 KiB cap."></head>` +
      `<body><h1>cap</h1><script src="/big.js"></script></body></html>`);
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${host.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1,
      maxBytes: 64 * 1024,
      timeoutMs: 20_000
    });
    assert.equal(report.status, "complete");
    assert.ok(
      !report.findings.some((finding) => finding.ruleId === "reliability.blocked-by-policy"),
      "a byte cutoff must never be reported as a policy refusal"
    );
    assert.ok(
      !(report.runs?.[0]?.blockedRequests || []).some((entry) => /size limit/i.test(entry.reason)),
      "no route may record a size cutoff it cannot measure"
    );
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
});

test("a request-cap cutoff is a scan limit, not a policy block", async () => {
  const png = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64"
  );
  const images = Array.from({ length: 15 }, (_, index) =>
    `<img src="/cap-${index + 1}.png" alt="pixel ${index + 1}" width="8" height="8">`).join("");
  const host = http.createServer((request, response) => {
    if (request.url.endsWith(".png")) {
      response.writeHead(200, { "content-type": "image/png", "content-length": png.length });
      response.end(png);
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>cap fixture</title>` +
      `<meta name="description" content="Sixteen subresources against a ten request cap."></head>` +
      `<body><h1>cap</h1>${images}</body></html>`);
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const report = await runScan({
      url: `http://127.0.0.1:${host.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      runs: 1,
      maxRequests: 10,
      timeoutMs: 20_000
    });
    assert.equal(
      report.status,
      "partial",
      "a scan cut short by the request cap must not claim complete coverage"
    );
    assert.equal(
      report.findings.filter((finding) => finding.ruleId === "reliability.request-limit").length,
      0,
      "a coverage limit must never be counted as a page finding"
    );
    const notInspected = (report.runs?.[0]?.blockedRequests || []).filter((entry) => entry.cause === "limit");
    assert.ok(notInspected.length > 0, "the cap must still record which requests it did not inspect");
    assert.ok(
      report.limitations.some((line) => /request limit/i.test(line) && /findings may be missing/i.test(line)),
      `the report did not record the truncation as a limitation: ${JSON.stringify(report.limitations)}`
    );
    const truncationLine = report.limitations.find((line) => /request limit/i.test(line));
    assert.ok(
      truncationLine.includes(`before ${notInspected.length} further request(s)`),
      `the limitation must state how many requests were left uninspected: ${truncationLine}`
    );
    assert.ok(
      !report.categories.reliability.checks.some((check) => check.id === "reliability.request-limit"),
      "a scan budget boundary is neither a finding nor an audit check"
    );
    assert.ok(
      !report.findings.some((finding) => finding.ruleId === "reliability.blocked-by-policy"),
      "a budget cutoff must never be reported as a policy refusal"
    );
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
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

test("a directory URL that serves JSON is not a MIME mismatch", async () => {
  const host = http.createServer((request, response) => {
    if (request.url === "/") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end("<!doctype html><html lang=\"en\"><head><title>Directory endpoint</title>" +
        "<script src=\"/api/?mode=json\"></script></head><body><h1>Directory endpoint</h1></body></html>");
      return;
    }
    if (request.url.startsWith("/api/")) {
      response.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      response.end('{"ok":true}');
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
    const mismatches = report.findings.filter((finding) => finding.ruleId === "reliability.mime-mismatch");
    assert.equal(mismatches.length, 0, "a trailing slash does not promise text/html");
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
});

test("browserless scans decode HTML and report a body-decode limitation", async () => {
  const host = http.createServer((request, response) => {
    if (request.url === "/") {
      const body = gzipSync('<!doctype html><html lang="en"><head><title>Compressed</title></head>' +
        '<body><h1>Compressed</h1><a href="/next">next</a></body></html>');
      response.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-encoding": "gzip",
        "content-length": String(body.length)
      });
      response.end(body);
      return;
    }
    if (request.url === "/broken") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-encoding": "zstd" });
      response.end('<a href="/next">next</a>');
      return;
    }
    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    response.end("not found");
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${host.address().port}`;
  try {
    const good = await runScan({ url: `${base}/`, allowPrivate: true, categories: ["security"], runs: 1 });
    assert.equal(good.page.linkSource, "html");
    assert.ok(good.page.links.some((link) => link.href === `${base}/next`));

    const broken = await runScan({ url: `${base}/broken`, allowPrivate: true, categories: ["security"], runs: 1 });
    assert.equal(broken.page.links.length, 0);
    assert.ok(broken.limitations.some((line) => /HTML response body could not be decoded/.test(line)));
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
