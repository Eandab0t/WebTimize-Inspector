import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { brotliCompressSync, deflateSync, gzipSync, zstdCompressSync } from "node:zlib";
import { after, before, test } from "node:test";
import { createStaticServer } from "../src/core/local-server.js";
import { verifyManifest } from "../src/report/compressor.js";
import { compareReports, renderComparisonHtml, renderHtml } from "../src/report/report.js";
import { createFinding } from "../src/core/findings.js";
import { runScan } from "../src/core/scanner.js";

let server;
let temp;
before(async () => {
  server = await createStaticServer(path.resolve("fixtures/local-site"));
  temp = await fs.mkdtemp(path.join(os.tmpdir(), "webtim-inspector-test-"));
});
after(async () => {
  if (server) await server.close();
  if (temp) await fs.rm(temp, { recursive: true, force: true });
});

test("HTML reports escape untrusted values and include the reproducible report JSON", async () => {
  const report = await runScan({ url: server.url, allowPrivate: true, categories: ["security"], runs: 1 });
  const html = renderHtml({ ...report, target: { ...report.target, requestedUrl: "<script>alert(1)</script>" } });
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.match(html, /application\/json/);
  assert.match(html, /<strong>Viewport:<\/strong> 1440×900/);
});

test("manifest verification checks bytes and MIME type without importing Compressor", async () => {
  const css = await fs.readFile(path.resolve("fixtures/local-site/styles.css"));
  const hash = createHash("sha256").update(css).digest("hex");
  const manifestPath = path.join(temp, "manifest.json");
  await fs.writeFile(manifestPath, JSON.stringify({
    schema_version: 1,
    assets: [{ original: "styles.css", final: "styles.css", sha256: hash, type: "text/css" }]
  }));
  const good = await verifyManifest(manifestPath, server.url, { allowPrivate: true });
  assert.equal(good.summary.failures, 0);
  assert.equal(good.assets[0].hashMatch, true);
  assert.equal(good.assets[0].typeMatch, true);

  await fs.writeFile(manifestPath, JSON.stringify({
    schema_version: 1,
    assets: [{ original: "styles.css", final: "styles.css", sha256: "0".repeat(64), type: "text/css" }]
  }));
  const bad = await verifyManifest(manifestPath, server.url, { allowPrivate: true });
  assert.equal(bad.summary.failures, 1);
  assert.equal(bad.assets[0].hashMatch, false);
});

test("manifest verification refuses entries that would select another origin or escape the root", async () => {
  const css = await fs.readFile(path.resolve("fixtures/local-site/styles.css"));
  const cssHash = createHash("sha256").update(css).digest("hex");
  let attackHits = 0;
  const attackServer = http.createServer((request, response) => {
    attackHits += 1;
    response.writeHead(200, { "content-type": "text/css" });
    response.end("body{color:red}");
  });
  await new Promise((resolve) => attackServer.listen(0, "127.0.0.1", resolve));
  const attack = `127.0.0.1:${attackServer.address().port}`;
  // The `..` and same-origin absolute entries resolve to the base fixture origin, so record
  // what the base server is actually asked for: only the one good asset may appear.
  const baseRequests = [];
  const recordBase = (request) => baseRequests.push(request.url);
  server.server.on("request", recordBase);
  try {
    const entry = (final, original = "x.css") => ({ original, final, sha256: cssHash, type: "text/css" });
    const manifestPath = path.join(temp, "manifest-traversal.json");
    await fs.writeFile(manifestPath, JSON.stringify({
      schema_version: 1,
      assets: [
        entry("styles.css", "styles.css"),
        entry(`http://${attack}/steal.css`),
        entry(`//${attack}/protocol-relative.css`),
        entry("../../outside.css"),
        entry("..\\..\\outside.css"),
        entry("%2e%2e%2foutside.css"),
        entry("%2E%2E/outside.css"),
        entry(`${server.url}styles.css`)
      ]
    }));
    const result = await verifyManifest(manifestPath, server.url, { allowPrivate: true });
    assert.deepEqual(baseRequests, ["/styles.css"], "only the good relative entry may reach the base origin");
    assert.equal(attackHits, 0, "a manifest-supplied origin must never be requested");
    assert.equal(result.summary.total, 8);
    assert.equal(result.summary.failures, 7);
    assert.equal(result.assets[0].error, null);
    assert.equal(result.assets[0].hashMatch, true);
    assert.equal(result.assets[0].typeMatch, true);
    for (const bad of result.assets.slice(1)) {
      assert.match(bad.error, /^invalid manifest entry:/);
      assert.equal(bad.status, null);
      assert.equal(bad.url, null);
    }
  } finally {
    server.server.off("request", recordBase);
    await new Promise((resolve) => attackServer.close(resolve));
  }
});

test("manifest verification treats an asset name with # as a file path, not a fragment", async () => {
  const body = "logo bytes";
  const requested = [];
  const hashServer = http.createServer((request, response) => {
    requested.push(request.url);
    response.writeHead(200, { "content-type": "image/png" });
    response.end(body);
  });
  await new Promise((resolve) => hashServer.listen(0, "127.0.0.1", resolve));
  try {
    const manifestPath = path.join(temp, "manifest-hash-name.json");
    await fs.writeFile(manifestPath, JSON.stringify({
      schema_version: 1,
      assets: [{
        original: "img/logo#1.png",
        final: "img/logo#1.a4bcd7b8.png",
        sha256: createHash("sha256").update(body).digest("hex"),
        type: "image/png"
      }]
    }));
    const result = await verifyManifest(manifestPath, `http://127.0.0.1:${hashServer.address().port}`, { allowPrivate: true });
    assert.deepEqual(requested, ["/img/logo%231.a4bcd7b8.png"]);
    assert.equal(result.summary.failures, 0);
    assert.equal(result.assets[0].hashMatch, true);
    assert.equal(result.assets[0].typeMatch, true);
  } finally {
    await new Promise((resolve) => hashServer.close(resolve));
  }
});

test("manifest verification encodes a percent in an asset name instead of letting a server decode it", async () => {
  const body = "body{color:#010203}";
  const requested = [];
  const percentServer = http.createServer((request, response) => {
    requested.push(request.url);
    response.writeHead(200, { "content-type": "text/css" });
    response.end(body);
  });
  await new Promise((resolve) => percentServer.listen(0, "127.0.0.1", resolve));
  try {
    const manifestPath = path.join(temp, "manifest-percent-name.json");
    await fs.writeFile(manifestPath, JSON.stringify({
      schema_version: 1,
      assets: [{
        original: "css/a%2eb.css",
        final: "css/a%2eb.722ba28f.css",
        sha256: createHash("sha256").update(body).digest("hex"),
        type: "text/css"
      }]
    }));
    const result = await verifyManifest(manifestPath, `http://127.0.0.1:${percentServer.address().port}`, { allowPrivate: true });
    assert.deepEqual(requested, ["/css/a%252eb.722ba28f.css"]);
    assert.equal(result.summary.failures, 0);
    assert.equal(result.assets[0].hashMatch, true);
    assert.equal(result.assets[0].typeMatch, true);
  } finally {
    await new Promise((resolve) => percentServer.close(resolve));
  }
});

test("manifest verification accepts the JavaScript MIME spelling real servers send", async () => {
  const body = "console.log('contract');\n";
  const jsServer = http.createServer((request, response) => {
    response.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
    response.end(body);
  });
  await new Promise((resolve) => jsServer.listen(0, "127.0.0.1", resolve));
  try {
    const manifestPath = path.join(temp, "manifest-js.json");
    await fs.writeFile(manifestPath, JSON.stringify({
      schema_version: 1,
      assets: [{
        original: "js/app.js",
        final: "js/app.js",
        sha256: createHash("sha256").update(body).digest("hex"),
        type: "text/javascript"
      }]
    }));
    const result = await verifyManifest(manifestPath, `http://127.0.0.1:${jsServer.address().port}`, { allowPrivate: true });
    assert.equal(result.summary.failures, 0);
    assert.equal(result.assets[0].hashMatch, true);
    assert.equal(result.assets[0].typeMatch, true);
  } finally {
    await new Promise((resolve) => jsServer.close(resolve));
  }
});

test("finding fingerprints survive an ephemeral local port change", () => {
  const first = createFinding({
    ruleId: "same-rule", category: "security", title: "Same rule", description: "Evidence",
    severity: "low", url: "http://127.0.0.1:50000/"
  });
  const second = createFinding({
    ruleId: "same-rule", category: "security", title: "Same rule", description: "Evidence",
    severity: "low", url: "http://127.0.0.1:50001/"
  });
  assert.equal(first.id, second.id);
  assert.equal(first.ruleId, "security.same-rule");
});

test("comparison distinguishes new, absent and persistent findings", () => {
  const finding = (id, title, severity = "medium") => ({
    id, title, severity, ruleId: `test.${id}`, category: "test"
  });
  const before = {
    scanId: "before",
    target: { requestedUrl: "https://example.com" },
    startedAt: "2026-01-01T00:00:00.000Z",
    findings: [finding("same", "Same"), finding("gone", "Gone")],
    categories: { performance: { metrics: { lcpMs: { median: 3000 }, cls: { median: 0.2 } } } }
  };
  const after = {
    scanId: "after",
    target: { requestedUrl: "https://example.com" },
    startedAt: "2026-01-02T00:00:00.000Z",
    findings: [finding("same", "Same"), finding("new", "New", "high")],
    categories: { performance: { metrics: { lcpMs: { median: 2000 }, cls: { median: 0.1 } } } }
  };
  const comparison = compareReports(before, after);
  assert.equal(comparison.added.length, 1);
  assert.equal(comparison.resolved.length, 1);
  assert.equal(comparison.persistent.length, 1);
  assert.equal(comparison.metricDelta.lcpMs, -1000);
  assert.match(renderComparisonHtml(comparison), /New findings/);
});

test("comparison refuses reports from different rule generations", () => {
  const finding = (id) => ({ id, title: id, severity: "low", ruleId: `test.${id}`, category: "test" });
  const report = (scanId, generation) => ({
    scanId,
    target: { requestedUrl: "https://example.com" },
    tool: { name: "webtim-inspector", version: "0.1.0", ruleGeneration: generation },
    findings: [finding("same")],
    categories: {}
  });
  const comparison = compareReports(report("before", 1), report("after", 2));
  assert.equal(comparison.incomparable, true);
  assert.equal(comparison.generationMismatch, true);
  assert.deepEqual(comparison.added, []);
  assert.deepEqual(comparison.resolved, []);
  assert.deepEqual(comparison.persistent, []);
  assert.match(comparison.reason, /different rule generations/);
  assert.equal(comparison.caveat, comparison.reason);
  const html = renderComparisonHtml(comparison);
  assert.match(html, /Comparison refused/);
  assert.doesNotMatch(html, /New findings/);
});

test("comparison refuses mixing a stamped report with an unmarked legacy report", () => {
  const finding = { id: "same", title: "Same", severity: "low", ruleId: "test.same", category: "test" };
  const stamped = {
    scanId: "stamped", target: {}, findings: [finding], categories: {},
    tool: { name: "webtim-inspector", version: "0.1.0", ruleGeneration: 1 }
  };
  const unmarked = { scanId: "unmarked", target: {}, findings: [finding], categories: {} };
  for (const comparison of [compareReports(unmarked, stamped), compareReports(stamped, unmarked)]) {
    assert.equal(comparison.generationMismatch, true);
    assert.match(comparison.reason, /unmarked/);
    assert.deepEqual(comparison.added, []);
    assert.deepEqual(comparison.resolved, []);
  }
});

test("comparison keeps diffing two stamped reports from the same rule generation", () => {
  const finding = (id) => ({ id, title: id, severity: "low", ruleId: `test.${id}`, category: "test" });
  const report = (scanId, findings) => ({
    scanId, target: {}, findings, categories: {},
    tool: { name: "webtim-inspector", version: "0.1.0", ruleGeneration: 1 }
  });
  const comparison = compareReports(
    report("before", [finding("same"), finding("gone")]),
    report("after", [finding("same"), finding("new")])
  );
  assert.equal(comparison.generationMismatch, undefined);
  assert.equal(comparison.incomparable, undefined);
  assert.equal(comparison.added.length, 1);
  assert.equal(comparison.added[0].id, "new");
  assert.equal(comparison.resolved.length, 1);
  assert.equal(comparison.resolved[0].id, "gone");
  assert.equal(comparison.persistent.length, 1);
});

test("site comparison keeps findings on unscanned pages out of resolved", () => {
  const finding = (id, pages) => ({
    id, title: id, severity: "medium", ruleId: `test.${id}`, category: "test", affectedPages: pages
  });
  const before = {
    scanId: "before", target: {}, findings: [finding("unscanned", ["https://example.com/a"]), finding("fixed", ["https://example.com/b"])],
    crawl: { pages: [{ url: "https://example.com/a" }, { url: "https://example.com/b" }] }
  };
  const after = {
    scanId: "after", target: {}, findings: [],
    crawl: { pages: [{ url: "https://example.com/b" }] }
  };
  const comparison = compareReports(before, after);
  assert.equal(comparison.resolved.length, 1);
  assert.equal(comparison.resolved[0].id, "fixed");
  assert.equal(comparison.unscannedFindings.length, 1);
  assert.equal(comparison.notScanned[0], "https://example.com/a");
});

test("site comparison treats a local port change as the same page path", () => {
  const finding = {
    id: "same", title: "Same", severity: "medium", ruleId: "test.same", category: "test",
    affectedPages: ["http://127.0.0.1:50000/a"]
  };
  const afterFinding = { ...finding, affectedPages: ["http://127.0.0.1:50001/a"] };
  const before = { scanId: "before", target: {}, findings: [finding], crawl: { pages: [{ url: finding.affectedPages[0] }] } };
  const after = { scanId: "after", target: {}, findings: [afterFinding], crawl: { pages: [{ url: afterFinding.affectedPages[0] }] } };
  const comparison = compareReports(before, after);
  assert.equal(comparison.newlyAffected.length, 0);
  assert.equal(comparison.noLongerAffected.length, 0);
  assert.equal(comparison.notScanned.length, 0);
  assert.equal(comparison.persistent.length, 1);
});

test("a crawl report and a single-page report are incomparable, not resolved", () => {
  const finding = {
    id: "docs-csp", title: "CSP", severity: "medium", ruleId: "security.missing-csp", category: "security",
    affectedPages: ["https://example.com/docs/"]
  };
  const crawl = {
    scanId: "crawl", target: { requestedUrl: "https://example.com/" },
    findings: [finding],
    crawl: { pages: [{ url: "https://example.com/" }, { url: "https://example.com/docs/" }] },
    categories: {}
  };
  const scan = {
    scanId: "scan", target: { requestedUrl: "https://example.com/" },
    findings: [], categories: {}
  };

  // The finding is absent from the single-page scan only because its page was never scanned.
  const comparison = compareReports(crawl, scan);
  assert.equal(comparison.incomparable, true);
  assert.deepEqual(comparison.resolved, []);
  assert.deepEqual(comparison.added, []);
  assert.match(comparison.reason, /different scopes/);
  assert.equal(comparison.caveat, comparison.reason);

  // The reverse pair would otherwise call every wider-crawl finding new.
  const reverse = compareReports(scan, crawl);
  assert.equal(reverse.incomparable, true);
  assert.deepEqual(reverse.added, []);
  assert.deepEqual(reverse.resolved, []);
});

test("the committed Compressor 0.3.0 manifest verifies against its own build output", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0");
  const manifestPath = path.join(root, "manifest.json");
  const manifest = JSON.parse(await fs.readFile(manifestPath, "utf8"));
  assert.equal(manifest.schema_version, 1);
  assert.equal(manifest.tool.name, "webtim");
  assert.equal(manifest.tool.version, "0.3.0");
  // Pinned producer output: schema drift in Compressor must show up as a failing fixture test.
  assert.deepEqual(manifest.assets.map((asset) => asset.final).sort(), [
    "css/app.884546c4.css",
    "img/logo-ü.a4bcd7b8.png",
    "img/nested/deep/icon.a4bcd7b8.png",
    "img/pct%2ename.a4bcd7b8.png",
    "img/pic#1.a4bcd7b8.png",
    "img/with space.a4bcd7b8.png",
    "js/main.9c15ce33.js"
  ]);
  const fixtureServer = await createStaticServer(root);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, 7);
    assert.equal(result.summary.failures, 0);
    for (const asset of result.assets) {
      // The request URL is the URL spelling of the raw path: one decode must give back the exact
      // final path, and that path must be the file on disk rather than a sibling holding
      // identical bytes - which these fixture images deliberately do, so a hash match alone
      // proves nothing about which file was resolved.
      assert.equal(decodeURIComponent(new URL(asset.url).pathname).slice(1), asset.final, asset.final);
      assert.ok((await fs.stat(path.join(root, asset.final))).isFile(), asset.final);
      assert.equal(asset.status, 200, asset.final);
      assert.equal(asset.hashMatch, true, asset.final);
      assert.equal(asset.typeMatch, true, asset.final);
      // This host sends no content-encoding, so an absent header must report null rather than a
      // guessed "identity" and a decoded response must never report the header it did not have.
      assert.equal(asset.contentEncoding, null, asset.final);
    }
  } finally {
    fixtureServer.server.closeAllConnections();  // fetch keeps sockets alive; do not wait 4s
    await fixtureServer.close();
  }
});

// A deployed host compresses text assets, so `verify` meets gzip/br responses in normal use. This
// server does what a real one does and records the encoding it actually sent, so a test cannot pass
// by never compressing anything. `honourAccept: false` covers a host that compresses regardless of
// what the request advertised.
async function createCompressingServer(root, { mode, honourAccept }) {
  const TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".png": "image/png",
    ".webp": "image/webp"
  };
  const files = new Map();
  const walk = async (directory) => {
    for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) await walk(full);
      else files.set(path.relative(root, full).split(path.sep).join("/"), await fs.readFile(full));
    }
  };
  await walk(root);
  const served = new Map();
  const sizes = new Map();
  const server = http.createServer((request, response) => {
    const relative = decodeURIComponent(new URL(request.url, "http://127.0.0.1").pathname).slice(1);
    const bytes = files.get(relative);
    if (!bytes) {
      response.writeHead(404, { "content-type": "text/plain" });
      response.end("not found");
      return;
    }
    const type = TYPES[path.extname(relative).toLowerCase()] || "application/octet-stream";
    const compressible = /^text\/|javascript/.test(type);
    const accept = String(request.headers["accept-encoding"] || "");
    let encoding = null;
    if (compressible) {
      if (honourAccept) encoding = new RegExp(`\\b${mode}\\b`).test(accept) ? mode : null;
      else encoding = mode;
    }
    let body = bytes;
    const headers = { "content-type": type, vary: "accept-encoding" };
    if (encoding === "gzip") body = gzipSync(bytes);
    if (encoding === "br") body = brotliCompressSync(bytes);
    if (encoding === "deflate") body = deflateSync(bytes);
    if (encoding) headers["content-encoding"] = encoding;
    headers["content-length"] = String(body.length);
    served.set(relative, encoding);
    sizes.set(relative, body.length);
    response.writeHead(200, headers);
    response.end(body);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    server,
    served,
    sizes,
    close: () => new Promise((done) => server.close(done))
  };
}

test("verify hashes the decoded asset when the host compresses the response", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0");
  const manifestPath = path.join(root, "manifest.json");
  const cases = [
    { mode: "gzip", honourAccept: true },
    { mode: "br", honourAccept: true },
    { mode: "deflate", honourAccept: true },
    { mode: "gzip", honourAccept: false }  // host compresses even though it ignores the request
  ];
  for (const { mode, honourAccept } of cases) {
    const host = await createCompressingServer(root, { mode, honourAccept });
    try {
      const result = await verifyManifest(manifestPath, host.url, { allowPrivate: true });
      assert.equal(result.summary.total, 7, mode);
      assert.equal(result.summary.failures, 0, mode);
      for (const asset of result.assets) {
        assert.equal(asset.status, 200, asset.final);
        assert.equal(asset.hashMatch, true, `${mode} ${asset.final}`);
        assert.equal(asset.typeMatch, true, asset.final);
      }
      const text = result.assets.filter((asset) => /\.(css|js)$/.test(asset.final));
      assert.equal(text.length, 2);
      for (const asset of text) {
        // The digest must come from the decoded file, not from the bytes on the wire.
        assert.equal(host.served.get(asset.final), mode, asset.final);
        assert.equal(asset.contentEncoding, mode, asset.final);
        assert.equal(asset.bytes, host.sizes.get(asset.final), asset.final);
        assert.notEqual(asset.bytes, (await fs.stat(path.join(root, asset.final))).size, asset.final);
      }
    } finally {
      host.server.closeAllConnections();
      await host.close();
    }
  }
});

test("verify reports an error row for an encoding it cannot decode", async () => {
  // `zstd` is a registered content-coding a host or CDN may send, but verify decodes only
  // identity/gzip/deflate/br. Hashing the compressed bytes would invent a hash verdict, so the row
  // must be a counted failure that still describes the response that arrived.
  const root = path.resolve("fixtures/compressor-0.3.0");
  const css = "css/app.884546c4.css";
  const bytes = await fs.readFile(path.join(root, css));
  const compressed = zstdCompressSync(bytes);
  const server = http.createServer((request, response) => {
    response.writeHead(200, {
      "content-type": "text/css; charset=utf-8",
      "content-encoding": "zstd",
      "content-length": String(compressed.length)
    });
    response.end(compressed);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const manifestPath = path.join(temp, "manifest-zstd-encoding.json");
    await fs.writeFile(manifestPath, JSON.stringify({
      schema_version: 1,
      assets: [{ original: css, final: css, sha256: createHash("sha256").update(bytes).digest("hex"), type: "text/css" }]
    }));
    const result = await verifyManifest(manifestPath, `http://127.0.0.1:${server.address().port}`, { allowPrivate: true });
    assert.equal(result.summary.total, 1);
    assert.equal(result.summary.failures, 1);
    const row = result.assets[0];
    assert.equal(row.error, 'unsupported content-encoding "zstd": cannot verify the digest');
    // The wire bytes were never hashed or compared...
    assert.equal(row.hashActual, null);
    assert.equal(row.hashMatch, false);
    assert.equal(row.typeActual, null);
    // ...while the response itself is still reported truthfully.
    assert.equal(row.status, 200);
    assert.equal(row.bytes, compressed.length);
    assert.notEqual(compressed.length, bytes.length);
    assert.equal(row.contentEncoding, "zstd");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("verify fails closed when the transfer encoding cannot be decoded", async () => {
  // A chained `content-encoding: gzip, br` is legal HTTP and a proxy chain can produce it. Hashing
  // the wire bytes, or decoding one layer and hashing the rest, would answer a question the manifest
  // did not ask, so the row must be a counted failure that still reports what arrived.
  const root = path.resolve("fixtures/compressor-0.3.0");
  const css = "css/app.884546c4.css";
  const bytes = await fs.readFile(path.join(root, css));
  const chained = brotliCompressSync(gzipSync(bytes));
  const server = http.createServer((request, response) => {
    response.writeHead(200, {
      "content-type": "text/css; charset=utf-8",
      "content-encoding": "gzip, br",
      "content-length": String(chained.length)
    });
    response.end(chained);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const manifestPath = path.join(temp, "manifest-chained-encoding.json");
    await fs.writeFile(manifestPath, JSON.stringify({
      schema_version: 1,
      assets: [{ original: css, final: css, sha256: createHash("sha256").update(bytes).digest("hex"), type: "text/css" }]
    }));
    const result = await verifyManifest(manifestPath, `http://127.0.0.1:${server.address().port}`, { allowPrivate: true });
    assert.equal(result.summary.total, 1);
    assert.equal(result.summary.failures, 1);
    const row = result.assets[0];
    assert.equal(row.error, 'unsupported content-encoding "gzip, br": cannot verify the digest');
    // No digest verdict may be invented from bytes the tool cannot decode...
    assert.equal(row.hashActual, null);
    assert.equal(row.hashMatch, false);
    // ...but the response that did arrive is still described truthfully.
    assert.equal(row.status, 200);
    assert.equal(row.bytes, chained.length);
    assert.equal(row.contentEncoding, "gzip, br");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("the committed Compressor --webp manifest verifies against its own build output", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0-webp");
  const manifestPath = path.join(root, "manifest.json");
  const manifest = JSON.parse(await fs.readFile(manifestPath, "utf8"));
  assert.equal(manifest.schema_version, 1);
  assert.equal(manifest.tool.version, "0.3.0");
  // Pinned producer output for the converted mode: the input was img/hero.png, --webp replaced it,
  // and the manifest records the converted name as `original` - no .png appears anywhere.
  assert.deepEqual(manifest.assets.map((asset) => asset.final).sort(), [
    "css/app.480ca97a.css",
    "img/hero.5f5a7a92.webp",
    "js/main.18f12ee4.js"
  ]);
  const converted = manifest.assets.find((asset) => asset.original === "img/hero.webp");
  assert.ok(converted, "the webp conversion is recorded");
  assert.equal(converted.type, "image/webp");
  assert.ok(!manifest.assets.some((asset) => asset.original.endsWith(".png")), "the source png is replaced");
  await assert.rejects(fs.stat(path.join(root, "img/hero.png")), { code: "ENOENT" });
  const fixtureServer = await createStaticServer(root);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, manifest.assets.length);
    assert.equal(result.summary.failures, 0);
    // No entry may be rejected by a guard, and no row may skip a comparison.
    assert.deepEqual(result.assets.filter((asset) => asset.error), [], "unexpected guard rejection");
    assert.deepEqual(result.assets.filter((asset) => asset.hashMatch !== true || asset.typeMatch !== true), []);
    for (const asset of result.assets) {
      assert.equal(decodeURIComponent(new URL(asset.url).pathname).slice(1), asset.final, asset.final);
      assert.ok((await fs.stat(path.join(root, asset.final))).isFile(), asset.final);
      assert.equal(asset.status, 200, asset.final);
    }
  } finally {
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("a manifest from Compressor's export path verifies, including its font and AVIF types", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0-assets");
  const manifestPath = path.join(root, "manifest.json");
  const manifest = JSON.parse(await fs.readFile(manifestPath, "utf8"));
  // Producer identity and versioned schema: this file is Compressor's own output, consumed as data.
  assert.equal(manifest.schema_version, 1);
  assert.deepEqual(manifest.tool, { name: "webtim", version: "0.3.0" });
  assert.equal(manifest.hash_algorithm, "sha256");
  assert.equal(manifest.hash_length, 8);
  assert.equal(manifest.dry_run, false);
  // The types this build declares for the formats the older fixtures do not carry.
  assert.deepEqual(manifest.assets.map((asset) => asset.type).sort(), [
    "font/woff2", "image/avif", "image/png", "text/css", "text/javascript"
  ]);
  for (const asset of manifest.assets) {
    assert.deepEqual(
      Object.keys(asset).sort(),
      ["final", "hashed", "original", "reason", "sha256", "type"],
      asset.original
    );
  }
  const fixtureServer = await createStaticServer(root);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, manifest.assets.length);
    assert.equal(result.summary.failures, 0);
    for (const asset of result.assets) {
      assert.equal(asset.status, 200, asset.final);
      assert.equal(asset.hashMatch, true, asset.final);
      // Compressor's declared type for a font or AVIF asset must match what the host serves.
      assert.equal(asset.typeMatch, true, `${asset.final} served ${asset.typeActual}`);
    }
  } finally {
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("the committed unhashed --avif export verifies, including the kept PNG fallback", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0-avif-unhashed");
  const manifestPath = path.join(root, "manifest.json");
  const manifest = JSON.parse(await fs.readFile(manifestPath, "utf8"));
  // Producer identity: a real `--avif` build without `--hash`, consumed here as data only.
  assert.equal(manifest.schema_version, 1);
  assert.deepEqual(manifest.tool, { name: "webtim", version: "0.3.0" });
  assert.deepEqual(manifest.assets.map((asset) => asset.final), [
    "css/app.css", "img/photo.avif", "img/photo.png"
  ]);
  for (const asset of manifest.assets) {
    assert.equal(asset.hashed, false, asset.final);
    assert.equal(asset.final, asset.original, asset.final);
  }
  // The alternate and the fallback share one stem. Compressor keeps the original as the <picture>
  // fallback instead of renaming it (unlike --webp), so both ship and both must be verified.
  const avif = manifest.assets.find((asset) => asset.type === "image/avif");
  const png = manifest.assets.find((asset) => asset.type === "image/png");
  assert.ok(avif && png, "both the AVIF alternate and the PNG fallback are published");
  assert.equal(path.parse(avif.final).name, path.parse(png.final).name);
  // The fallback's entry maps to a real file whose bytes are the input image Compressor was given,
  // and the shipped HTML names the alternate while keeping that fallback.
  assert.equal(
    createHash("sha256").update(await fs.readFile(path.join(root, png.final))).digest("hex"),
    png.sha256
  );
  assert.match(
    await fs.readFile(path.join(root, "index.html"), "utf8"),
    /<picture><source srcset=img\/photo\.avif type=image\/avif><img src=img\/photo\.png/
  );

  const fixtureServer = await createStaticServer(root);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, 3);
    assert.equal(result.summary.failures, 0);
    const rows = new Map(result.assets.map((row) => [row.final, row]));
    for (const asset of manifest.assets) {
      const row = rows.get(asset.final);
      assert.ok(row, asset.final);
      assert.equal(row.error, null, asset.final);
      assert.equal(row.status, 200, asset.final);
      // The digest is computed and reported for every entry, including the AVIF alternate whose
      // name never existed in the input tree: a skipped comparison would leave hashActual null.
      assert.equal(row.hashActual, asset.sha256, asset.final);
      assert.equal(row.hashMatch, true, asset.final);
    }
    // The AVIF MIME type is compared, not waved through as an unknown format.
    assert.equal(rows.get(avif.final).typeExpected, "image/avif");
    assert.equal(rows.get(avif.final).typeActual, "image/avif");
    assert.equal(rows.get(avif.final).typeMatch, true);
    assert.equal(rows.get(png.final).typeMatch, true);
    // The stylesheet keeps naming the still-present fallback and only minification changed it.
    assert.equal(rows.get("css/app.css").typeMatch, true);
    const css = await fs.readFile(path.join(root, "css/app.css"), "utf8");
    assert.match(css, /img\/photo\.png/);
    assert.doesNotMatch(css, /\.avif/);
  } finally {
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("a missing AVIF alternate is a counted failure, not a silent pass", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0-avif-unhashed");
  const manifestPath = path.join(root, "manifest.json");
  const deployed = path.join(temp, "avif-alternate-missing");
  await fs.rm(deployed, { recursive: true, force: true });
  await fs.cp(root, deployed, { recursive: true });
  await fs.rm(path.join(deployed, "img/photo.avif"));
  const fixtureServer = await createStaticServer(deployed);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, 3);
    assert.equal(result.summary.failures, 1, "the absent alternate is the only failure");
    const rows = new Map(result.assets.map((row) => [row.final, row]));
    const missing = rows.get("img/photo.avif");
    assert.equal(missing.status, 404);
    assert.equal(missing.hashMatch, false);
    assert.equal(missing.typeMatch, false);
    // The response arrived, so this is a response row rather than a transport error: the 404 status
    // is what the failure count reads, and the missing file leaves both verdicts false.
    assert.equal(missing.error, null);
    assert.equal(missing.typeActual, "text/plain; charset=utf-8");
    // The other two entries still verify, so the failure cannot come from a broken fixture copy.
    for (const name of ["css/app.css", "img/photo.png"]) {
      assert.equal(rows.get(name).status, 200, name);
      assert.equal(rows.get(name).hashMatch, true, name);
      assert.equal(rows.get(name).typeMatch, true, name);
    }
  } finally {
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("a host that does not send image/avif fails the alternate's type check", async () => {
  // Many static hosts have no AVIF mapping and answer application/octet-stream. That is a real
  // deployment defect the type comparison exists to catch, so it must not read as success just
  // because the bytes match.
  const root = path.resolve("fixtures/compressor-0.3.0-avif-unhashed");
  const manifestPath = path.join(root, "manifest.json");
  const host = await createCompressingServer(root, { mode: "gzip", honourAccept: true });
  try {
    const result = await verifyManifest(manifestPath, host.url, { allowPrivate: true });
    assert.equal(result.summary.total, 3);
    assert.equal(result.summary.failures, 1);
    const rows = new Map(result.assets.map((row) => [row.final, row]));
    const alternate = rows.get("img/photo.avif");
    assert.equal(alternate.typeExpected, "image/avif");
    assert.equal(alternate.typeActual, "application/octet-stream");
    assert.equal(alternate.typeMatch, false);
    assert.equal(alternate.hashMatch, true, "the bytes are still right; only the type is wrong");
    // The PNG fallback is unaffected: this failure is specific to the AVIF mapping.
    assert.equal(rows.get("img/photo.png").typeMatch, true);
  } finally {
    host.server.closeAllConnections();
    await host.close();
  }
});

test("the committed Compressor manifest keeps the shape verifyManifest reads", async () => {
  const manifest = JSON.parse(await fs.readFile(path.resolve("fixtures/compressor-0.3.0/manifest.json"), "utf8"));
  // Producer (Compressor `build.py _manifest`) against consumer (verifyManifest): the consumer
  // reads final, sha256 and type per asset and ignores hashed, reason and any extra key. Pinning
  // the exact sets makes a renamed or dropped field fail here instead of verifying nothing; the
  // tests below then pin that a missing sha256 or type is a counted failure, not a silent pass.
  assert.deepEqual(Object.keys(manifest).sort(), [
    "assets", "dry_run", "hash_algorithm", "hash_length", "schema_version", "tool"
  ]);
  assert.deepEqual(Object.keys(manifest.tool).sort(), ["name", "version"]);
  assert.equal(manifest.hash_algorithm, "sha256");
  assert.equal(manifest.hash_length, 8);
  for (const asset of manifest.assets) {
    assert.deepEqual(
      Object.keys(asset).sort(),
      ["final", "hashed", "original", "reason", "sha256", "type"],
      asset.original
    );
    assert.match(asset.sha256, /^[0-9a-f]{64}$/, asset.original);
    // Compressor writes POSIX separators on every platform; a Windows-style path would be
    // refused as unsafe before Inspector ever requested it.
    assert.ok(!asset.final.includes("\\"), asset.final);
    assert.ok(!asset.original.includes("\\"), asset.original);
  }
});

test("manifest verification ignores unknown keys and rejects incompatible or malformed manifests", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0");
  const manifest = JSON.parse(await fs.readFile(path.join(root, "manifest.json"), "utf8"));
  const fixtureServer = await createStaticServer(root);
  const requests = [];
  const record = (request) => requests.push(request.url);
  fixtureServer.server.on("request", record);
  const unsupported = /unsupported manifest: expected schema_version 1 and an assets array/;
  try {
    // A later Compressor may add fields; that is forward compatibility, not drift, so the
    // consumer must keep verifying rather than refuse a manifest it only partly understands.
    const extraPath = path.join(temp, "manifest-extra.json");
    await fs.writeFile(extraPath, JSON.stringify({
      ...manifest,
      future_top_level: { note: "unknown to this consumer" },
      assets: manifest.assets.map((asset) => ({ ...asset, future_asset_field: 1 }))
    }));
    const accepted = await verifyManifest(extraPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(accepted.summary.total, manifest.assets.length);
    assert.equal(accepted.summary.failures, 0);

    const withoutAssets = { ...manifest };
    delete withoutAssets.assets;
    const rejected = [
      ["future schema version", { ...manifest, schema_version: 2 }],
      ["stringly-typed version", { ...manifest, schema_version: "1" }],
      ["missing schema_version", { ...manifest, schema_version: undefined }],
      ["missing assets array", withoutAssets],
      ["assets object", { ...manifest, assets: {} }],
      // Valid JSON that is not a manifest used to reach a TypeError instead of this error.
      ["array manifest", []],
      ["null manifest", null]
    ];
    const requestsBefore = requests.length;
    for (const [label, body] of rejected) {
      const casePath = path.join(temp, `manifest-${label.replace(/[^a-z]+/gi, "-")}.json`);
      await fs.writeFile(casePath, JSON.stringify(body));
      await assert.rejects(
        () => verifyManifest(casePath, fixtureServer.url, { allowPrivate: true }),
        unsupported,
        label
      );
    }
    // The declared digest contract is data too: Inspector computes sha256 over full digests, so an
    // algorithm or name-hash width it cannot compute has to be refused up front. Before this check
    // the manifest was accepted and every asset came back as a bogus digest failure.
    const contract = [
      ["sha384 algorithm", { ...manifest, hash_algorithm: "sha384" }, /hash_algorithm "sha384"/],
      ["md5 algorithm", { ...manifest, hash_algorithm: "md5" }, /hash_algorithm "md5"/],
      ["twelve-character name hash", { ...manifest, hash_length: 12 }, /hash_length 12/],
      ["128-character name hash", { ...manifest, hash_length: 128 }, /hash_length 128/],
      ["zero-length name hash", { ...manifest, hash_length: 0 }, /hash_length 0/],
      ["stringly-typed name hash", { ...manifest, hash_length: "8" }, /hash_length "8"/]
    ];
    for (const [label, body, message] of contract) {
      const casePath = path.join(temp, `manifest-contract-${label.replace(/[^a-z]+/gi, "-")}.json`);
      await fs.writeFile(casePath, JSON.stringify(body));
      await assert.rejects(
        () => verifyManifest(casePath, fixtureServer.url, { allowPrivate: true }),
        message,
        label
      );
    }
    // Unparsable JSON is rejected by name rather than as a bare parser error.
    const brokenPath = path.join(temp, "manifest-broken-json.json");
    await fs.writeFile(brokenPath, '{ "schema_version": 1, ');
    await assert.rejects(
      () => verifyManifest(brokenPath, fixtureServer.url, { allowPrivate: true }),
      /^Error: unsupported manifest: not valid JSON \(/,
      "unparsable manifest"
    );
    // A manifest Inspector cannot read must not drive a single request.
    assert.equal(requests.length, requestsBefore, "rejected manifests must not produce requests");
  } finally {
    fixtureServer.server.off("request", record);
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("manifest entries that are not objects are counted, not crashed", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0");
  const manifestPath = path.join(temp, "manifest-non-object-entries.json");
  // `null` makes JSON.stringify keep the entry; the others cover array, string and number entries.
  await fs.writeFile(manifestPath, JSON.stringify({
    schema_version: 1,
    assets: [null, [], "css/a.css", 7]
  }));
  const fixtureServer = await createStaticServer(root);
  const requests = [];
  const record = (request) => requests.push(request.url);
  fixtureServer.server.on("request", record);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, 4);
    assert.equal(result.summary.failures, 4, "every malformed entry is a counted failure");
    for (const row of result.assets) {
      assert.equal(row.error, "invalid manifest entry: expected an object");
      assert.equal(row.status, null);
      assert.equal(row.url, null);
      assert.equal(row.hashMatch, false);
      assert.equal(row.typeMatch, false);
    }
    assert.deepEqual(requests, [], "malformed entries must never reach the network");
  } finally {
    fixtureServer.server.off("request", record);
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("manifest verification fails an asset whose sha256 cannot prove the bytes", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0");
  const manifest = JSON.parse(await fs.readFile(path.join(root, "manifest.json"), "utf8"));
  const entries = manifest.assets.map((asset) => ({ ...asset }));
  // One entry per unusable digest shape. The remaining two keep their real hashes and must still
  // verify, so a failure count of five cannot be satisfied by failing everything.
  delete entries[0].sha256;
  entries[1].sha256 = "";
  entries[2].sha256 = entries[2].sha256.slice(0, 8);        // truncated
  entries[3].sha256 = "z".repeat(64);                       // non-hex
  entries[4].sha256 = entries[4].sha256.toUpperCase();      // not the documented lowercase form
  const manifestPath = path.join(temp, "manifest-unusable-hash.json");
  await fs.writeFile(manifestPath, JSON.stringify({ ...manifest, assets: entries }));

  const fixtureServer = await createStaticServer(root);
  const requests = [];
  const record = (request) => requests.push(request.url);
  fixtureServer.server.on("request", record);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, entries.length);
    assert.equal(result.summary.failures, 5, "unusable digests are failures, not unverified passes");
    for (const row of result.assets.slice(0, 5)) {
      assert.equal(row.hashMatch, false, String(row.original));
      assert.match(
        row.error,
        /^invalid manifest entry: "sha256" must be a 64-character lowercase hex digest$/,
        String(row.original)
      );
      // Rejected as an entry: never fetched, so the row cannot read as a verified asset.
      assert.equal(row.status, null, String(row.original));
      assert.equal(row.url, null, String(row.original));
    }
    for (const row of result.assets.slice(5)) {
      assert.equal(row.error, null, String(row.original));
      assert.equal(row.status, 200, String(row.original));
      assert.equal(row.hashMatch, true, String(row.original));
    }
    assert.equal(requests.length, entries.length - 5, "unusable entries must never reach the network");
  } finally {
    fixtureServer.server.off("request", record);
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("manifest verification fails an asset whose type cannot be checked", async () => {
  const root = path.resolve("fixtures/compressor-0.3.0");
  const manifest = JSON.parse(await fs.readFile(path.join(root, "manifest.json"), "utf8"));
  const entries = manifest.assets.map((asset) => ({ ...asset }));
  // `type` is a schema-v1 field on every real Compressor entry; without it the served MIME cannot
  // be compared, which used to surface as `typeMatch: null` and no failure.
  delete entries[0].type;
  entries[1].type = "";
  const manifestPath = path.join(temp, "manifest-untyped.json");
  await fs.writeFile(manifestPath, JSON.stringify({ ...manifest, assets: entries }));

  const fixtureServer = await createStaticServer(root);
  const requests = [];
  const record = (request) => requests.push(request.url);
  fixtureServer.server.on("request", record);
  try {
    const result = await verifyManifest(manifestPath, fixtureServer.url, { allowPrivate: true });
    assert.equal(result.summary.total, entries.length);
    assert.equal(result.summary.failures, 2, "an untyped entry is a failure, not an unverified pass");
    for (const row of result.assets.slice(0, 2)) {
      assert.equal(row.typeMatch, false, String(row.original));
      assert.match(row.error, /^invalid manifest entry: "type" must be a MIME type string$/, String(row.original));
      assert.equal(row.status, null, String(row.original));
      assert.equal(row.url, null, String(row.original));
    }
    for (const row of result.assets.slice(2)) {
      assert.equal(row.error, null, String(row.original));
      assert.equal(row.hashMatch, true, String(row.original));
      assert.equal(row.typeMatch, true, String(row.original));
    }
    assert.equal(requests.length, entries.length - 2, "untyped entries must never reach the network");
  } finally {
    fixtureServer.server.off("request", record);
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});
