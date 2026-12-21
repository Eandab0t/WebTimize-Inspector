import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { after, before, test } from "node:test";
import { createStaticServer } from "../src/core/local-server.js";

const exec = promisify(execFile);
const root = path.resolve(".");
const cli = path.join(root, "bin", "inspector.js");
let temp;
let server;
before(async () => {
  temp = await fs.mkdtemp(path.join(os.tmpdir(), "webtim-inspector-cli-"));
  server = await createStaticServer(path.join(root, "fixtures", "local-site"));
});
after(async () => {
  if (server) await server.close();
  if (temp) await fs.rm(temp, { recursive: true, force: true });
});

async function run(args) {
  return exec(process.execPath, [cli, ...args], { cwd: root, timeout: 30_000 });
}

test("help is useful without starting a scan", async () => {
  const result = await run(["--help"]);
  assert.match(result.stdout, /inspector scan/);
  assert.match(result.stdout, /Exit codes/);
  // The help must name every exit code the compare path can return, including the refusal.
  assert.match(result.stdout, /4 comparison refused because the reports come from different rule generations/);
});

function runCapturingExit(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [cli, ...args], { cwd: root, timeout: 30_000 }, (error, stdout, stderr) => {
      resolve({ code: error ? error.signal ?? error.code ?? -1 : 0, stdout, stderr });
    });
  });
}

test("--version prints the package version without scanning", async () => {
  const result = await run(["--version"]);
  const pkg = JSON.parse(await fs.readFile(path.join(root, "package.json"), "utf8"));
  assert.equal(result.stdout.trim(), pkg.version);
  assert.match((await run(["--help"])).stdout, /inspector --version/);
});

test("a subcommand followed by --help prints usage instead of running", async () => {
  for (const command of ["dashboard", "scan"]) {
    const result = await runCapturingExit([command, "--help"]);
    assert.equal(result.code, 0, `${command} --help exited ${result.code}`);
    assert.match(result.stdout, /WebTimize Inspector — local-first website auditing/);
    assert.doesNotMatch(result.stdout, /Loopback only/, "dashboard server must not start");
    assert.equal(result.stderr, "");
  }
});

test("CLI dashboard command starts the relocated dashboard module", async (t) => {
  const child = spawn(process.execPath, [cli, "dashboard", "--port", "0"], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe"]
  });
  t.after(() => {
    child.kill();
  });
  let output = "";
  const url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("dashboard did not report a loopback URL")), 10_000);
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const match = output.match(/http:\/\/127\.0\.0\.1:\d+/);
      if (match) {
        clearTimeout(timer);
        resolve(match[0]);
      }
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`dashboard exited before reporting a URL: ${code}\n${output}`));
    });
  });
  const health = await fetch(`${url}/api/health`);
  assert.equal(health.status, 403);
  assert.match(health.headers.get("content-type"), /application\/json/);
});

test("CLI scans a local project and writes JSON and HTML without starting a browser for security-only scans", async () => {
  const json = path.join(temp, "report.json");
  const html = path.join(temp, "report.html");
  const result = await run([
    "scan", "--local-dir", path.join(root, "fixtures", "local-site"),
    "--categories", "security", "--json", json, "--html", html, "--quiet"
  ]);
  assert.equal(result.stdout, "");
  const report = JSON.parse(await fs.readFile(json, "utf8"));
  assert.equal(report.status, "complete");
  assert.equal(report.categories.performance.status, "not-selected");
  assert.ok(report.findings.some((finding) => finding.ruleId === "security.no-https"));
  assert.match(await fs.readFile(html, "utf8"), /WebTimize Inspector/);
});

test("CLI scan writes the requested screenshot and names it in the report", async () => {
  const json = path.join(temp, "screenshot-report.json");
  // A nested target also proves the capture creates its own directory.
  const png = path.join(temp, "evidence", "page.png");
  const result = await run([
    "scan", "--local-dir", path.join(root, "fixtures", "local-site"),
    "--categories", "performance", "--json", json, "--screenshot", png, "--quiet"
  ]);
  assert.equal(result.stdout, "");
  const report = JSON.parse(await fs.readFile(json, "utf8"));
  assert.equal(report.status, "complete");
  assert.equal(report.evidence.screenshot, png, "the report names the file the CLI was asked to write");
  const bytes = await fs.readFile(png);
  assert.equal(bytes.subarray(1, 4).toString("ascii"), "PNG");
  assert.ok(bytes.length > 1000, "the screenshot is a real capture, not an empty file");
});

test("CLI compare reports new and absent findings", async () => {
  const before = path.join(temp, "before.json");
  const after = path.join(temp, "after.json");
  await fs.writeFile(before, JSON.stringify({ scanId: "a", target: {}, findings: [{ id: "one", ruleId: "a.one", title: "One", severity: "low", category: "x" }], categories: {} }));
  await fs.writeFile(after, JSON.stringify({ scanId: "b", target: {}, findings: [], categories: {} }));
  const result = await run(["compare", before, after]);
  assert.match(result.stdout, /New: 0/);
  assert.match(result.stdout, /Absent: 1/);
});

// Reports here are hand-built: compare only reads finding fingerprints, categories and scan scope,
// so a fixture pair pins the exit code without starting a browser.
async function writePair(name, before, after) {
  const files = [path.join(temp, `${name}-before.json`), path.join(temp, `${name}-after.json`)];
  await Promise.all([
    fs.writeFile(files[0], JSON.stringify(before)),
    fs.writeFile(files[1], JSON.stringify(after))
  ]);
  return files;
}

const finding = (id) => ({ id, ruleId: `rules.${id}`, title: id, severity: "low", category: "x" });

test("CLI compare exits 3 when --fail-on added sees a new finding in a comparable pair", async () => {
  const files = await writePair("gate-added",
    { scanId: "a", target: {}, findings: [finding("one")], categories: {} },
    { scanId: "b", target: {}, findings: [finding("one"), finding("two")], categories: {} });
  const result = await runCapturingExit(["compare", ...files, "--fail-on", "added"]);
  assert.equal(result.code, 3, result.stdout || result.stderr);
  assert.match(result.stdout, /New: 1/);
});

test("CLI compare stays at 0 for an unchanged pair under --fail-on added", async () => {
  const files = await writePair("gate-clean",
    { scanId: "a", target: {}, findings: [finding("one")], categories: {} },
    { scanId: "b", target: {}, findings: [finding("one")], categories: {} });
  const result = await runCapturingExit(["compare", ...files, "--fail-on", "added"]);
  assert.equal(result.code, 0, result.stdout || result.stderr);
  assert.match(result.stdout, /New: 0/);
});

test("CLI compare does not treat an incomparable scope pair as a regression", async () => {
  // A site crawl against a single-page scan cannot classify findings either way; the gate must
  // not convert that scope mismatch into a failure a pipeline would act on.
  const files = await writePair("gate-incomparable",
    { scanId: "a", target: {}, findings: [finding("one")], categories: {} },
    { scanId: "b", target: {}, findings: [finding("one"), finding("two")], categories: {}, crawl: { pages: [] } });
  const result = await runCapturingExit(["compare", ...files, "--fail-on", "added"]);
  assert.equal(result.code, 0, result.stdout || result.stderr);
  assert.match(result.stdout, /Cannot compare/);
});

test("CLI compare refuses a pair from different rule generations with exit 4", async () => {
  const stamped = (scanId, generation, findings) => ({
    scanId, target: {}, findings, categories: {},
    tool: { name: "webtim-inspector", version: "0.1.0", ruleGeneration: generation }
  });
  const files = await writePair("generation-mismatch",
    stamped("a", 1, [finding("one")]),
    stamped("b", 2, [finding("one"), finding("two")]));
  const result = await runCapturingExit(["compare", ...files]);
  assert.equal(result.code, 4, result.stdout || result.stderr);
  assert.match(result.stdout, /different rule generations/);
  // A refusal must not also print a normal diff a pipeline could mistake for a clean result.
  assert.doesNotMatch(result.stdout, /New: 1/);
});

test("CLI compare still diffs a stamped pair from one rule generation", async () => {
  const stamped = (scanId, findings) => ({
    scanId, target: {}, findings, categories: {},
    tool: { name: "webtim-inspector", version: "0.1.0", ruleGeneration: 1 }
  });
  const files = await writePair("generation-same",
    stamped("a", [finding("one")]),
    stamped("b", [finding("one"), finding("two")]));
  const result = await runCapturingExit(["compare", ...files]);
  assert.equal(result.code, 0, result.stdout || result.stderr);
  assert.match(result.stdout, /New: 1/);
});

test("CLI compare without --fail-on keeps exiting 0 when findings were added", async () => {
  const files = await writePair("gate-default",
    { scanId: "a", target: {}, findings: [], categories: {} },
    { scanId: "b", target: {}, findings: [finding("two")], categories: {} });
  const result = await runCapturingExit(["compare", ...files]);
  assert.equal(result.code, 0, result.stdout || result.stderr);
  assert.match(result.stdout, /New: 1/);
});

test("CLI crawl writes a bounded site report", async () => {
  const json = path.join(temp, "crawl.json");
  const html = path.join(temp, "crawl.html");
  const result = await run([
    "crawl", "--local-dir", path.join(root, "fixtures", "local-site"),
    "--categories", "security", "--max-pages", "2", "--max-depth", "1",
    "--json", json, "--html", html, "--quiet"
  ]);
  assert.equal(result.stdout, "");
  const report = JSON.parse(await fs.readFile(json, "utf8"));
  assert.equal(report.target.scope, "site");
  assert.ok(report.crawl.pages.length >= 1);
  assert.match(await fs.readFile(html, "utf8"), /Site crawl/);
});

test("CLI crawl accepts --max-pages above 100 and rejects invalid or out-of-range crawl values", async () => {
  const json = path.join(temp, "crawl-large.json");
  const ok = await runCapturingExit([
    "crawl", "--local-dir", path.join(root, "fixtures", "local-site"),
    "--categories", "security", "--max-pages", "600", "--max-depth", "0",
    "--json", json, "--quiet"
  ]);
  assert.equal(ok.code, 0, ok.stderr || ok.stdout);
  const report = JSON.parse(await fs.readFile(json, "utf8"));
  assert.equal(report.configuration.maxPages, 600);
  assert.equal(report.crawl.coverage.maxPages, 600);
  for (const [flag, value, pattern] of [
    ["--max-pages", "abc", /--max-pages must be an integer between 1 and 1000, received "abc"/],
    ["--max-pages", "0", /--max-pages must be between 1 and 1000, received 0/],
    ["--max-pages", "1001", /--max-pages must be between 1 and 1000, received 1001/],
    ["--max-depth", "99", /--max-depth must be between 0 and 10, received 99/],
    ["--max-duration", "abc", /--max-duration must be an integer between 5000 and 900000, received "abc"/]
  ]) {
    const result = await runCapturingExit([
      "crawl", "--local-dir", path.join(root, "fixtures", "local-site"),
      "--categories", "security", flag, value, "--quiet"
    ]);
    assert.equal(result.code, 2, `${flag} ${value}: ${result.stderr || result.stdout}`);
    assert.match(result.stderr, pattern);
  }
});

test("CLI verify checks a real served manifest", async () => {
  const fsExtra = await import("node:fs");
  const crypto = await import("node:crypto");
  const css = fsExtra.readFileSync(path.join(root, "fixtures", "local-site", "styles.css"));
  const manifest = path.join(temp, "manifest.json");
  await fs.writeFile(manifest, JSON.stringify({
    schema_version: 1,
    assets: [{
      original: "styles.css",
      final: "styles.css",
      sha256: crypto.createHash("sha256").update(css).digest("hex"),
      type: "text/css"
    }]
  }));
  const result = await run(["verify", manifest, server.url, "--allow-private"]);
  assert.match(result.stdout, /1\/1 assets/);
  assert.match(result.stdout, /0 failure/);
});

test("CLI verify takes the committed Compressor manifest's raw paths to the served files", async () => {
  const fixtureRoot = path.join(root, "fixtures", "compressor-0.3.0");
  const fixtureServer = await createStaticServer(fixtureRoot);
  try {
    // A real producer artifact: final stays a raw filesystem path, space, percent sign, hash and
    // non-ASCII included. The URL spelling belongs to the request Inspector builds, so this has
    // to pass without editing the manifest.
    const result = await run([
      "verify", path.join(fixtureRoot, "manifest.json"), fixtureServer.url, "--allow-private"
    ]);
    assert.ok(result.stdout.includes("Verified 7/7 assets; 0 failure(s)."), result.stdout);
    assert.ok(!result.stdout.includes("FAIL"), result.stdout);
  } finally {
    fixtureServer.server.closeAllConnections();  // fetch keeps sockets alive; do not wait 4s
    await fixtureServer.close();
  }
});

test("CLI verify reports every entry of the committed unhashed AVIF export", async () => {
  const fixtureRoot = path.join(root, "fixtures", "compressor-0.3.0-avif-unhashed");
  const manifest = path.join(fixtureRoot, "manifest.json");
  const json = path.join(temp, "verify-avif.json");
  const fixtureServer = await createStaticServer(fixtureRoot);
  try {
    const result = await runCapturingExit([
      "verify", manifest, fixtureServer.url, "--allow-private", "--json", json
    ]);
    assert.equal(result.code, 0, result.stdout || result.stderr);
    assert.equal(result.stdout, "Verified 3/3 assets; 0 failure(s).\n");
    assert.doesNotMatch(result.stdout, /FAIL/);
    assert.equal(result.stderr, "");
    const report = JSON.parse(await fs.readFile(json, "utf8"));
    assert.deepEqual(report.summary, { total: 3, failures: 0 });
    // The kept fallback and the additive alternate share one stem: neither may be dropped from
    // the summary, and every entry's digest must have been compared and matched.
    assert.deepEqual(
      report.assets.map((asset) => asset.final),
      ["css/app.css", "img/photo.avif", "img/photo.png"]
    );
    for (const asset of report.assets) {
      assert.equal(asset.status, 200, asset.final);
      assert.equal(asset.hashMatch, true, asset.final);
      assert.equal(asset.typeMatch, true, asset.final);
    }
  } finally {
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("CLI verify exits non-zero and names the entry whose shipped bytes changed", async () => {
  const fixtureRoot = path.join(root, "fixtures", "compressor-0.3.0-avif-unhashed");
  const manifest = path.join(fixtureRoot, "manifest.json");
  // The mismatch is built in a temp copy outside the repo; the committed fixture is never edited.
  const deployed = path.join(temp, "avif-deployed");
  await fs.rm(deployed, { recursive: true, force: true });
  await fs.cp(fixtureRoot, deployed, { recursive: true });
  await fs.appendFile(path.join(deployed, "img/photo.avif"), Buffer.from([0]));
  const json = path.join(temp, "verify-avif-mismatch.json");
  const fixtureServer = await createStaticServer(deployed);
  try {
    const result = await runCapturingExit([
      "verify", manifest, fixtureServer.url, "--allow-private", "--json", json
    ]);
    assert.equal(result.code, 3, "a digest mismatch is a counted failure, not success");
    assert.match(result.stdout, /^Verified 2\/3 assets; 1 failure\(s\)\./);
    assert.match(result.stdout, /FAIL img\/photo\.avif: status 200, hashMatch=false/);
    assert.doesNotMatch(result.stdout, /FAIL (css\/app\.css|img\/photo\.png)/);
    const report = JSON.parse(await fs.readFile(json, "utf8"));
    assert.deepEqual(report.summary, { total: 3, failures: 1 });
    const byFinal = new Map(report.assets.map((asset) => [asset.final, asset]));
    assert.equal(byFinal.get("img/photo.avif").hashMatch, false);
    assert.notEqual(byFinal.get("img/photo.avif").hashExpected, byFinal.get("img/photo.avif").hashActual);
    // The other two entries still verify, so the failure cannot come from a blanket rejection.
    for (const name of ["css/app.css", "img/photo.png"]) {
      assert.equal(byFinal.get(name).hashMatch, true, name);
      assert.equal(byFinal.get(name).typeMatch, true, name);
    }
  } finally {
    fixtureServer.server.closeAllConnections();
    await fixtureServer.close();
  }
});

test("CLI verify refuses manifest entries that would select another origin or escape the root", async () => {
  const fsExtra = await import("node:fs");
  const crypto = await import("node:crypto");
  const css = fsExtra.readFileSync(path.join(root, "fixtures", "local-site", "styles.css"));
  const hash = crypto.createHash("sha256").update(css).digest("hex");
  let attackHits = 0;
  const attackServer = http.createServer((request, response) => {
    attackHits += 1;
    response.writeHead(200, { "content-type": "text/css" });
    response.end("body{color:red}");
  });
  await new Promise((resolve) => attackServer.listen(0, "127.0.0.1", resolve));
  const attack = `127.0.0.1:${attackServer.address().port}`;
  // The `..` and same-origin absolute entries resolve to the base fixture origin, so record what
  // the base server is actually asked for: only the one good asset may appear.
  const baseRequests = [];
  const recordBase = (request) => baseRequests.push(request.url);
  server.server.on("request", recordBase);
  try {
    const entry = (final, original = "evil.css") => ({ original, final, sha256: hash, type: "text/css" });
    const manifest = path.join(temp, "manifest-attack.json");
    await fs.writeFile(manifest, JSON.stringify({
      schema_version: 1,
      assets: [
        { original: "styles.css", final: "styles.css", sha256: hash, type: "text/css" },
        entry(`http://${attack}/steal.css`),
        entry(`//${attack}/protocol-relative.css`),
        entry("../../outside.css"),
        entry("..\\..\\outside.css"),
        entry("%2e%2e%2foutside.css"),
        entry("%2E%2E/outside.css"),
        entry(`${server.url}styles.css`)
      ]
    }));
    const result = await runCapturingExit(["verify", manifest, server.url, "--allow-private"]);
    assert.deepEqual(baseRequests, ["/styles.css"], "only the good relative entry may reach the base origin");
    assert.equal(attackHits, 0, "a manifest-supplied origin must never be requested");
    assert.equal(result.code, 3);
    assert.match(result.stdout, /Verified 1\/8 assets; 7 failure/);
  } finally {
    server.server.off("request", recordBase);
    await new Promise((resolve) => attackServer.close(resolve));
  }
});

test("CLI verify fails closed on a manifest it cannot trust", async () => {
  const future = path.join(temp, "manifest-future-version.json");
  await fs.writeFile(future, JSON.stringify({ schema_version: 2, assets: [] }));
  const versioned = await runCapturingExit(["verify", future, "http://127.0.0.1:1/", "--allow-private"]);
  assert.equal(versioned.code, 2, "an unsupported version is an error, not an empty success");
  assert.match(versioned.stderr, /unsupported manifest: expected schema_version 1 and an assets array/);
  assert.doesNotMatch(versioned.stdout, /Verified/);

  const broken = path.join(temp, "manifest-broken-json.json");
  await fs.writeFile(broken, '{ "schema_version": 1,');
  const invalid = await runCapturingExit(["verify", broken, "http://127.0.0.1:1/", "--allow-private"]);
  assert.equal(invalid.code, 2);
  assert.match(invalid.stderr, /unsupported manifest: not valid JSON/);

  const entries = path.join(temp, "manifest-null-entry.json");
  await fs.writeFile(entries, JSON.stringify({ schema_version: 1, assets: [null] }));
  const counted = await runCapturingExit(["verify", entries, "http://127.0.0.1:1/", "--allow-private"]);
  assert.equal(counted.code, 3, "a malformed entry is a counted failure");
  assert.match(counted.stdout, /Verified 0\/1 assets; 1 failure/);
  assert.match(counted.stdout, /FAIL null: invalid manifest entry: expected an object/);

  // A manifest naming a digest Inspector cannot compute is refused as untrusted input, not run
  // through per-asset verification and reported as a wall of digest failures.
  const algorithm = path.join(temp, "manifest-unsupported-algorithm.json");
  await fs.writeFile(algorithm, JSON.stringify({ schema_version: 1, hash_algorithm: "sha384", assets: [] }));
  const uncomputable = await runCapturingExit(["verify", algorithm, "http://127.0.0.1:1/", "--allow-private"]);
  assert.equal(uncomputable.code, 2, "an algorithm Inspector cannot compute is an error, not a verdict");
  assert.match(uncomputable.stderr, /unsupported manifest: hash_algorithm "sha384"/);
  assert.doesNotMatch(uncomputable.stdout, /Verified/);

  // The same refusal covers a name-hash width other than the exporter's 8.
  const length = path.join(temp, "manifest-unsupported-length.json");
  await fs.writeFile(length, JSON.stringify({ schema_version: 1, hash_length: 12, assets: [] }));
  const wrongLength = await runCapturingExit(["verify", length, "http://127.0.0.1:1/", "--allow-private"]);
  assert.equal(wrongLength.code, 2, "a hash_length verify cannot match is an error, not a verdict");
  assert.match(wrongLength.stderr, /unsupported manifest: hash_length 12/);
  assert.doesNotMatch(wrongLength.stdout, /Verified/);
});

test("invalid input exits 2 rather than inventing a report", async () => {
  await assert.rejects(
    () => run(["scan", "http://127.0.0.1:1/", "--quiet"]),
    (error) => error.code === 2
  );
  // A mistyped --port must fail instead of binding the default port and serving there.
  for (const bad of ["abc", "99999", "-1"]) {
    await assert.rejects(
      () => run(["dashboard", "--port", bad]),
      (error) => {
        assert.equal(error.code, 2, bad);
        assert.match(error.stderr, /--port must be a whole number between 0 and 65535/, bad);
        assert.doesNotMatch(error.stderr, /Loopback only/, bad);
        return true;
      }
    );
  }
});
