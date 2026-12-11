import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { runScan } from "../core/scanner.js";
import { crawlSite } from "../crawl/crawl.js";
import { renderHtml, compareReports } from "../report/report.js";
import { createStaticServer } from "../core/local-server.js";

const ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const PUBLIC = path.join(ROOT, "public");
const EVIDENCE = path.join(ROOT, "__development", "experiments", "dashboard-evidence");
const TOKEN = randomUUID().replaceAll("-", "");
const HTML = (await fs.readFile(path.join(PUBLIC, "index.html"), "utf8")).replaceAll("__TOKEN__", TOKEN);
const CSS = await fs.readFile(path.join(PUBLIC, "style.css"), "utf8");
const APP = await fs.readFile(path.join(PUBLIC, "app.js"), "utf8");
const LOGO = await fs.readFile(path.join(PUBLIC, "webtimize-logo.png"));
// Three small text files make up the whole page. Compressing them once at startup keeps the
// request path free of work and cuts the bytes a cold load has to transfer.
const ASSETS = new Map([
  ["/", { body: HTML, type: "text/html; charset=utf-8" }],
  ["/style.css", { body: CSS, type: "text/css; charset=utf-8" }],
  ["/app.js", { body: APP, type: "text/javascript; charset=utf-8" }]
]);
for (const asset of ASSETS.values()) asset.gzip = zlib.gzipSync(Buffer.from(asset.body, "utf8"), { level: 9 });
const jobs = new Map();
// Reports live in this process only. Exported so a test can seed one from another rule generation;
// no HTTP route accepts a report from a caller.
export const reports = new Map();
let activeJob = null;

function securityHeaders(response, contentType) {
  response.setHeader("content-type", contentType);
  response.setHeader("cache-control", "no-store");
  response.setHeader("x-content-type-options", "nosniff");
  response.setHeader("referrer-policy", "no-referrer");
  response.setHeader("content-security-policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'");
}

// The dashboard assets are static per process, so they can answer with a gzip body when the
// client offers it. Identity stays the default for anything that does not advertise gzip.
function sendAsset(request, response, asset) {
  securityHeaders(response, asset.type);
  response.setHeader("vary", "accept-encoding");
  if (/\bgzip\b/i.test(String(request.headers["accept-encoding"] || ""))) {
    response.setHeader("content-encoding", "gzip");
    response.writeHead(200);
    response.end(asset.gzip);
    return;
  }
  response.writeHead(200);
  response.end(asset.body);
}

function sendJson(response, status, value) {
  securityHeaders(response, "application/json; charset=utf-8");
  response.writeHead(status);
  response.end(JSON.stringify(value));
}

// The standalone HTML report is one document with its own inline <style> block and no external
// requests. The dashboard policy's `style-src 'self'` strips that stylesheet, so the report route
// gets a policy that permits the inline styles and allows nothing else on the page.
const REPORT_POLICY =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function sendText(response, status, value, contentType = "text/plain; charset=utf-8", headers = {}) {
  securityHeaders(response, contentType);
  for (const [name, headerValue] of Object.entries(headers)) response.setHeader(name, headerValue);
  response.writeHead(status);
  response.end(value);
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
let boundPort = null;

// A rebound page sends its own hostname as Host, so Host cannot be part of the
// trust anchor. Only a loopback literal on the real listening port may reach
// any route, which also keeps the token-bearing page off the wire.
function loopbackHost(request) {
  const host = request.headers.host;
  if (!host) return false;
  const match = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(host);
  if (!match || !LOOPBACK_HOSTS.has(match[1].toLowerCase())) return false;
  if (match[2] === String(boundPort)) return true;
  return match[2] === undefined && boundPort === 80;
}

function sameOrigin(request) {
  const origin = request.headers.origin;
  const host = request.headers.host;
  return Boolean(origin && host && origin === `http://${host}`);
}

function authorized(request) {
  if (request.headers["x-inspector-token"] !== TOKEN) return false;
  // Browsers omit Origin on same-origin GET requests. Mutations must still be
  // explicitly same-origin; read-only API responses are not CORS-readable by
  // other origins and still require the per-process token.
  return request.method === "GET" || sameOrigin(request);
}

async function readJson(request) {
  let bytes = 0;
  const chunks = [];
  for await (const chunk of request) {
    bytes += chunk.length;
    if (bytes > 64 * 1024) throw new Error("request body is too large");
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error("request body must be valid JSON");
  }
}

async function executeJob(job, payload, onDone) {
  let fixture = null;
  try {
    let url = payload.url;
    if (payload.localDir) {
      const directory = path.resolve(payload.localDir);
      const stat = await fs.stat(directory);
      if (!stat.isDirectory()) throw new Error("localDir is not a directory");
      fixture = await createStaticServer(directory);
      url = fixture.url;
    }
    job.progress = 10;
    job.message = "Validating target";
    const common = {
      url,
      categories: payload.categories,
      viewport: payload.viewport,
      runs: payload.runs,
      maxLinks: payload.maxLinks,
      allowPrivate: Boolean(payload.localDir),
      signal: job.controller.signal,
      onProgress: (event) => {
        const phases = { validation: 12, http: 24, browser: 46, sitemap: 35 };
        if (event.phase === "crawl") {
          const maxPages = Math.max(1, Number(payload.maxPages) || 25);
          job.progress = Math.max(job.progress, Math.min(90, 10 + Math.round(((event.audited || 0) / maxPages) * 80)));
          job.coverage = {
            discovered: event.discovered || 0,
            audited: event.audited || 0,
            attempted: event.attempted || 0,
            skipped: event.skipped || 0,
            failed: event.failed || 0
          };
        } else {
          job.progress = Math.max(job.progress, phases[event.phase] || job.progress);
        }
        job.message = event.message || `${event.phase}${event.run ? ` (run ${event.run}/${event.total})` : ""}`;
      }
    };
    const report = payload.crawl ? await crawlSite({
      ...common,
      maxPages: payload.maxPages,
      maxDepth: payload.maxDepth,
      maxConcurrency: payload.maxConcurrency,
      maxDurationMs: payload.maxDurationMs,
      maxTotalRequests: payload.maxTotalRequests,
      maxTotalBytes: payload.maxTotalBytes
    }) : await runScan({ ...common, screenshotPath: path.join(EVIDENCE, `${job.id}.png`) });
    job.progress = 95;
    job.message = "Finalizing report";
    reports.set(report.scanId, report);
    job.status = job.controller.signal.aborted ? "cancelled" : "done";
    job.progress = 100;
    // The request cap can leave a report `partial`: the job finished, but calling that complete
    // would overstate coverage next to the partial result badge.
    job.message = job.status === "cancelled" ? "Scan cancelled; partial report saved"
      : report.status === "partial" ? "Scan finished with partial coverage"
        : "Scan complete";
    job.reportId = report.scanId;
    onDone(report);
  } catch (error) {
    job.status = job.controller.signal.aborted ? "cancelled" : "error";
    job.error = error.message;
    job.message = job.controller.signal.aborted ? "Scan cancelled" : error.message;
  } finally {
    if (fixture) await fixture.close().catch(() => {});
  }
}

function jobView(job) {
  return {
    id: job.id, status: job.status, progress: job.progress, message: job.message,
    error: job.error || null, reportId: job.reportId || null, startedAt: job.startedAt,
    kind: job.kind || "scan", coverage: job.coverage || null
  };
}

function reportView(report) {
  return {
    scanId: report.scanId,
    startedAt: report.startedAt,
    status: report.status,
    url: report.target?.requestedUrl || report.target?.finalUrl || null,
    target: report.target,
    total: report.findings?.length || 0,
    summary: report.summary
  };
}

function history() {
  return [...reports.values()].sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt))).map(reportView);
}

export async function startDashboard({ port = 4173 } = {}) {
  await fs.mkdir(EVIDENCE, { recursive: true }).catch(() => {});
  const server = http.createServer(async (request, response) => {
    const requestUrl = new URL(request.url, "http://127.0.0.1");
    const pathname = requestUrl.pathname;
    try {
      if (!loopbackHost(request)) {
        sendJson(response, 403, { error: "loopback host required" });
        return;
      }
      const asset = request.method === "GET" ? ASSETS.get(pathname) : null;
      if (asset) {
        sendAsset(request, response, asset);
        return;
      }
      if (request.method === "GET" && pathname === "/webtimize-logo.png") {
        securityHeaders(response, "image/png");
        response.writeHead(200);
        response.end(LOGO);
        return;
      }
      if (request.method === "GET" && pathname === "/favicon.ico") {
        response.writeHead(204);
        response.end();
        return;
      }
      if (pathname.startsWith("/api/") && !authorized(request)) {
        sendJson(response, 403, { error: "same-origin authenticated request required" });
        return;
      }
      if (request.method === "GET" && pathname === "/api/health") {
        sendJson(response, 200, { ok: true, activeJob: activeJob?.id || null });
        return;
      }
      if (request.method === "GET" && pathname === "/api/scans") {
        sendJson(response, 200, { scans: history() });
        return;
      }
      if (request.method === "GET" && pathname.startsWith("/api/scans/")) {
        const id = decodeURIComponent(pathname.slice("/api/scans/".length));
        const job = jobs.get(id);
        if (!job) {
          sendJson(response, 404, { error: "scan not found" });
          return;
        }
        sendJson(response, 200, { job: jobView(job), report: job.reportId ? reports.get(job.reportId) : null });
        return;
      }
      if (request.method === "POST" && pathname === "/api/scan") {
        if (activeJob) {
          sendJson(response, 429, { error: "another scan is running; wait for it to finish" });
          return;
        }
        // Reserve the single slot before awaiting the body. Reading it yields, so assigning the slot
        // afterwards let two simultaneous requests both see an empty one and both start a scan. The
        // reservation is a bare marker rather than the job, so `/api/health` keeps reporting no
        // active id until a job exists, and every path that does not start a job clears it again.
        activeJob = { id: null };
        let payload;
        try {
          payload = await readJson(request);
          if (!payload.url && !payload.localDir) throw new Error("url or localDir is required");
          if (payload.url && payload.localDir) throw new Error("use either url or localDir");
        } catch (error) {
          activeJob = null;
          throw error;
        }
        const job = {
          id: randomUUID(), status: "running", progress: 5, message: "Queued",
          error: null, reportId: null, startedAt: new Date().toISOString(),
          kind: payload.crawl ? "crawl" : "scan", controller: new AbortController()
        };
        jobs.set(job.id, job);
        activeJob = job;
        const done = () => { activeJob = null; };
        executeJob(job, payload, done).finally(done);
        sendJson(response, 202, { id: job.id, job: jobView(job) });
        return;
      }
      if (request.method === "POST" && pathname.startsWith("/api/scans/") && pathname.endsWith("/cancel")) {
        const id = decodeURIComponent(pathname.slice("/api/scans/".length, -7));
        const job = jobs.get(id);
        if (!job) {
          sendJson(response, 404, { error: "scan not found" });
          return;
        }
        if (job.status === "running") {
          job.message = "Cancelling…";
          job.controller.abort();
        }
        sendJson(response, 202, { job: jobView(job) });
        return;
      }
      if (request.method === "GET" && pathname.startsWith("/api/report/")) {
        const rest = decodeURIComponent(pathname.slice("/api/report/".length));
        const html = rest.endsWith(".html");
        const id = html ? rest.slice(0, -5) : rest;
        const report = reports.get(id);
        if (!report) {
          sendJson(response, 404, { error: "report not found" });
          return;
        }
        if (html) {
          sendText(response, 200, renderHtml(report), "text/html; charset=utf-8",
            { "content-security-policy": REPORT_POLICY });
        } else {
          response.setHeader("content-disposition", `attachment; filename="webtim-inspector-${id}.json"`);
          sendJson(response, 200, report);
        }
        return;
      }
      if (request.method === "GET" && pathname === "/api/compare") {
        const before = reports.get(requestUrl.searchParams.get("before") || "");
        const after = reports.get(requestUrl.searchParams.get("after") || "");
        if (!before || !after) {
          sendJson(response, 404, { error: "both reports must exist" });
          return;
        }
        sendJson(response, 200, compareReports(before, after));
        return;
      }
      if (request.method === "GET" && pathname.startsWith("/api/evidence/")) {
        const file = decodeURIComponent(pathname.slice("/api/evidence/".length));
        if (!/^[a-f0-9-]+\.png$/i.test(file)) {
          sendJson(response, 400, { error: "invalid evidence path" });
          return;
        }
        const target = path.join(EVIDENCE, file);
        try {
          const body = await fs.readFile(target);
          securityHeaders(response, "image/png");
          response.writeHead(200);
          response.end(body);
        } catch {
          sendJson(response, 404, { error: "evidence not found" });
        }
        return;
      }
      sendJson(response, 404, { error: "not found" });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      const address = server.address();
      boundPort = address.port;
      console.log(`WebTimize Inspector dashboard: http://127.0.0.1:${address.port}`);
      console.log("Loopback only. Press Ctrl+C to stop.");
      resolve({ server, url: `http://127.0.0.1:${address.port}`, port: address.port, token: TOKEN });
    });
  });
}
