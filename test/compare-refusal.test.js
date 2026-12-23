import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { after, before, test } from "node:test";
import { accessibilityAudit } from "../src/audits/accessibility.js";
import { compareReports, renderComparisonHtml } from "../src/report/report.js";

const root = path.resolve(".");
const cli = path.join(root, "bin", "inspector.js");
let temp;
before(async () => {
  temp = await fs.mkdtemp(path.join(os.tmpdir(), "webtim-inspector-compare-"));
});
after(async () => {
  if (temp) await fs.rm(temp, { recursive: true, force: true });
});

function runCapturingExit(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [cli, ...args], { cwd: root, timeout: 30_000 }, (error, stdout, stderr) => {
      resolve({ code: error ? error.signal ?? error.code ?? -1 : 0, stdout, stderr });
    });
  });
}

const finding = (id) => ({ id, ruleId: `rules.${id}`, title: id, severity: "low", category: "x" });

test("a crawl report and a single-page report are incomparable, not resolved", () => {
  const crawlFinding = {
    id: "docs-csp", title: "CSP", severity: "medium", ruleId: "security.missing-csp", category: "security",
    affectedPages: ["https://example.com/docs/"]
  };
  const crawl = {
    scanId: "crawl", target: { requestedUrl: "https://example.com/" },
    findings: [crawlFinding],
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
  assert.deepEqual(comparison.persistent, []);
  assert.match(comparison.reason, /different scopes/);
  assert.equal(comparison.caveat, comparison.reason);

  // A scope refusal is rendered as a refusal only: no zeroed or partial diff sections that a
  // reader could mistake for a clean before/after result.
  const html = renderComparisonHtml(comparison);
  assert.match(html, /Comparison refused/);
  assert.doesNotMatch(html, /New findings|Absent from the second report|Still present/);

  // The reverse pair would otherwise call every wider-crawl finding new.
  const reverse = compareReports(scan, crawl);
  assert.equal(reverse.incomparable, true);
  assert.deepEqual(reverse.added, []);
  assert.deepEqual(reverse.resolved, []);
  assert.deepEqual(reverse.persistent, []);
});

test("CLI compare prints only the refusal for a mixed-scope pair", async () => {
  const before = path.join(temp, "mixed-before.json");
  const afterFile = path.join(temp, "mixed-after.json");
  await fs.writeFile(before, JSON.stringify({
    scanId: "a", target: {}, findings: [finding("one")], categories: {}, crawl: { pages: [] }
  }));
  await fs.writeFile(afterFile, JSON.stringify({
    scanId: "b", target: {}, findings: [finding("one"), finding("two")], categories: {}
  }));
  const result = await runCapturingExit(["compare", before, afterFile, "--fail-on", "added"]);
  assert.equal(result.code, 0, result.stdout || result.stderr);
  assert.match(result.stdout, /Cannot compare/);
  // Only the refusal is printed: zero counts or the shared finding are not a diff.
  assert.doesNotMatch(result.stdout, /New:|Absent:|Persistent:/);
});

test("CLI compare writes a refusal-only HTML report for a mixed-scope pair", async () => {
  const html = path.join(temp, "mixed-compare.html");
  const before = path.join(temp, "mixed-html-before.json");
  const afterFile = path.join(temp, "mixed-html-after.json");
  await fs.writeFile(before, JSON.stringify({
    scanId: "a", target: {}, findings: [finding("one")], categories: {}, crawl: { pages: [] }
  }));
  await fs.writeFile(afterFile, JSON.stringify({
    scanId: "b", target: {}, findings: [finding("one"), finding("two")], categories: {}
  }));
  const result = await runCapturingExit(["compare", before, afterFile, "--html", html]);
  assert.equal(result.code, 0, result.stdout || result.stderr);
  const document = await fs.readFile(html, "utf8");
  assert.match(document, /Comparison refused/);
  assert.doesNotMatch(document, /New findings|Absent from the second report|Still present/);
});

test("accessibility description names the mapped severity instead of contradicting the pill", () => {
  const browser = {
    runs: [{
      axe: {
        available: true,
        violations: [{
          id: "button-name",
          help: "Buttons must have discernible text",
          description: "Ensure buttons have discernible text",
          impact: "critical",
          nodeCount: 1,
          nodes: [{ target: ["button"], html: "<button></button>", failureSummary: "Fix any of the following" }],
          tags: ["wcag2a", "wcag412"],
          helpUrl: "https://dequeuniversity.com/rules/axe/4.14/button-name"
        }],
        incomplete: []
      }
    }]
  };
  const { findings } = accessibilityAudit({ browser, url: "https://example.com" });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "high");
  assert.match(findings[0].description, /Axe impact: critical \(reported as high in this report\)/);
});
