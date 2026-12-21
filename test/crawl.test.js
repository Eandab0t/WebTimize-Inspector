import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { createFixtureServer } from "../fixtures/site-server.js";
import { crawlOptions, crawlSite, MAX_CRAWL_PAGES, mostCommonFindings, normalizeCrawlUrl, parseSitemap } from "../src/crawl/crawl.js";
import { createStaticServer } from "../src/core/local-server.js";
import { RULE_GENERATION } from "../src/core/meta.js";
import { fetchRobots, parseRobots, robotsAllows } from "../src/crawl/robots.js";
import { UrlPolicy } from "../src/core/url-policy.js";
import { renderHtml } from "../src/report/report.js";

let fixture;
before(async () => { fixture = await createFixtureServer(); });
after(async () => { if (fixture) await fixture.close(); });

async function serve(routes) {
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    const route = routes[url.pathname];
    if (!route) {
      response.writeHead(404, { "content-type": "text/plain" });
      response.end("missing");
      return;
    }
    route(request, response, url);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}/`, close: () => new Promise((resolve) => server.close(resolve)) };
}

test("a request-cap cutoff is reported once, without a duplicate failed request", async () => {
  const png = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64"
  );
  const images = Array.from({ length: 15 }, (_, index) =>
    `<img src="/cap-${index + 1}.png" alt="pixel ${index + 1}" width="8" height="8">`).join("");
  const server = http.createServer((request, response) => {
    if (request.url.endsWith(".png")) {
      response.writeHead(200, { "content-type": "image/png", "content-length": png.length });
      response.end(png);
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>cap crawl</title>` +
      `<meta name="description" content="Fifteen images and one dead host against a ten request cap."></head>` +
      `<body><h1>cap</h1><img src="http://no-such-host.invalid/dead.png" alt="dead" width="8" height="8">` +
      `${images}</body></html>`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const report = await crawlSite({
      url: `http://127.0.0.1:${server.address().port}/`,
      allowPrivate: true,
      categories: ["reliability"],
      maxPages: 1,
      maxDepth: 0,
      maxRequests: 10,
      timeoutMs: 20_000
    });
    assert.equal(
      report.findings.filter((finding) => finding.ruleId === "reliability.request-limit").length,
      0,
      "a coverage limit must never become a site finding"
    );
    assert.ok(
      report.limitations.some((line) => /request limit/i.test(line) && /findings may be incomplete/i.test(line)),
      `the crawl report did not record the truncation: ${JSON.stringify(report.limitations)}`
    );
    const pageTruncated = report.crawl.pages
      .reduce((total, page) => total + (page.truncatedRequests || 0), 0);
    assert.ok(
      pageTruncated > 0,
      `the page that hit the cap must still carry its uninspected request count: ${JSON.stringify(report.crawl.pages)}`
    );
    assert.equal(
      report.status,
      "partial",
      "a crawl with a truncated page must not report a complete scan"
    );
    assert.equal(
      report.crawl.pages[0].state,
      "truncated",
      `a cap cut-off must be its own page state: ${JSON.stringify(report.crawl.pages.map((page) => page.state))}`
    );
    assert.equal(report.crawl.coverage.truncated, 1);
    assert.equal(
      report.crawl.coverage.audited,
      1,
      "a truncated page was still audited, so its findings must stay in the site totals"
    );
    const aborted = report.findings.filter((finding) =>
      finding.ruleId === "reliability.failed-request" &&
      /ERR_BLOCKED_BY_CLIENT/.test(String(finding.description)));
    assert.equal(
      aborted.length,
      0,
      `the cap's own abort was reported ${aborted.length} extra time(s): ${JSON.stringify(aborted.map((finding) => finding.evidence))}`
    );
    const network = report.findings.filter((finding) => finding.title === "A browser request could not be resolved");
    assert.equal(network.length, 1, "the genuine DNS failure must still be reported once");
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("robots parsing applies groups, wildcard patterns, specificity and malformed lines", () => {
  const parsed = parseRobots(`
    # comment
    User-agent: *
    Disallow: /private
    Allow: /private/public
    Disallow: /*.pdf$
    Sitemap: https://example.com/sitemap.xml
    Malformed line
  `);
  assert.equal(parsed.sitemaps[0], "https://example.com/sitemap.xml");
  assert.equal(robotsAllows(parsed, "http://example.com/private/file").allowed, false);
  assert.equal(robotsAllows(parsed, "http://example.com/private/public/file").allowed, true);
  assert.equal(robotsAllows(parsed, "http://example.com/file.pdf").allowed, false);
  assert.equal(robotsAllows(parsed, "http://example.com/file.pdf?download=1").allowed, true);
  assert.equal(robotsAllows(parsed, "http://example.com/public").allowed, true);
  const encoded = parseRobots("User-agent: *\nDisallow: /caf%C3%A9\nAllow: /caf\u00e9/public\n");
  assert.equal(robotsAllows(encoded, "http://example.com/caf%C3%A9/private").allowed, false);
  assert.equal(robotsAllows(encoded, "http://example.com/caf\u00e9/public").allowed, true);
  const exact = parseRobots("User-agent: *\nDisallow: /wildcard\n\nUser-agent: webtim-inspector\nDisallow: /blocked\n");
  assert.equal(robotsAllows(exact, "http://example.com/wildcard").allowed, true);
  assert.equal(robotsAllows(exact, "http://example.com/blocked").allowed, false);
});

test("sitemap parsing handles ordinary sitemaps, indexes, malformed XML and relative URLs", () => {
  assert.deepEqual(parseSitemap('<urlset><url><loc>https://example.com/a</loc></url></urlset>'), {
    index: false,
    locations: ["https://example.com/a"]
  });
  assert.deepEqual(parseSitemap('<sitemapindex><sitemap><loc>/one.xml</loc></sitemap></sitemapindex>'), {
    index: true,
    locations: ["/one.xml"]
  });
  assert.deepEqual(parseSitemap("not xml"), { index: false, locations: [] });
});

test("URL normalization keeps query identity while removing fragments and default ports", () => {
  assert.equal(normalizeCrawlUrl("HTTP://Example.COM:80/a/../b?x=1#frag"), "http://example.com/b?x=1");
  assert.equal(normalizeCrawlUrl("/docs/", "https://example.com/start/"), "https://example.com/docs/");
  assert.equal(normalizeCrawlUrl("https://example.com/a?x=1"), "https://example.com/a?x=1");
  assert.equal(normalizeCrawlUrl("https://example.com/a/"), "https://example.com/a/");
  assert.notEqual(normalizeCrawlUrl("https://example.com/a"), normalizeCrawlUrl("https://example.com/a/"));
  assert.equal(normalizeCrawlUrl("mailto:a@example.com", "https://example.com/"), null);
});

test("robots 4xx allows crawling, 5xx and network failures disallow it, and redirects are followed", async () => {
  let robotsStatus = 404;
  let redirect = false;
  const server = await serve({
    "/robots.txt": (request, response) => {
      if (redirect) {
        response.writeHead(302, { location: "/robots-real.txt" });
        response.end();
        return;
      }
      response.writeHead(robotsStatus, { "content-type": "text/plain" });
      response.end("User-agent: *\\nDisallow: /private\\n");
    },
    "/robots-real.txt": (request, response) => {
      response.writeHead(200, { "content-type": "text/plain" });
      response.end("User-agent: *\\nDisallow: /redirected\\n");
    }
  });
  try {
    const local = new UrlPolicy({ allowPrivate: true });
    assert.equal((await fetchRobots(server.url, local)).status, "unavailable");
    robotsStatus = 500;
    assert.equal((await fetchRobots(server.url, local)).status, "disallowed");
    robotsStatus = 200;
    redirect = true;
    const redirected = await fetchRobots(server.url, local);
    assert.equal(redirected.status, "parsed");
    assert.match(redirected.finalUrl, /robots-real/);
    const blocked = await fetchRobots("http://127.0.0.1:1/", local);
    assert.equal(blocked.status, "disallowed");
  } finally {
    await server.close();
  }
});

test("a bounded crawl discovers same-origin pages, respects robots, records failures and aggregates findings", async () => {
  const report = await crawlSite({
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["security"],
    maxPages: 10,
    maxDepth: 2,
    maxConcurrency: 2
  });
  assert.equal(report.target.scope, "site");
  assert.equal(report.tool.ruleGeneration, RULE_GENERATION);
  assert.equal(report.crawl.robots.status, "parsed");
  assert.equal(report.crawl.sitemap.status, "parsed");
  const states = new Map(report.crawl.pages.map((page) => [page.url, page.state]));
  assert.equal(states.get(`${fixture.url}crawl/`), "completed");
  assert.equal(states.get(`${fixture.url}crawl/child`), "completed");
  assert.equal(states.get(`${fixture.url}crawl/grandchild`), "completed");
  assert.equal(states.get(`${fixture.url}private/`), "robots-skipped");
  assert.equal(states.get(`${fixture.url}missing-page.html`), "failed");
  assert.ok([...states.keys()].some((url) => url.includes("?same=1")));
  assert.ok(![...states.keys()].some((url) => url.includes("example.com/external")));
  assert.equal(report.crawl.coverage.failed, 1);
  assert.equal(report.crawl.coverage.robotsSkipped, 1);
  const repeated = report.findings.find((finding) => finding.ruleId === "security.no-https");
  assert.ok(repeated);
  assert.ok(repeated.pageCount > 1);
  assert.ok(repeated.affectedPages.length > 1);
  assert.match(renderHtml(report), /Site crawl/);
  assert.match(renderHtml(report), /Affects \d+ page\(s\)/);
  assert.deepEqual(report.summary.mostCommon, mostCommonFindings(report.findings),
    "the report field must come from the tested aggregation helper");
  const sixCommon = Array.from({ length: 6 }, (_, index) => ({
    ruleId: `fixture-common-${index}`,
    title: `Fixture common ${index}`,
    severity: "low",
    pageCount: 6 - index
  }));
  const labelledHtml = renderHtml({ ...report, summary: { ...report.summary, mostCommon: sixCommon } });
  assert.match(labelledHtml, /Most common issues \(top five of up to ten\)/);
  const topFive = labelledHtml.match(/<details><summary>Most common issues[\s\S]*?<\/details>/)?.[0] || "";
  assert.equal((topFive.match(/<li>/g) || []).length, 5, "the HTML panel must show at most five entries");
  assert.equal(report.status, "partial");
});

test("a crawl keeps query-differing resources as separate site findings", async () => {
  const server = await createStaticServer(path.resolve("fixtures/local-assets"));
  const page = new URL("/failing.html", server.url).href;
  try {
    const report = await crawlSite({
      url: page,
      allowPrivate: true,
      categories: ["reliability"],
      maxPages: 1,
      maxDepth: 0
    });
    const errors = report.findings.filter((finding) => finding.ruleId === "reliability.http-error-response");
    const query = errors.filter((finding) => finding.element.startsWith("/failing-query.js"));
    assert.deepEqual(
      query.map((finding) => finding.element).sort(),
      ["/failing-query.js?v=1", "/failing-query.js?v=2"],
      "the query string keeps the two resources apart at site scope"
    );
    for (const finding of query) {
      // Each site finding accounts for the one page that requested it.
      assert.equal(finding.occurrences, 1);
      assert.equal(finding.pageCount, 1);
      assert.deepEqual(finding.affectedPages, [page]);
    }
    // The fixture requests /missing-a.js twice: one resource, one site finding.
    const repeated = errors.filter((finding) => finding.element === "/missing-a.js");
    assert.equal(repeated.length, 1, "a resource requested twice stays one site finding");
    assert.equal(repeated[0].occurrences, 1);
    assert.equal(repeated[0].pageCount, 1);
  } finally {
    server.server.closeAllConnections();
    await server.close();
  }
});

test("crawl options accept 500+ pages and reject invalid or out-of-range values", () => {
  assert.equal(MAX_CRAWL_PAGES, 1000);
  assert.equal(crawlOptions({}).maxPages, 25);
  assert.equal(crawlOptions({ maxPages: 600 }).maxPages, 600);
  assert.equal(crawlOptions({ maxPages: "600" }).maxPages, 600);
  assert.equal(crawlOptions({ maxPages: 1000 }).maxPages, 1000);
  assert.throws(() => crawlOptions({ maxPages: 1001 }), /--max-pages must be between 1 and 1000, received 1001/);
  assert.throws(() => crawlOptions({ maxPages: 0 }), /--max-pages must be between 1 and 1000, received 0/);
  assert.throws(() => crawlOptions({ maxPages: "abc" }), /--max-pages must be an integer between 1 and 1000, received "abc"/);
  assert.throws(() => crawlOptions({ maxDepth: 99 }), /--max-depth must be between 0 and 10, received 99/);
  assert.throws(() => crawlOptions({ maxConcurrency: 9 }), /--max-concurrency must be between 1 and 4, received 9/);
  assert.throws(() => crawlOptions({ maxDurationMs: 1 }), /--max-duration must be between 5000 and 900000, received 1/);
  assert.throws(() => crawlOptions({ pagePacingMs: -5 }), /--page-pacing must be between 0 and 5000, received -5/);
  assert.throws(() => crawlOptions({ maxTotalRequests: 0 }), /--total-requests must be between 1 and 100000, received 0/);
  assert.throws(() => crawlOptions({ maxTotalBytes: 0 }), /--total-bytes must be between 65536 and 524288000, received 0/);
});

test("crawl page and depth limits are explicit, deterministic and not reported as passes", async () => {
  const report = await crawlSite({
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["security"],
    maxPages: 1,
    maxDepth: 0
  });
  assert.equal(report.crawl.pages.length, 1);
  assert.ok(report.crawl.skipped.length > 0);
  assert.ok(report.crawl.skipped.every((entry) => entry.state === "limit-skipped"));
  assert.equal(report.crawl.coverage.audited, 1);
  const concurrent = await crawlSite({
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["security"],
    maxPages: 1,
    maxDepth: 2,
    maxConcurrency: 2
  });
  assert.equal(concurrent.crawl.pages.length, 1);
  assert.ok(concurrent.crawl.skipped.length > 0);
});

test("repeated fixture crawls expose the same ordered page coverage", async () => {
  const options = {
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["security"],
    maxPages: 3,
    maxDepth: 1
  };
  const first = await crawlSite(options);
  const second = await crawlSite(options);
  assert.deepEqual(first.crawl.pages.map((page) => page.url), second.crawl.pages.map((page) => page.url));
  assert.deepEqual(first.crawl.skipped.map((page) => page.url), second.crawl.skipped.map((page) => page.url));
});

test("a cancelled crawl returns a partial report instead of claiming completion", async () => {
  const controller = new AbortController();
  controller.abort();
  const report = await crawlSite({
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["security"],
    maxPages: 3,
    signal: controller.signal
  });
  assert.equal(report.status, "partial");
  assert.equal(report.crawl.cancelled, true);
  assert.equal(report.crawl.coverage.audited, 0);
  assert.ok(report.crawl.pages.length === 0 || report.crawl.pages.some((page) => page.state === "cancelled"));
  assert.ok(report.crawl.skipped.some((entry) => entry.state === "cancelled"));
});

test("a timed-out page is explicit and does not abort the rest of the crawl", async () => {
  const server = await serve({
    "/robots.txt": (request, response) => {
      response.writeHead(404, { "content-type": "text/plain" });
      response.end("missing");
    },
    "/": (request, response) => {
      setTimeout(() => {
        if (!response.writableEnded) response.end("<html><body>slow</body></html>");
      }, 1_500);
    }
  });
  try {
    const report = await crawlSite({
      url: server.url,
      allowPrivate: true,
      categories: ["security"],
      maxPages: 1,
      timeoutMs: 1_000
    });
    assert.equal(report.crawl.pages[0].state, "timed-out");
    assert.equal(report.crawl.coverage.timedOut, 1);
    assert.equal(report.status, "partial");
  } finally {
    await server.close();
  }
});

test("sitemap indexes are bounded, same-origin candidates and size limits are enforced", async () => {
  const server = await serve({
    "/": (request, response) => {
      response.writeHead(200, { "content-type": "text/html" });
      response.end('<html><head><title>Home</title></head><body><h1>Home</h1></body></html>');
    },
    "/robots.txt": (request, response) => {
      response.writeHead(200, { "content-type": "text/plain" });
      response.end("User-agent: *\\nAllow: /\\nSitemap: /sitemap.xml\\n");
    },
    "/sitemap.xml": (request, response) => {
      response.writeHead(200, { "content-type": "application/xml" });
      response.end(`<sitemapindex><sitemap><loc>/one.xml</loc></sitemap><sitemap><loc>/two.xml</loc></sitemap></sitemapindex>`);
    },
    "/one.xml": (request, response) => {
      response.writeHead(200, { "content-type": "application/xml" });
      response.end(`<urlset><url><loc>/a</loc></url><url><loc>/b</loc></url><url><loc>https://example.com/external</loc></url></urlset>`);
    },
    "/two.xml": (request, response) => {
      response.writeHead(200, { "content-type": "application/xml" });
      response.end(`<urlset><url><loc>/c</loc></url></urlset>`);
    },
    "/a": (request, response) => {
      response.writeHead(200, { "content-type": "text/html" });
      response.end("<html><body><h1>A</h1></body></html>");
    }
  });
  try {
    const report = await crawlSite({
      url: server.url,
      allowPrivate: true,
      categories: ["security"],
      maxPages: 5,
      maxSitemapFiles: 5,
      maxSitemapUrls: 2
    });
    assert.equal(report.crawl.sitemap.status, "parsed");
    assert.equal(report.crawl.sitemap.urls.length, 2);
    assert.equal(report.crawl.sitemap.truncated, true);
    assert.ok(report.crawl.pages.every((page) => page.url.startsWith(server.url)));
  } finally {
    await server.close();
  }
});

test("site categories retain page-level checks and skips", async () => {
  const report = await crawlSite({
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["seo"],
    maxPages: 2,
    maxDepth: 1,
    maxLinks: 1
  });
  const pages = report.crawl.pages.filter((page) => page.state === "completed");
  assert.equal(pages.length, 2, "both fixture pages must be audited");
  for (const page of pages) {
    const pageCheck = page.categories.seo.checks.find((entry) => entry.id === "seo.internal-links");
    const pageSkip = page.categories.seo.skipped.find((entry) => entry.check === "internal-link-check");
    assert.ok(pageCheck, "each page must record its internal-link check");
    assert.ok(pageSkip, "each page must record the link-check limit");
    const siteCheck = report.categories.seo.checks.find((entry) =>
      entry.id === "seo.internal-links" && entry.page === page.url);
    assert.ok(siteCheck, "the site category must carry the page check with its page");
    assert.equal(siteCheck.value, pageCheck.value);
    const siteSkip = report.categories.seo.skipped.find((entry) =>
      entry.check === "internal-link-check" && entry.page === page.url);
    assert.ok(siteSkip, "the site category must carry the page skip with its page");
    assert.equal(siteSkip.reason, pageSkip.reason);
  }
  const checkedPages = new Set(report.categories.seo.checks
    .filter((entry) => entry.id === "seo.internal-links")
    .map((entry) => entry.page));
  assert.equal(checkedPages.size, pages.length, "the site category must aggregate every page");
  const summaryChecks = report.summary.categories.seo.checks
    .filter((entry) => entry.id === "seo.internal-links");
  assert.equal(summaryChecks.length, pages.length, "summary.categories must keep every page check");
  assert.deepEqual(
    summaryChecks.map((entry) => entry.page).sort(),
    pages.map((page) => page.url).sort(),
    "summary.categories must tag each check with its page"
  );
  const summarySkips = report.summary.categories.seo.skipped
    .filter((entry) => entry.check === "internal-link-check");
  assert.equal(summarySkips.length, pages.length, "summary.categories must keep every page skip");
  assert.ok(summarySkips.every((entry) => typeof entry.page === "string"));
});

test("site mostCommon has one entry per rule and unions affected pages", async () => {
  const page = (body) => (request, response) => {
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<!doctype html><html lang="en"><head><title>Error fixture</title></head><body><h1>Error fixture</h1>${body}</body></html>`);
  };
  const server = await serve({
    "/": page('<a href="/one">One</a><a href="/two">Two</a>'),
    "/one": page('<script src="/a.js"></script>'),
    "/two": page('<script src="/b.js"></script>'),
    "/a.js": (request, response) => {
      response.writeHead(404, { "content-type": "text/plain" });
      response.end("missing");
    },
    "/b.js": (request, response) => {
      response.writeHead(404, { "content-type": "text/plain" });
      response.end("missing");
    },
    "/favicon.ico": (request, response) => {
      response.writeHead(200, { "content-type": "image/x-icon" });
      response.end("");
    }
  });
  try {
    const report = await crawlSite({
      url: server.url,
      allowPrivate: true,
      categories: ["reliability"],
      maxPages: 3,
      maxDepth: 1
    });
    const common = report.summary.mostCommon.filter((entry) => entry.ruleId === "reliability.http-error-response");
    assert.equal(common.length, 1, "the same rule must not appear twice in mostCommon");
    assert.equal(common[0].pageCount, 2, "affected pages must be unioned, not summed");
    const ruleIds = report.summary.mostCommon.map((entry) => entry.ruleId);
    assert.equal(new Set(ruleIds).size, ruleIds.length, "mostCommon must contain unique rule ids");
    assert.deepEqual(report.summary.mostCommon, mostCommonFindings(report.findings),
      "summary.mostCommon must come from the tested aggregation helper");
  } finally {
    await server.close();
  }
});

test("site mostCommon caps at ten and orders by pages then severity", () => {
  const pages = (rule, count) => Array.from({ length: count }, (_, index) => `https://example.test/${rule}/${index}`);
  const finding = (ruleId, title, severity, count) => ({
    ruleId,
    title,
    severity,
    affectedPages: pages(ruleId, count)
  });
  // Twelve distinct rules: the last two must be cut by the cap. Input order is deliberately
  // scrambled, and the three five-page rules are inserted worst-severity-last so a stable sort
  // with no severity tie-break produces the wrong order.
  const findings = [
    finding("rule-3", "Rule three", "low", 10),
    finding("rule-9", "Rule nine", "informational", 5),
    finding("rule-1", "Rule one", "informational", 12),
    finding("rule-11", "Rule eleven", "critical", 3),
    finding("rule-5", "Rule five", "medium", 8),
    finding("rule-10", "Rule ten first", "medium", 4),
    finding("rule-2", "Rule two", "high", 11),
    finding("rule-7", "Rule seven", "informational", 6),
    finding("rule-12", "Rule twelve", "critical", 2),
    finding("rule-4", "Rule four", "critical", 9),
    finding("rule-8", "Rule eight", "critical", 5),
    finding("rule-6", "Rule six", "medium", 7),
    { ...finding("rule-10", "Rule ten later", "critical", 1), affectedPages: pages("rule-10-extra", 1) }
  ];
  const common = mostCommonFindings(findings);
  assert.equal(common.length, 10, "the list must be capped at ten entries");
  assert.equal(new Set(common.map((entry) => entry.ruleId)).size, 10, "the cap must not duplicate a rule");
  assert.deepEqual(
    common.map((entry) => entry.ruleId),
    ["rule-1", "rule-2", "rule-3", "rule-4", "rule-5", "rule-6", "rule-7", "rule-8", "rule-10", "rule-9"],
    "page count must outrank insertion order, then severity must break the five-page tie"
  );
  assert.ok(!common.some((entry) => entry.ruleId === "rule-11" || entry.ruleId === "rule-12"),
    "the two lowest-page-count rules must be cut");
  const duplicate = common.find((entry) => entry.ruleId === "rule-10");
  assert.equal(duplicate.pageCount, 5, "duplicate rule pages must be unioned before the cap");
  assert.equal(duplicate.title, "Rule ten first", "the first aggregate supplies the title");
  assert.equal(duplicate.severity, "medium", "the first aggregate supplies the severity");
});

test("a browser-backed crawl audits multiple pages through the validating proxy", async () => {
  const report = await crawlSite({
    url: `${fixture.url}crawl/`,
    allowPrivate: true,
    categories: ["accessibility"],
    maxPages: 2,
    maxDepth: 1
  });
  assert.equal(report.status, "complete");
  assert.equal(report.crawl.coverage.audited, 2);
  assert.ok(report.crawl.pages.every((page) => page.categories.accessibility.status === "ok"));
  assert.ok(report.crawl.pages.every((page) => /^\d+\.\d+/.test(page.environment.browser.version)));
  const boundary = report.crawl.pages[0].environment.networkBoundary;
  assert.equal(boundary.mode, "validating-proxy");
  assert.ok(boundary.httpRequests + boundary.connections > 0);
});
