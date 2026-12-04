import assert from "node:assert/strict";
import dns from "node:dns";
import { EventEmitter } from "node:events";
import http from "node:http";
import { gzipSync } from "node:zlib";
import { after, before, test } from "node:test";
import { createFixtureServer } from "../fixtures/site-server.js";
import {
  captureTlsWhenReady,
  isBlockedAddress,
  isMetadataAddress,
  requestSafe,
  UrlPolicy
} from "../src/core/url-policy.js";
import * as httpAudit from "../src/core/http-audit.js";
import { fetchRobots } from "../src/crawl/robots.js";
import * as crawl from "../src/crawl/crawl.js";
import { seoAudit } from "../src/audits/seo.js";

let fixture;
before(async () => { fixture = await createFixtureServer(); });
after(async () => { if (fixture) await fixture.close(); });

// `dns.lookup` is the one seam both DNS passes go through, and Node exposes it as a writable
// property, so a test can answer with a public or a private address without any network access.
// Answers are returned in order and the last one repeats.
function stubDns(...answers) {
  const real = dns.lookup;
  let calls = 0;
  dns.lookup = (hostname, options, callback) => {
    const answer = answers[Math.min(calls, answers.length - 1)];
    calls += 1;
    callback(null, answer.map((address) => ({ address, family: address.includes(":") ? 6 : 4 })));
  };
  return { restore: () => { dns.lookup = real; }, calls: () => calls };
}

test("private, loopback, link-local, metadata and non-canonical destinations are rejected", async () => {
  const policy = new UrlPolicy();
  // Each case pins the shipped class, code and message. These matchers used to be `undefined`, which
  // accepted any thrown value at all, so a TypeError or an unrelated throw read as a correct refusal.
  for (const [url, code, message] of [
    ["http://localhost/", "PRIVATE_HOST", "blocked hostname: localhost"],
    ["http://metadata.google.internal/", "METADATA_HOST", "blocked metadata hostname: metadata.google.internal"],
    ["file:///etc/passwd", "INVALID_SCHEME", "only http and https URLs are supported"],
    ["http://user:pass@example.com/", "URL_CREDENTIALS", "credentials in URLs are not accepted"]
  ]) {
    assert.throws(() => policy.parse(url), { name: "UrlPolicyError", code, message }, url);
  }
  // WHATWG URL normalization rewrites hexadecimal, octal and short IPv4 spellings before the policy
  // ever sees them, so the non-canonical guard is reachable only at the hostname boundary: pin it
  // there, and pin that the spelling it normalizes to is still refused as a private address.
  assert.throws(
    () => policy.assertHostname("0x7f000001"),
    { name: "UrlPolicyError", code: "NUMERIC_HOST", message: "non-canonical numeric address is not accepted" }
  );
  await assert.rejects(
    () => policy.resolve("http://0x7f.0.0.1/"),
    { name: "UrlPolicyError", code: "PRIVATE_ADDRESS", message: "blocked IP address: 127.0.0.1" }
  );
  for (const [url, code, message] of [
    ["http://127.0.0.1/", "PRIVATE_ADDRESS", "blocked IP address: 127.0.0.1"],
    ["http://10.1.2.3/", "PRIVATE_ADDRESS", "blocked IP address: 10.1.2.3"],
    ["http://172.16.0.1/", "PRIVATE_ADDRESS", "blocked IP address: 172.16.0.1"],
    ["http://192.168.1.1/", "PRIVATE_ADDRESS", "blocked IP address: 192.168.1.1"],
    ["http://169.254.169.254/latest/meta-data/", "METADATA_ADDRESS", "blocked metadata address: 169.254.169.254"],
    ["http://[::1]/", "PRIVATE_ADDRESS", "blocked IP address: ::1"],
    ["http://[fd00::1]/", "PRIVATE_ADDRESS", "blocked IP address: fd00::1"]
  ]) {
    await assert.rejects(() => policy.resolve(url), { name: "UrlPolicyError", code, message }, url);
  }
  assert.equal(isBlockedAddress("::ffff:127.0.0.1"), true);
  assert.equal(isBlockedAddress("2606:4700:4700::1111"), false);
  assert.equal(isMetadataAddress("169.254.169.254"), true);
});

test("an explicitly local scan can reach loopback but still cannot reach metadata", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  assert.equal(local.parse(fixture.url).href, fixture.url);
  assert.equal(local.parse("http://169.254.169.254/").hostname, "169.254.169.254");
  await assert.rejects(
    () => local.resolve("http://169.254.169.254/"),
    { name: "UrlPolicyError", code: "METADATA_ADDRESS", message: "blocked metadata address: 169.254.169.254" }
  );
});

test("TLS details are captured without leaving a never-firing listener on a reused socket", () => {
  let captures = 0;
  // A kept-alive socket has finished its handshake. Waiting for another secureConnect would add a
  // listener that never fires; repeated requests accumulated them until Node warned at 11.
  const reused = Object.assign(new EventEmitter(), { connecting: false });
  captureTlsWhenReady(reused, () => { captures += 1; });
  assert.equal(captures, 1);
  assert.equal(reused.listenerCount("secureConnect"), 0);

  // A fresh socket still waits for the handshake, and `once` removes the listener when it fires.
  const fresh = Object.assign(new EventEmitter(), { connecting: true });
  captureTlsWhenReady(fresh, () => { captures += 1; });
  assert.equal(captures, 1);
  assert.equal(fresh.listenerCount("secureConnect"), 1);
  fresh.emit("secureConnect");
  assert.equal(captures, 2);
  assert.equal(fresh.listenerCount("secureConnect"), 0);
});

test("requestSafe validates the connection and follows an allowed redirect", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  const result = await requestSafe(new URL("/redirect", fixture.url).href, { policy: local });
  assert.equal(result.status, 200);
  // The recorded hop is what a report shows, and counting hops accepted a record whose status or
  // location was wrong. `redirects` records the URL that answered, its status, and the absolute URL
  // the next hop parses to; the fixture's 302 carries `location: "/"`.
  assert.deepEqual(result.redirects, [
    { url: new URL("/redirect", fixture.url).href, status: 302, location: fixture.url }
  ]);
  assert.match(result.body.toString(), /Controlled audit fixture/);
});

test("requestSafe resolves each relative redirect against the hop that sent it", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  const result = await requestSafe(new URL("/docs/start", fixture.url).href, { policy: local });
  // `redirects` records current.href (the URL that answered), the response status, and next.href,
  // the absolute URL the raw Location header parses to against that hop. Resolving against the
  // base URL instead would record - and request - /next-step.html for the first hop.
  assert.deepEqual(result.redirects, [
    {
      url: new URL("/docs/start", fixture.url).href,
      status: 302,
      location: new URL("/docs/next-step.html", fixture.url).href
    },
    {
      url: new URL("/docs/next-step.html", fixture.url).href,
      status: 302,
      location: fixture.url
    }
  ]);
  // Terminal outcome after following: the chain ends on the root page the fixture serves.
  assert.equal(result.url, fixture.url);
  assert.equal(result.status, 200);
  assert.match(result.body.toString(), /Controlled audit fixture/);
  // The same chain under a one-hop budget is a refusal, not a partial result.
  await assert.rejects(
    () => requestSafe(new URL("/docs/start", fixture.url).href, { policy: local, maxRedirects: 1 }),
    { name: "UrlPolicyError", code: "TOO_MANY_REDIRECTS", message: "too many redirects" }
  );
});

test("requestSafe follows every status in its set and returns the rest as-is", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  // 308 shares 302's bodyless-GET behaviour, so it must be followed and recorded like any other
  // hop in the set rather than returned to the caller as a response.
  const moved = await requestSafe(new URL("/moved-308", fixture.url).href, { policy: local });
  assert.deepEqual(moved.redirects, [
    { url: new URL("/moved-308", fixture.url).href, status: 308, location: fixture.url }
  ]);
  assert.equal(moved.url, fixture.url);
  assert.equal(moved.status, 200);
  assert.match(moved.body.toString(), /Controlled audit fixture/);

  // 304 is outside the set, so it is the response - even though it names a Location, which is what
  // separates "this status is not followed" from "there was nothing to follow".
  const notModified = await requestSafe(new URL("/not-modified", fixture.url).href, { policy: local });
  assert.deepEqual(notModified.redirects, []);
  assert.equal(notModified.url, new URL("/not-modified", fixture.url).href);
  assert.equal(notModified.status, 304);
  assert.equal(notModified.body.length, 0);
  assert.equal(notModified.headers.location, "/", "the header is passed through untouched");
});

test("requestSafe returns an accepted status that carries no Location", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  const requested = new URL("/no-location", fixture.url).href;
  const result = await requestSafe(requested, { policy: local });
  // The status is followable but there is nothing to follow: the response itself is the answer,
  // with its body and byte count intact, not a hop built from `undefined`.
  assert.deepEqual(result.redirects, []);
  assert.equal(result.url, requested);
  assert.equal(result.status, 302);
  assert.equal(result.headers.location, undefined);
  assert.equal(result.body.toString(), "moved without a target");
  assert.equal(result.bytes, Buffer.byteLength("moved without a target"));
});

test("requestSafe returns an accepted status whose Location is present but empty", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  const requested = new URL("/empty-location", fixture.url).href;
  const result = await requestSafe(requested, { policy: local });
  // The gate tests falsiness, so a present-but-empty Location is refused like an absent one:
  // `new URL("", current)` resolves to the current URL, so following it would re-request this page
  // and record self-hops until the redirect budget ran out.
  assert.deepEqual(result.redirects, []);
  assert.equal(result.url, requested);
  assert.equal(result.status, 302);
  assert.equal(result.headers.location, "", "an empty header is preserved as empty, not as absent");
  assert.equal(result.body.toString(), "empty location");
  assert.equal(result.bytes, Buffer.byteLength("empty location"));
});

test("requestSafe refuses a whitespace-only Location as if it were absent", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  const requested = new URL("/blank-location", fixture.url).href;
  const result = await requestSafe(requested, { policy: local });
  // The fixture sends `Location: " "`, but the HTTP parser strips optional whitespace from field
  // values, so the guard is handed "" - the falsy value this gate already refuses. Measured:
  // zero hops, status 302, body intact. A gate that rejected only `undefined` would follow it,
  // and `new URL("", current)` is the current URL, so it would loop until the budget ran out.
  assert.deepEqual(result.redirects, []);
  assert.equal(result.url, requested);
  assert.equal(result.status, 302);
  assert.equal(result.headers.location, "", "the parser trimmed the blank value to empty");
  assert.equal(result.body.toString(), "blank location");
  assert.equal(result.bytes, Buffer.byteLength("blank location"));
});

test("requestSafe rejects a redirect into a metadata endpoint", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  await assert.rejects(
    () => requestSafe(new URL("/redirect-private", fixture.url).href, { policy: local }),
    { name: "UrlPolicyError", code: "METADATA_ADDRESS", message: "blocked metadata address: 169.254.169.254" }
  );
});

test("response size and timeout limits fail closed", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  // Derive the expected message from the option the guard is given: a repeated literal would still
  // pass if the guard stopped reporting the cap it applied and hard-coded a count of its own.
  const maxBytes = 512;
  await assert.rejects(
    () => requestSafe(new URL("/huge", fixture.url).href, { policy: local, maxBytes }),
    { name: "UrlPolicyError", code: "RESPONSE_TOO_LARGE", message: `response exceeds ${maxBytes} bytes` }
  );
  // The fixture answers /slow after 1200 ms, so a guard that enforced its own default instead of the
  // timeoutMs it was given would return on the fixture's clock: bound the wait well under that.
  const startedAt = performance.now();
  await assert.rejects(
    () => requestSafe(new URL("/slow", fixture.url).href, { policy: local, timeoutMs: 100 }),
    { name: "UrlPolicyError", code: "TIMEOUT", message: "request timed out" }
  );
  const elapsedMs = performance.now() - startedAt;
  // Measured over 10 runs of this request (Node 24.19.0, Windows): min 102.2 / median 104.4 /
  // max 109.9 ms against the configured 100 ms. Both ends are asserted: timers never fire early, so
  // the floor only catches a guard that used a shorter budget, and the ceiling is ~2.7x the measured
  // worst case while still failing a timeout that fires at 500 ms or near the 1200 ms fixture reply.
  assert.ok(elapsedMs >= 90, `a 100 ms timeout must not fire before its budget, took ${elapsedMs.toFixed(1)} ms`);
  assert.ok(elapsedMs < 300, `a 100 ms timeout must fire near its budget, took ${elapsedMs.toFixed(1)} ms`);
});

test("a compressed sitemap is decoded even when the server ignores identity", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  // This server compresses /sitemap.xml regardless of the request's Accept-Encoding. Treating
  // the encoded bytes as UTF-8 produced a binary evidence string and a false
  // `seo.sitemap-without-loc` finding on every page.
  const forced = await createFixtureServer({ alwaysGzipSitemap: true });
  try {
    const http = await httpAudit.inspectHttp(forced.url, local);
    assert.match(http.sitemap.text, /<loc>/);
    const seo = await seoAudit({
      browser: { runs: [{ pageData: { title: "Fixture", meta: {}, links: [] } }] },
      http,
      url: forced.url,
      policy: local,
      maxLinks: 0
    });
    assert.equal(seo.checks.find((check) => check.id === "seo.sitemap.urls")?.value, 4);
    assert.equal(seo.findings.some((finding) => finding.ruleId === "seo.sitemap-without-loc"), false);
  } finally {
    await forced.close();
  }
});

test("a compressed HTML response is decoded before fallback link discovery", async () => {
  const host = http.createServer((request, response) => {
    if (request.url === "/") {
      const body = gzipSync('<!doctype html><html lang="en"><head><title>Compressed HTML</title></head>' +
        '<body><h1>Compressed HTML</h1><a href="/next">next</a></body></html>');
      response.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-encoding": "gzip",
        "content-length": String(body.length)
      });
      response.end(body);
      return;
    }
    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    response.end("not found");
  });
  await new Promise((resolve) => host.listen(0, "127.0.0.1", resolve));
  try {
    const local = new UrlPolicy({ allowPrivate: true });
    const result = await httpAudit.inspectHttp(`http://127.0.0.1:${host.address().port}/`, local);
    // requestSafe advertises gzip, so the main HTML body is normally encoded. The fallback link
    // parser must receive decoded text, not gzip bytes.
    assert.match(result.body.toString("utf8"), /<a href="\/next">/);
    assert.equal(result.bodyError, null);
  } finally {
    host.closeAllConnections();
    await new Promise((resolve) => host.close(resolve));
  }
});

test("a sitemap that returns 200 with an unsupported encoding is skipped, not 'not found'", async () => {
  const unsupported = await createFixtureServer({ sitemapEncoding: "zstd" });
  try {
    const local = new UrlPolicy({ allowPrivate: true });
    const httpResult = await httpAudit.inspectHttp(unsupported.url, local);
    assert.equal(httpResult.sitemap.status, 200);
    assert.match(httpResult.sitemap.error, /unsupported content-encoding/);
    const seo = await seoAudit({
      browser: { runs: [{ pageData: { title: "Fixture", meta: {}, links: [] } }] },
      http: httpResult,
      url: unsupported.url,
      policy: local,
      maxLinks: 0
    });
    // The sitemap was found; the body just cannot be decoded. That is a skip, not a missing file.
    assert.equal(seo.checks.find((check) => check.id === "seo.sitemap")?.status, "unavailable");
    assert.equal(seo.findings.some((finding) => finding.ruleId === "seo.sitemap-unavailable"), false);
    assert.ok(seo.skipped.some((entry) => entry.check === "sitemap" && /could not be read/.test(entry.reason)));
  } finally {
    await unsupported.close();
  }
});

test("a 5xx sitemap is unverified, not observed", async () => {
  const seo = await seoAudit({
    browser: { runs: [{ pageData: { title: "Fixture", meta: {}, links: [] } }] },
    http: { sitemap: { url: "https://example.com/sitemap.xml", status: 500, error: null, text: null } },
    url: "https://example.com/",
    policy: new UrlPolicy(),
    maxLinks: 0
  });
  assert.equal(seo.checks.find((check) => check.id === "seo.sitemap")?.status, "unavailable");
  assert.ok(seo.skipped.some((entry) => entry.check === "sitemap" && /HTTP 500/.test(entry.reason)));
});

test("a valid link above the link-check byte cap is unverified, not broken", async () => {
  const local = new UrlPolicy({ allowPrivate: true });
  const href = new URL("/huge", fixture.url).href;
  const seo = await seoAudit({
    browser: { runs: [{ pageData: { title: "Fixture", meta: {}, links: [{ href, text: "huge" }] } }] },
    http: {},
    url: fixture.url,
    policy: local,
    maxLinks: 1,
    maxBytes: 64 * 1024
  });
  // /huge is larger than the link checker's response cap. It is a valid page, so the cap must
  // be recorded as a skip; reporting it as a broken link made a 200 response look like an error.
  assert.equal(seo.findings.some((finding) => finding.ruleId === "seo.broken-internal-link"), false);
  assert.ok(seo.skipped.some((entry) => /response exceeds .* bytes/.test(entry.reason)));
  // The skipped link must not be counted as checked in the headline number.
  assert.equal(seo.linksChecked, 0);
  assert.equal(seo.checks.find((check) => check.id === "seo.internal-links")?.value, 0);
});

test("the default policy rejects a local fixture before a browser is launched", async () => {
  const policy = new UrlPolicy();
  await assert.rejects(
    () => policy.resolve(fixture.url),
    { name: "UrlPolicyError", code: "PRIVATE_ADDRESS", message: "blocked IP address: 127.0.0.1" }
  );
});

test("requestSafe refuses a private destination at connection time with no prior resolve", async () => {
  const guard = stubDns(["127.0.0.1"]);
  try {
    const target = `http://guard.test:${fixture.port}/`;
    const policy = new UrlPolicy();
    // The same input and code carry a different message per pass: `resolve` reports what the name
    // resolved to, the connect-time guard reports that the connection itself was refused.
    await assert.rejects(
      () => policy.resolve(target),
      { name: "UrlPolicyError", code: "PRIVATE_ADDRESS", message: "hostname resolves to a blocked address: 127.0.0.1" }
    );
    // requestSafe alone: nobody prevalidated this destination, so the `lookup` wiring is the only
    // thing between the caller and a request to loopback.
    await assert.rejects(
      () => requestSafe(target, { policy }),
      { name: "UrlPolicyError", code: "PRIVATE_ADDRESS", message: "connection-time address is blocked: 127.0.0.1" }
    );
  } finally {
    guard.restore();
  }
});

test("a resolver that answers public first and private second is refused at connection time", async () => {
  const guard = stubDns(["93.184.216.34"], ["127.0.0.1"]);
  try {
    const target = `http://rebind.test:${fixture.port}/`;
    const policy = new UrlPolicy();
    // The first answer is public, so the pre-request validation passes...
    assert.deepEqual(await policy.resolve(target), ["93.184.216.34"]);
    // ...and the answer the socket would connect to is private, so the second pass must refuse it.
    await assert.rejects(
      () => requestSafe(target, { policy }),
      { name: "UrlPolicyError", code: "PRIVATE_ADDRESS", message: "connection-time address is blocked: 127.0.0.1" }
    );
    assert.equal(guard.calls(), 2, "both passes must consult the resolver");
  } finally {
    guard.restore();
  }
});

test("the call sites that never prevalidate are still refused at connection time", async () => {
  const guard = stubDns(["127.0.0.1"]);
  try {
    const policy = new UrlPolicy();
    const origin = `http://guard.test:${fixture.port}`;
    const page = `http://guard.test:${fixture.port}/`;

    // src/core/http-audit.js:66 - the page fetch, the first request any scan makes.
    const http = await httpAudit.inspectHttp(page, policy);
    assert.equal(http.ok, false);
    assert.deepEqual(http.error, {
      code: "PRIVATE_ADDRESS",
      message: "connection-time address is blocked: 127.0.0.1"
    });

    // src/crawl/robots.js:91 - the origin's robots.txt, fetched without a prior resolve.
    const robots = await fetchRobots(origin, policy);
    assert.equal(robots.error, "connection-time address is blocked: 127.0.0.1");
    assert.equal(robots.status, "disallowed");
    assert.equal(robots.httpStatus, null);

    // src/audits/seo.js:329 - an internal link on an otherwise audited page.
    const seo = await seoAudit({
      browser: {
        runs: [{
          pageData: {
            title: "Guard page",
            meta: { description: "connection-time guard" },
            links: [{ href: `${page}next`, text: "next" }]
          }
        }]
      },
      http: {},
      url: page,
      policy
    });
    assert.equal(seo.linksChecked, 1);
    const broken = seo.findings.find((finding) => finding.ruleId === "seo.broken-internal-link");
    assert.ok(broken, "the blocked link must be reported as broken");
    assert.match(broken.description, /connection-time address is blocked: 127\.0\.0\.1/);
  } finally {
    guard.restore();
  }
});

test("http-audit cannot reach its origin-level fetches without a successful page request", async () => {
  const guard = stubDns(["127.0.0.1"]);
  const seen = [];
  const record = (request) => seen.push(request.url);
  fixture.server.on("request", record);
  try {
    // `optionalText` (:47) is private to this module and is only called at :70-71, after the page
    // fetch at :66 resolved; its URLs are derived from that page's origin. So the closest this
    // call site can be driven is the page fetch itself, and the run must end there.
    assert.equal(httpAudit.optionalText, undefined, "optionalText must stay module-private");
    const http = await httpAudit.inspectHttp(`http://guard.test:${fixture.port}/`, new UrlPolicy());
    assert.deepEqual(http.error, {
      code: "PRIVATE_ADDRESS",
      message: "connection-time address is blocked: 127.0.0.1"
    });
    // No robots.txt or sitemap.xml attempt is made, only the refused page fetch consulted the
    // resolver, and the destination - which is this fixture - received nothing at all.
    assert.equal(http.robots, null);
    assert.equal(http.sitemap, null);
    assert.equal(guard.calls(), 1);
    assert.deepEqual(seen, [], "a refused request must never reach the destination");
  } finally {
    fixture.server.off("request", record);
    guard.restore();
  }
});

test("the crawler refuses a private-resolving origin before any robots or sitemap request", async () => {
  const guard = stubDns(["127.0.0.1"]);
  const seen = [];
  const record = (request) => seen.push(request.url);
  fixture.server.on("request", record);
  try {
    // `fetchSitemaps` (:116) is private to crawl.js, builds its policy internally, and only runs
    // after `fetchRobots` succeeded for the origin whose start URL was already resolved at :281.
    // A private-resolving origin is therefore refused before either request exists - with the
    // resolve-time wording, which is what separates this gate from the connection-time one.
    assert.equal(crawl.fetchSitemaps, undefined, "fetchSitemaps must stay module-private");
    await assert.rejects(
      () => crawl.crawlSite({ url: `http://guard.test:${fixture.port}/`, runs: 1 }),
      { name: "UrlPolicyError", code: "PRIVATE_ADDRESS", message: "hostname resolves to a blocked address: 127.0.0.1" }
    );
    assert.equal(guard.calls(), 1, "the start URL is resolved once, before any request");
    assert.deepEqual(seen, [], "a refused request must never reach the destination");
  } finally {
    fixture.server.off("request", record);
    guard.restore();
  }
});
