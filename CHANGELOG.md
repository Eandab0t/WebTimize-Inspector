# Changelog

## Unreleased

### Fixed

- **Scope-refused comparison showed zero diff counts**: a site crawl compared with a single-page
  scan returned `incomparable: true`, but the CLI still printed `New: 0  Absent: 0  Persistent: n`,
  the HTML report and dashboard still printed their diff sections, and the JSON carried a partial
  `persistent` list. A refused comparison now has empty `added`/`resolved`/`persistent` lists, the
  CLI prints only the reason (exit `0`), and the HTML report and dashboard show only the refusal.
- **Accessibility severity wording**: a `critical` axe violation is mapped to Inspector severity
  `high`, but its description said "Axe reported this as critical" next to the HIGH pill. The
  description now reads `Axe impact: critical (reported as high in this report)` so the two agree.

## 1.0.0 — 2026-12-07

### Added

- **`tool.ruleGeneration`**: every scan and crawl report now carries a rule-generation number
  (`src/core/meta.js`), bumped whenever a rule id, severity or classification changes. Stored
  reports from an older generation can then be detected instead of being totalled with current
  results; the campaign aggregator excludes them from current counts and reports them as a
  labelled pre-fix snapshot.
- **Licensing**: MIT `LICENSE`, package metadata and updated third-party notices. The license is
  included in the npm package file list.
- **Generation-aware comparison**: `compare` exits `4` and the dashboard's `/api/compare` returns
  `generationMismatch: true` with empty added/resolved lists when the two reports differ in
  `tool.ruleGeneration`, or when only one carries the stamp. Two unstamped reports keep the
  previous behaviour, so reclassified findings can no longer be presented as a clean before/after
  diff.
- **`compare --fail-on added`**: an opt-in gate exits `3` when the two reports share a scope and the
  later one gained findings, so a pipeline can fail on a regression. Without the flag `compare`
  still exits `0`, and a mixed crawl/single-page pair is never reported as a regression.

### Changed

- Rebuilt the dashboard's presentation around the WebTimize suite tokens: brown logo masthead,
  cream grid-paper canvas, hard-edged plates, numbered sections, monospace labels and suite status
  colours. The existing scan, crawl, filter, cancellation, comparison and export behavior is
  unchanged.
- The canvas now uses Live's exact `#f4f1ea` light token and 48 px grid, rather than a nearby
  approximation, so the paper surface matches the extension options page.
- HTML and comparison reports now share the dashboard's report CSS instead of a separate visual
  language. Report headings, severity plates, borders and dark-mode colours follow the suite.
- Dashboard job/result states are now explicit (`RUNNING`, `COMPLETE`, `PARTIAL`, `FAILED`,
  `CANCELLED`); the progress bar exposes `role="progressbar"`, filters expose `aria-pressed`, and
  the primary controls have a visible keyboard focus ring.
- The dashboard serves the 256 px WebTimize logo from `public/webtimize-logo.png`; its SHA-256
  matches `Marketing/assets/webtimize-logo-256.png`.

### Fixed

- **Large valid pages reported as broken internal links**: the SEO link check treated the 512 KiB
  response cap (`RESPONSE_TOO_LARGE`) as a broken link. A valid 613,990-byte page (`go.dev/dl`)
  was reported as an error even though it returns 200. The cap is now recorded as a skipped,
  unverified check instead of a finding, and it is excluded from the internal-link count. Found by
  the 2026-12-04 external-site crawl.
- **Compressed sitemaps produced a false `seo.sitemap-without-loc` finding**: the HTTP audit read
  the raw response bytes as UTF-8 text while advertising gzip/brotli, so the SEO check counted zero
  `<loc>` entries and reported a sitemap problem on every page. The crawler parsed the same sitemap
  correctly (229 entries on 11ty.dev) because it requests identity. Sitemap and robots requests now
  ask for `identity` and decode from the response's `Content-Encoding`; a host that compresses
  anyway is still read as text, while an encoding that cannot be decoded is reported as unavailable
  rather than as a no-loc finding. Found by the 2026-12-04 external-site crawl.
- **TLS listener leak on reused connections**: every HTTPS request attached a `secureConnect`
  listener to its socket, but a kept-alive socket had already emitted that event, so the listener
  never ran. Repeated requests accumulated on the socket until Node warned
  (`MaxListenersExceededWarning`) and later requests reported no TLS certificate. TLS details are now
  read immediately from an already-connected socket; a fresh socket still waits for the handshake.
  Found by the 2026-12-04 external-site crawl.
- **Compressed HTML handed to the fallback link parser**: `inspectHttp` returned the main
  response body still encoded. When the browser was unavailable, `linksFromHtml()` parsed gzip
  bytes as UTF-8 and discovered no links. The main body is now decoded from `Content-Encoding`; an
  undecodable body is `null`, sets `bodyError`, and adds a report limitation instead of being parsed
  as text.
- **A found-but-unreadable sitemap was reported as "not found"**: a 200 `/sitemap.xml` with an
  unsupported `Content-Encoding` used the same `sitemap-unavailable` finding as a 404. It is now a
  skipped, unverified check with the HTTP status and decode error.
- **Directory URLs reported as MIME mismatches**: the reliability check treated every path
  ending in `/` as if it promised `text/html`. `https://go.dev/dl/?mode=json` returns JSON and was
  reported as a MIME mismatch. A trailing slash is no longer treated as an extension; `.html`
  files are still checked. Found by the 2026-12-04 external-site crawl.
- **WebRTC browser egress**: ICE/STUN traffic is not an HTTP(S) request and could bypass the
  validating proxy. Inspector now disables page-frame peer-connection constructors before audited
  code runs. The browser regression serves a page that attempts a loopback STUN probe and proves
  no UDP packet arrives; operating-system network isolation remains defense in depth for hostile
  targets.
- **Denied WebSockets were never closed**: a WebSocket whose URL the policy rejects hit
  `socket.close()`, which does not exist on Playwright's WebSocket object, so the guard threw
  `TypeError: socket.close is not a function`, the scan exited `1` without a report, and the
  socket it meant to refuse was untouched. WebSockets are now routed before they connect
  (`context.routeWebSocket`): an allowed URL calls `connectToServer()`, a rejected one is closed
  inside the page and never dialled. Host, credential, port and address checks are unchanged;
  ws/wss are mapped to their http(s) equivalents only so the existing policy can read them. The
  regression proves an allowed socket reaches a real server, a denied one never opens, and the
  scan still writes its report.
- **Request-cap cutoffs were reported as policy blocks**: exhausting `--max-requests` recorded
  `request limit reached` in the same list as private-address refusals, and every entry became a
  high-severity `reliability.blocked-by-policy` finding. In the 2026-12-02 campaign that rule held
  4,312 findings while only 22 requests were genuine policy refusals. Cap cutoffs now carry
  `cause: "limit"` and are recorded as coverage state instead of findings: `status: "partial"`, a
  `limitations` line and the blocked URLs in `runs[].blockedRequests`. A scan cut short has not shown
  a page defect, and the rule could emit dozens of findings for one page. Real refusals still record
  and report exactly as before.
  This changes rule ids, so `tool.ruleGeneration` is now `2`. The browser route's own byte check was
  removed: it read the request's `content-length`, which Chrome never exposes to Playwright, so it
  never fired and could only have mislabelled a cutoff; response bytes stay capped by the
  validating proxy for plain HTTP and by `requestSafe` for the scanner's own fetches.
- **Truncated scans claimed completeness**: a scan whose request cap stopped resources was
  `status: "complete"` while its own `limitations` said findings might be missing. It now reports
  `status: "partial"`, and a crawl marks the affected page `state: "truncated"` (counted in
  `coverage.truncated` and in `coverage.audited`) instead of an unqualified `completed`; a site
  report containing a truncated page is `partial` as well. The cap values and the limitation line are
  unchanged; the coverage count is deliberately not an audit check, because it describes the scan
  budget rather than the page.
- **DNS failures were reported as policy blocks**: a hostname that did not resolve was recorded next
  to private-address refusals and emitted as a high-severity `reliability.blocked-by-policy`
  finding - all 22 non-cap `blockedRequests` entries in the 2026-12-02 campaign were
  `DNS lookup failed`. Both the request and WebSocket routes now tag `cause: "network"` for
  `DNS_ERROR`/`DNS_EMPTY` and the
  audit emits a medium `reliability.failed-request` finding for it; private, metadata and scheme
  refusals keep their rule id, severity and message. The policy finding's description no longer
  claims a configured resource limit can cause a block.
- **Scanner-aborted requests were reported twice**: a request the scanner stops itself (request
  cap, policy refusal, or unresolvable host) also surfaced as a `reliability.failed-request`
  finding for its `net::ERR_BLOCKED_BY_CLIENT.Inspector` abort marker. That marker is now skipped
  where failed requests are recorded, so policy and network failures keep one finding each, the cap
  keeps its coverage record, and no cut-off is reported twice; a page-level block without the
  `.Inspector` reason is still recorded.
- **`verify` on an unsupported digest contract**: `hash_algorithm` and `hash_length` were treated as
  documentation and never read, so a manifest declaring `sha384` or a 128-character name hash was
  accepted and reported `Verified 0/0 assets; 0 failure(s).` or one digest failure per asset. `verify`
  now refuses a declared algorithm other than `sha256`, or a `hash_length` other than `8`, before
  any URL resolution or request, exiting `2` with `unsupported manifest: …`
  like the other untrusted-manifest cases. Pinned in `test/report.test.js`, and in `test/cli.test.js`
  for the exit code.
- **`verify` on untrusted manifests**: a manifest whose root was `null` or an array, or whose asset
  entry was not an object, reached a `TypeError` instead of an explicit refusal, and unparsable JSON
  surfaced a bare parser message. `verify` now rejects unparsable JSON and non-object roots by name
  before any request, and counts a non-object entry as a failed row (`invalid manifest entry:
  expected an object`) so it neither aborts the run nor disappears. Pinned in `test/report.test.js`,
  with the CLI's exit codes in `test/cli.test.js`.
- **Query-string resource identity**: the per-resource discriminators for `failed-request`,
  `http-error-response`, `blocked-by-policy` and `mime-mismatch` used only the pathname, so a page
  requesting `/missing.js?v=1` and `/missing.js?v=2` reported one finding for two broken resources.
  They now fingerprint on pathname plus search, still without an origin, so a re-scan on a new
  loopback port still compares and a resource requested twice stays one finding. Pinned in
  `test/scanner.test.js`.
- **Crawl finding aggregation**: `aggregateFindings` in `src/crawl/crawl.js` grouped pages' findings
  by rule, title and severity only, so the per-resource query identity was lost again at site
  scope and `/missing.js?v=1`/`?v=2` produced one aggregated finding. The group key now includes the
  finding's `element`, which `createFinding` already fingerprints on, so those variants stay two
  site findings with their own `occurrences`/`affectedPages` while an identical resource stays one.
  Pinned in `test/crawl.test.js`.
- **Site summaries hid page checks and skips**: `crawlSite` rebuilt every site category with empty
  `checks` and `skipped` arrays, so a site report showed no skipped SEO checks even when its pages
  held them. Site categories now collect each audited page's entries with a `page` URL, while
  category-level skips keep no page. Pinned in `test/crawl.test.js`.
- **Duplicate rule ids in `summary.mostCommon`**: the list repeated a rule id once per element-level
  aggregate, so the React report showed the same accessibility rule twice. It now has one entry per
  rule id, unions `affectedPages`, and orders by distinct page count then severity. Pinned in
  `test/crawl.test.js`.
- **Undocumented HTTP body field**: `inspectHttp` returned an unused `contentLength` field, while
  `bodyError` had no stated contract. The unused field is removed; `body` is decoded only for
  browserless link discovery and never embedded, and `bodyError` means that decode failed. The
  contract is in `docs/REPORT-FORMAT.md`.
- **Per-exception findings**: `reliability.javascript-exception` had no per-exception identity, so two
  uncaught errors on one page collapsed into the first. The browser capture now keeps each page
  error's stack alongside its message (the report's `runs[].pageErrors` still exposes message
  strings), and the finding is identified by the first stack frame's path plus line/column - stable
  across an ephemeral port, unlike message text. The set of errors counted as page errors, blocking
  and every other rule are unchanged; pinned in `test/scanner.test.js`.
- **Blocked-request findings**: `reliability.blocked-by-policy` carried no per-resource identity, so
  two requests blocked on one page fingerprint identically and only the first was reported. Each
  blocked request is now identified by its pathname, so every blocked resource keeps its own finding
  while an ephemeral loopback port still compares. Blocking behaviour, the set of blocked requests
  and their reasons are unchanged; pinned in `test/scanner.test.js` with a fixture page that probes
  two distinct metadata paths.
- **Per-resource failure findings**: `reliability.failed-request` and `http-error-response` used the
  resource type (`script`, `image`) as their `element`, and the scanner's fingerprint treats that as
  the finding's identity, so two failing scripts on one page produced a single finding naming only the
  first. Each failure is now identified by its pathname, so every failed resource keeps its own
  finding while a local re-scan on a new ephemeral port still compares. Pinned in
  `test/scanner.test.js` with a fixture page that loads two missing scripts.
- **MIME audit coverage**: the reliability check only knew the expected type for CSS, JavaScript,
  images, fonts, JSON and HTML, so a wrong `Content-Type` on `.xml`, `.txt`, `.map`, `.webmanifest` or
  `.wasm` produced no finding at all. It now checks those extensions, accepts `application/xml` and
  `text/xml` (and `application/manifest+json` or `application/json`), and keeps every mislabelled
  resource as its own finding - previously duplicates collapsed into the first because findings with
  no element fingerprint identically. Correctly served `font/woff2`, `image/avif` and
  `application/wasm` stay unflagged; pinned in `test/scanner.test.js`.
- **Local-directory scan fidelity**: the temporary static server served `.map`, `.xml`, `.txt`, `.mjs`,
  `.webmanifest`, `.csv`, `.wasm`, `.gif`, `.otf` and `.mp4` as `application/octet-stream`, which made the
  browser refuse a module script and made feeds, source maps and notes look mislabelled. The MIME
  table now matches a real static host (`.mp4` included, as `video/mp4`), and the compression rule reads
  the served `content-type`
  instead of Chrome's resource type, so a script that fetches an already-compressed `.woff2` or
  `.avif` is no longer reported as uncompressed text. A genuinely mislabelled stylesheet and a
  genuinely uncompressed script are still reported, pinned in `test/scanner.test.js` and
  `test/performance.test.js`.
- **`verify` against compressed hosts**: the SHA-256 was computed over the transfer body, so a host
  that served gzip or brotli (which the request asks for) reported a correct CSS or JS asset as a
  hash mismatch and exited 3. The digest is now computed over the decoded body, driven by the
  response's `content-encoding` rather than by our request, `contentEncoding` still reports that
  header, and an encoding the verifier cannot decode fails closed instead of comparing encoded
  bytes; such a row is still a counted failure, but it now keeps the observed status, size and
  encoding rather than reading as a request that never got a response. Covered in
  `test/report.test.js` by gzip, brotli, deflate, unconditional-compression, fail-closed
  (chained `gzip, br`) and identity-reporting cases; the compressed-host and fail-closed cases fail
  on the previous code.
- **Dashboard DNS rebinding**: every route now rejects a request whose `Host` is not a loopback
  literal (`127.0.0.1`, `localhost`, `[::1]`) on the listening port, so a rebound page cannot load
  the token-bearing dashboard or reach the API with a hostname it chose. The 403 path serves no HTML
  and no token, and the per-process token plus same-origin mutation check still apply. Covered by a
  Host-header regression test in `test/dashboard.test.js`.
- **Dashboard entry point**: `src/cli.js` now imports `./ui/dashboard.js`. A new end-to-end CLI regression test starts `dashboard --port 0`, verifies the loopback health endpoint and closes the child process.
- Narrow crawl results no longer overflow horizontally: long page URLs and evidence text wrap, and
  the page-coverage table uses a fixed layout. The 390 px result view measured a 12 px overflow
  before the fix and 0 px after.
- Report evidence links now wrap instead of widening the document. The 390 px report measured a
  50 px overflow before this fix and 0 px after. The report also renders the crawler's string
  viewport (`1440x900`) as `1440×900` instead of `?×?`.

### Verified

- A manifest emitted by Compressor 0.3.0's real CLI export path (`--hash --manifest`) is consumed by
  `verify` in the test suite against that build's own output: five assets, zero failures, including
  the `font/woff2` and `image/avif` entries the older fixtures did not carry.
- `npm test` passes with no failures, including the dashboard entry-point regression and the
  package/metadata version check.
- Real Chrome captures at 1440, 1024, 768 and 390 px cover the idle dashboard, running crawl,
  completed crawl, expanded page evidence, comparison, report, error, partial/cancelled, dark mode
  and keyboard focus. All four dashboard widths and the 1440/390 report captures report zero
  horizontal overflow.
  Curated evidence is under `evidence/visual-after/`; the original before set is preserved in
  `evidence/visual-before/`.

## Unreleased — bounded site crawl

### Added

- `crawl` CLI command and `crawl: true` dashboard mode with an exact-origin, bounded page crawl.
- RFC-style robots.txt parsing and bounded sitemap discovery, including sitemap indexes and
  redirect/error handling.
- Page states for completed, redirected, robots-skipped, limit-skipped, timed-out, failed, blocked,
  inconclusive and cancelled pages.
- Aggregate site findings with affected page lists, site coverage totals and bounded-crawl limits.
- Site report HTML/JSON rendering and site-aware comparison that does not treat unscanned pages as
  resolved.
- Dashboard crawl configuration, live coverage, page details, severity/category filters and
  cancellation.
- A loopback validating HTTP/CONNECT proxy for browser traffic, with page-start pacing and total
  request/byte budgets.
- Crawl, proxy, timeout, cancellation and site-comparison tests.

### Changed

- The browser network boundary now sends HTTP and HTTPS browser traffic through Inspector's
  validating proxy rather than allowing Chrome to resolve the destination independently.

### Fixed

- Site comparisons treat an ephemeral local port change as the same page path; unaffected findings
  are no longer reported as newly affected and no longer affected on every local re-run.

## 0.1.0 — 2026-11-07

### Added

- Local-first Inspector CLI with URL and local-directory scanning.
- Playwright-core adapter that launches the installed Chrome and blocks prohibited browser requests.
- Custom HTTP client with connection-time DNS validation, explicit redirect checks, response-size
  limits and timeouts.
- Performance observations from browser PerformanceObserver/Navigation/Resource timing.
- axe-core 4.14.0 accessibility screening with WCAG mapping and manual-review flags.
- SEO, passive security configuration, reliability and privacy observations.
- Stable finding fingerprints, severity and confidence separation, evidence, remediation and
  verification fields.
- Deterministic JSON report plus standalone escaped HTML report.
- Report comparison by new, absent and persistent findings.
- Loopback-only dashboard with local-project scan, progress, filter, export and comparison UI.
- Dashboard per-process token and same-origin mutation checks.
- Compressor manifest verification by served bytes, SHA-256, MIME type, encoding and caching.
- Controlled local fixture covering accessibility, performance, SEO, security, reliability and
  browser-level SSRF cases.
- 22 automated tests, including real Chrome fixture scans.

### Fixed

- Dashboard history entries now expose the report id, so **Open** and **Compare** work instead of
  sending `undefined`; history also labels URL scans with their target URL rather than always saying
  “local project”.
- Finding fingerprints no longer include the origin, so repeated local-project scans on a new
  ephemeral loopback port compare as persistent rather than all-new/all-absent. Deployment host
  changes are treated the same way.
- Raw dashboard screenshots are written under ignored `__development/experiments/dashboard-evidence/`; only
  curated screenshots remain in `evidence/`.

### Deferred

- Lighthouse adapter and Speed Index measurements.
- CrUX or other field-data provider.
- Cross-origin or authenticated crawl expansion; JavaScript-only navigation discovery.
- Live extension test automation.
- Firefox/WebKit execution.
- Any automatic modification of a scanned website.
