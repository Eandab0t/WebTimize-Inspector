# Changelog

## Unreleased — suite visual system

### Added

- **Licensing**: MIT `LICENSE`, package metadata and updated third-party notices. The license is
  included in the npm package file list.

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

- **Browser network-boundary disclosure**: the validating proxy and Playwright route guard cover
  HTTP(S), but not WebRTC ICE/STUN transport. A loopback regression probe confirmed that a scanned
  page can send a STUN datagram without a proxy request. The security documentation now treats
  WebRTC as a confirmed residual risk and requires operating-system network isolation for
  untrusted targets; no unverified Chrome switch is presented as a fix.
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
