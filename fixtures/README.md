# Controlled fixtures

These fixtures are intentionally imperfect. They are local test data, not production validation.

## `site-server.js`

A dependency-free HTTP server with deliberate defects:

| Route | Purpose |
| --- | --- |
| `/` | Missing title/description, missing image alt, unlabelled input, low contrast, heading skip, broken internal link, JavaScript exception, broken image, insecure cookie and missing security headers |
| `/docs/` | Second page for navigation/link behavior |
| `/styles.css` | gzip response when requested, cache header and intentional low-contrast rule |
| `/app.js` | Throws a page exception after setting a DOM value |
| `/images/valid.svg` | Valid image |
| `/images/pixel.png` | Small valid image |
| `/robots.txt`, `/sitemap.xml` | Basic discovery responses |
| `/redirect` | Allowed same-origin redirect |
| `/redirect-private` | Redirect to a cloud metadata address; must be blocked |
| `/slow` | Timeout fixture |
| `/huge` | Response-size fixture |
| `/ssrf.html` | Browser image/fetch probes to a metadata address |
| `/ssrf-multi.html` | Two image probes to distinct metadata paths; both must be blocked |
| `/throws-multi.html` | Two scripts that each throw a distinct uncaught exception |

## `local-site/`

A clean static directory used to test the explicit local-project scan and the dashboard's temporary
static server. It has no known defects beyond local HTTP/header limitations.

## `local-assets/`

A clean static build tree used to test local-directory scan fidelity: `styles.css`, a 12 KiB
`big.js` that is deliberately served without compression, a module script, `data.json`, `feed.xml`,
`notes.txt`, `bundle.js.map`, `site.webmanifest`, `module.wasm`, and `font.woff2`, `image.avif` with
`clip.mp4`.
The binary files are deterministic placeholder bytes, not decodable fonts or images: they pin the
served MIME type and the compression rule, and the page only fetches them, never renders them.
`mislabelled.html` is the page the MIME audit test scans while a test host serves its assets with
deliberately wrong types. `failing.html` references two missing scripts, so the same-type failure
case has a page to scan.

## Rules

- Do not use these fixtures to claim production performance, security or WCAG conformance.
- Do not add real credentials, cookies, internal URLs or private network addresses.
- Keep browsers and tests isolated from a normal user profile.

## `compressor-0.3.0/`

A real build emitted by WebTimize Compressor 0.3.0 (`webtim, version 0.3.0`), committed as data so
the producer's manifest schema is pinned by an actual artifact instead of a hand-written JSON copy.
Generated on 2026-11-19 with:

    python -m webtim.cli <site> -o <site>/out --hash --manifest manifest.json

The input site had `index.html`, `css/app.css`, `js/main.js` and five images whose names cover a
plain nested path, a space, a percent sign, a hash and non-ASCII text. `manifest.json` (stored-blob sha256
`42c22fab643a5c30ce1e9a50c21a70a7852952eac29c2100c0e5a98c9d4117c5`) records `final` as the raw
filesystem path, exactly as Compressor writes it; Inspector percent-encodes that path itself when it
builds the request URL. The rest of the directory is the build output those assets were copied from.

The manifest is data only: Inspector reads it and fetches the listed files from a static server, and
no Python is needed to run the test. Do not edit it by hand - regenerate with the command above and
keep the manifest and the files together. On Windows checkouts `core.autocrlf` can rewrite the manifest's line endings; the hashed
assets are single-line files, so the sha256 values it records still match the bytes served.

## `compressor-0.3.0-webp/`

A real `--webp` build from the same producer (WebTimize Compressor 0.3.0), committed so the
converted-image shape is pinned by an artifact instead of a hand-written manifest. `--webp` replaces
the source image (there is no `<picture>` fallback), so the converted entry's `original` is the
`img/hero.webp` name - the pre-hash name in the output graph, a file that exists in no input tree -
and the input `img/hero.png` does not appear at all, so that input image yields one entry, under its
converted name. Generated on 2026-11-21 on Windows with Python 3.11.9 and Pillow 13.0.0:

    python -m webtim.cli <site> -o <site>/out --webp --hash --manifest manifest.json

The input site was `index.html` (with `<img src="img/hero.png">`), `css/app.css`, `js/main.js` and a
600x400 smooth-gradient PNG. Only the files the manifest lists are committed, because those are the
only files Inspector fetches: `manifest.json` (stored-blob sha256
`f82daa5dea87de360bdea0a5182ae4aa4ea91001706b6bfcb22ae2365a9bc89f`), `css/app.480ca97a.css`,
`img/hero.5f5a7a92.webp` and `js/main.18f12ee4.js` - each file's digest is the `sha256` its manifest
entry records. Do not edit these by hand; regenerate with the command above and keep the manifest and
the files together.

## `compressor-0.3.0-assets/`

A build emitted by the same producer's real CLI export path, committed so Inspector's manifest reader
is exercised against producer output for a `font/woff2` and an `image/avif` entry, types the older
fixtures do not carry. Generated on 2026-11-21 on Windows with Python 3.11.9 and Pillow 13.0.0:

    python -m webtim.cli <site> -o <site>/out --hash --manifest manifest.json

The input site was `index.html` (linking `css/app.css`, `img/logo.png` and `js/main.js`), a stylesheet
referencing `font/brand.woff2` and `img/photo.avif`, a 1x1 PNG and placeholder WOFF2/AVIF bytes.
Only `manifest.json` and the five files it lists are committed, because those are the only files
Inspector fetches. Do not edit these by hand; regenerate with the command above and keep the
manifest and the files together.

## `compressor-0.3.0-avif-unhashed/`

A real `--avif` build **without** `--hash`, committed so the kept-original conversion path is
pinned by producer output instead of a hand-written manifest. Unlike `--webp`, AVIF is additive:
`img/photo.png` is kept byte for byte as the `<picture>` fallback and `img/photo.avif` is added
beside it, so one source image yields two entries and the stylesheet's `url()` still names the PNG.
Both entries' `original` values are the pre-hash names in the output graph, not input files:
`img/photo.avif` was produced by the conversion, and `img/photo.png` matches the input path only
because the fallback is kept. Only `final` names a file in the published tree. Generated on
2026-11-21 on Windows with Python 3.11.9 and Pillow 13.0.0 (libavif 1.4.2):

    python -m webtim.cli <site> -o <out> --avif --manifest manifest.json

The input site was `index.html` (`<link href="css/app.css" rel="stylesheet">` and
`<img src="img/photo.png" alt="p">`), `css/app.css`
(`.hero { background: url("../img/photo.png") no-repeat; }` then `body{color:red}`), and a
deterministic 150x100 seeded-noise PNG. Building twice produced byte-identical `manifest.json`
(stored-blob sha256 `d8907a260f034e3a2818e94bb770474d775b21bba11e33642764b4998af171d6`),
`index.html`, `css/app.css`, `img/photo.avif` and `img/photo.png`,
so this is not hand-edited evidence. `img/photo.png` is the input image itself,
kept as the fallback; the shipped HTML wraps it in
`<picture><source srcset=img/photo.avif type=image/avif><img src=img/photo.png ...></picture>`.
Only `manifest.json`, the three files it lists and `index.html` are committed. Do not edit these
by hand; regenerate with the command above and keep the manifest and the files together.
