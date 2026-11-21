import fs from "node:fs";
import { createHash } from "node:crypto";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { requestSafe, UrlPolicy } from "../core/url-policy.js";

// Compressor declares `text/javascript`; servers may answer with the equally valid
// `application/javascript` and usually append `; charset=…`. Compare the MIME essence.
const JS_TYPES = new Set(["text/javascript", "application/javascript", "application/x-javascript", "text/x-javascript"]);

function mimeEssence(value) {
  return String(value || "").split(";")[0].trim().toLowerCase();
}

function typeMatches(expected, actual) {
  const want = mimeEssence(expected);
  // Fail closed: the entry guard already rejects an empty type, and a null here would mean a row
  // that never checked its MIME yet was not counted as a failure.
  if (!want) return false;
  const got = mimeEssence(actual);
  return got === want || (want === "text/javascript" && JS_TYPES.has(got));
}

// A manifest is data the user can edit, so `final` must be a plain relative path: anything that
// could select another origin or leave the deployed root is a manifest error, reported without a
// request. The decoded form is checked too, because the URL parser normalises `%2E%2E/` and a
// server may decode `%2f`. Compressor emits only plain relative paths.
function decodedDotSegments(value) {
  return value.replace(/%2e/gi, ".").replace(/%2f/gi, "/").replace(/%5c/gi, "\\");
}

function isPlainRelativePath(value) {
  if (typeof value !== "string" || value === "") return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return false;
  const unsafe = (path) => path.startsWith("//") || path.includes("\\") || path.split("/").includes("..");
  return !unsafe(value) && !unsafe(decodedDotSegments(value));
}

function failureResult(asset, url, error) {
  return {
    original: asset.original,
    final: asset.final ?? null,
    url,
    status: null,
    hashExpected: asset.sha256 || null,
    hashActual: null,
    hashMatch: false,
    typeExpected: asset.type || null,
    typeActual: null,
    typeMatch: false,
    contentEncoding: null,
    cacheControl: null,
    error
  };
}

// Servers compress text assets, either because the request advertised gzip/br (requestSafe sends
// `accept-encoding: gzip, deflate, br`) or on their own initiative. The manifest digest is over the
// file's bytes, so the digest is computed from the decoded body: hashing the transfer representation
// reported a correctly deployed CSS or JS asset as a hash mismatch. The response header, not our
// request, decides the decoding, so a host that compresses anyway is handled the same way. An
// encoding we cannot decode fails closed - comparing encoded bytes would be a guess either way.
// `contentEncoding` stays the header value, so a decoded response is never reported as identity.
function decodeBody(body, headerValue, maxBytes) {
  const encoding = String(headerValue || "").trim().toLowerCase();
  if (encoding === "" || encoding === "identity") return body;
  const options = { maxOutputLength: maxBytes };
  if (encoding === "gzip" || encoding === "x-gzip") return gunzipSync(body, options);
  if (encoding === "deflate") return inflateSync(body, options);
  if (encoding === "br") return brotliDecompressSync(body, options);
  throw new Error(`unsupported content-encoding "${encoding}": cannot verify the digest`);
}

export async function verifyManifest(manifestPath, baseUrl, {
  allowPrivate = false,
  timeoutMs = 15_000,
  maxBytes = 20 * 1024 * 1024
} = {}) {
  const text = fs.readFileSync(manifestPath, "utf8");
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch (error) {
    // A manifest is editable data: unparsable input must name itself instead of surfacing a bare
    // parser message that could describe any file.
    throw new Error(`unsupported manifest: not valid JSON (${error.message})`);
  }
  // `null` and arrays are valid JSON but not a manifest, and reading a property from them used to
  // raise a TypeError rather than this explicit error.
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)
      || manifest.schema_version !== 1 || !Array.isArray(manifest.assets)) {
    throw new Error("unsupported manifest: expected schema_version 1 and an assets array");
  }
  // The declared digest contract is data too. Compressor's `_manifest` emits hash_algorithm
  // "sha256" and hash_length 8 (the truncated filename hash), and every entry carries the full
  // 64-hex sha256 of its shipped bytes. Inspector computes sha256 and compares that full digest, so
  // an algorithm it cannot compute - or a name-hash width that cannot be a sha256 hex prefix - is
  // refused here, before any request, instead of one misleading digest failure per asset.
  if (manifest.hash_algorithm !== undefined && manifest.hash_algorithm !== "sha256") {
    throw new Error(`unsupported manifest: hash_algorithm ${JSON.stringify(manifest.hash_algorithm)} is not sha256`);
  }
  const hashLength = manifest.hash_length;
  if (hashLength !== undefined && !(Number.isInteger(hashLength) && hashLength >= 1 && hashLength <= 64)) {
    throw new Error(`unsupported manifest: hash_length ${JSON.stringify(hashLength)} is not 1-64 sha256 hex characters`);
  }
  const policy = new UrlPolicy({ allowPrivate });
  const base = policy.parse(baseUrl);
  await policy.resolve(base.href);
  const results = [];
  for (const asset of manifest.assets) {
    if (!asset || typeof asset !== "object" || Array.isArray(asset)) {
      // An entry that is not an object cannot be validated or fetched. Count it as a failure rather
      // than throwing a TypeError that aborts the whole run without a row.
      results.push({
        original: null,
        final: null,
        url: null,
        status: null,
        hashExpected: null,
        hashActual: null,
        hashMatch: false,
        typeExpected: null,
        typeActual: null,
        typeMatch: false,
        contentEncoding: null,
        cacheControl: null,
        error: "invalid manifest entry: expected an object"
      });
      continue;
    }
    if (!isPlainRelativePath(asset.final)) {
      results.push(failureResult(asset, null, 'invalid manifest entry: "final" must be a plain relative path'));
      continue;
    }
    // A digest that is absent, empty or not 64 lowercase hex characters cannot prove the bytes,
    // so it is an invalid entry rather than an unverified pass: `hashMatch: null` used to read as
    // success because the failure count only counts `hashMatch === false`.
    const expectedHash = asset.sha256;
    if (typeof expectedHash !== "string" || !/^[0-9a-f]{64}$/.test(expectedHash)) {
      results.push(failureResult(asset, null, 'invalid manifest entry: "sha256" must be a 64-character lowercase hex digest'));
      continue;
    }
    // `type` is part of schema version 1, so an entry without it cannot have its MIME checked, and
    // the failure count only counts `typeMatch === false`, so it has to be an invalid entry.
    if (typeof asset.type !== "string" || mimeEssence(asset.type) === "") {
      results.push(failureResult(asset, null, 'invalid manifest entry: "type" must be a MIME type string'));
      continue;
    }
    // `final` is a file path, not a URL: `%`, `#` and `?` in a name belong to the filename
    // (Compressor emits such names), so encode them rather than let a server decode a `%XX` into
    // a different name or the URL parser read a fragment/query.
    const urlPath = String(asset.final).replace(/%/g, "%25").replace(/[#?]/g, (char) => (char === "#" ? "%23" : "%3F"));
    const url = new URL(urlPath, base).href;
    try {
      const response = await requestSafe(url, { policy, timeoutMs, maxBytes });
      const contentEncoding = response.headers["content-encoding"] || null;
      let decoded;
      try {
        decoded = decodeBody(response.body, contentEncoding, maxBytes);
      } catch (error) {
        // The response arrived; only the decoding failed. No digest verdict is invented, but the row
        // keeps the status, size and encoding that were actually sent, so it cannot read as a request
        // that never got a response.
        results.push({
          ...failureResult(asset, url, error.message),
          status: response.status,
          bytes: response.bytes,
          contentEncoding
        });
        continue;
      }
      const actualHash = createHash("sha256").update(decoded).digest("hex");
      const contentType = String(response.headers["content-type"] || "").toLowerCase();
      results.push({
        original: asset.original,
        final: asset.final,
        url,
        status: response.status,
        bytes: response.bytes,
        hashExpected: expectedHash,
        hashActual: actualHash,
        hashMatch: actualHash === expectedHash,
        typeExpected: asset.type,
        typeActual: contentType || null,
        typeMatch: typeMatches(asset.type, contentType),
        contentEncoding,
        cacheControl: response.headers["cache-control"] || null,
        error: null
      });
    } catch (error) {
      results.push(failureResult(asset, url, error.message));
    }
  }
  const failures = results.filter((result) => result.error || result.status >= 400 || result.hashMatch === false || result.typeMatch === false);
  return {
    schemaVersion: 1,
    tool: "webtim-inspector",
    checkedAt: new Date().toISOString(),
    manifest: manifestPath,
    baseUrl: base.href,
    assets: results,
    summary: { total: results.length, failures: failures.length },
    limitations: [
      "Verification checks the manifest against bytes served at the supplied base URL. It does not prove that a deployment used this manifest.",
      "A 200 response is not proof that a CDN is serving every edge location or that the asset was not later replaced."
    ]
  };
}
