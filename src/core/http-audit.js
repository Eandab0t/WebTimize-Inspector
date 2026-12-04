import { decodeBody } from "./decode.js";
import { requestSafe } from "./url-policy.js";

function header(headers, name) {
  return headers?.[name.toLowerCase()] ?? null;
}

function parseCookies(raw) {
  if (!raw) return [];
  const values = Array.isArray(raw) ? raw : [raw];
  return values.map((value) => {
    const [pair, ...attributes] = String(value).split(";").map((part) => part.trim());
    const [name] = pair.split("=");
    const lower = attributes.map((attribute) => attribute.toLowerCase());
    return {
      name,
      secure: lower.includes("secure"),
      httpOnly: lower.includes("httponly"),
      sameSite: attributes.find((attribute) => /^samesite=/i.test(attribute))?.split("=")[1] || null,
      hasExpiry: lower.some((attribute) => /^(max-age|expires)=/.test(attribute))
    };
  });
}

function safeHeaders(headers) {
  const selected = {};
  for (const name of [
    "content-type",
    "content-encoding",
    "cache-control",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-frame-options",
    "server",
    "x-powered-by",
    "location"
  ]) {
    if (headers?.[name] !== undefined) selected[name] = headers[name];
  }
  return selected;
}

async function optionalText(url, policy, { timeoutMs, maxBytes }) {
  try {
    // Ask for identity, but decode from the response header too: a host may compress anyway.
    // Scanning encoded bytes reported an empty sitemap (and a false `seo.sitemap-without-loc`).
    const limit = Math.min(maxBytes, 512 * 1024);
    const result = await requestSafe(url, {
      policy,
      timeoutMs,
      maxBytes: limit,
      headers: { "accept-encoding": "identity" }
    });
    const contentType = header(result.headers, "content-type");
    try {
      const text = decodeBody(
        result.body,
        header(result.headers, "content-encoding"),
        limit,
        "cannot read the response as text"
      ).toString("utf8").slice(0, 256 * 1024);
      return { url: result.url, status: result.status, contentType, text, error: null };
    } catch (error) {
      return { url: result.url, status: result.status, contentType, text: null, error: error.message };
    }
  } catch (error) {
    return { url, status: null, contentType: null, text: null, error: error.message };
  }
}

export async function inspectHttp(url, policy, {
  timeoutMs = 15_000,
  maxBytes = 5 * 1024 * 1024
} = {}) {
  const started = Date.now();
  try {
    const result = await requestSafe(url, { policy, timeoutMs, maxBytes });
    const finalUrl = result.url;
    const origin = new URL(finalUrl).origin;
    let body = null;
    let bodyError = null;
    try {
      body = decodeBody(
        result.body,
        header(result.headers, "content-encoding"),
        maxBytes,
        "cannot read the response body"
      );
    } catch (error) {
      // Do not hand encoded bytes to the HTML-link fallback: it would parse binary as text and
      // silently discover nothing. The browser crawl remains usable; this is a coverage limitation.
      bodyError = error.message;
    }
    const [robots, sitemap] = await Promise.all([
      optionalText(new URL("/robots.txt", origin).href, policy, { timeoutMs, maxBytes }),
      optionalText(new URL("/sitemap.xml", origin).href, policy, { timeoutMs, maxBytes })
    ]);
    return {
      ok: true,
      requestedUrl: url,
      finalUrl,
      status: result.status,
      durationMs: Date.now() - started,
      redirects: result.redirects,
      headers: safeHeaders(result.headers),
      rawHeaders: result.headers,
      cookies: parseCookies(result.headers["set-cookie"]),
      tls: result.tls,
      body,
      bodyError,
      contentType: header(result.headers, "content-type"),
      robots,
      sitemap,
      error: null
    };
  } catch (error) {
    return {
      ok: false,
      requestedUrl: url,
      finalUrl: null,
      status: null,
      durationMs: Date.now() - started,
      redirects: [],
      headers: {},
      rawHeaders: {},
      cookies: [],
      tls: null,
      body: null,
      bodyError: null,
      contentType: null,
      robots: null,
      sitemap: null,
      error: { code: error.code || "REQUEST_FAILED", message: error.message }
    };
  }
}
