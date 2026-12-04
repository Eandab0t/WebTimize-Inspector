import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";

// The response header, not our request, decides the decoding. A host may compress a text body
// even when the request asked for identity, so every text consumer decodes from the header.
// An encoding we cannot decode fails closed rather than being scanned as UTF-8.
export function decodeBody(body, headerValue, maxBytes, unsupported = "cannot read the response") {
  const encoding = String(headerValue || "").trim().toLowerCase();
  if (encoding === "" || encoding === "identity") return body;
  const options = { maxOutputLength: maxBytes };
  if (encoding === "gzip" || encoding === "x-gzip") return gunzipSync(body, options);
  if (encoding === "deflate") return inflateSync(body, options);
  if (encoding === "br") return brotliDecompressSync(body, options);
  throw new Error(`unsupported content-encoding "${encoding}": ${unsupported}`);
}
