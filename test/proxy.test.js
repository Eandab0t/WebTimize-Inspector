import assert from "node:assert/strict";
import dns from "node:dns";
import http from "node:http";
import net from "node:net";
import { after, before, test } from "node:test";
import { createFixtureServer } from "../fixtures/site-server.js";
import { startValidatingProxy } from "../src/core/proxy.js";
import { UrlPolicy } from "../src/core/url-policy.js";

let fixture;
before(async () => { fixture = await createFixtureServer(); });
after(async () => { if (fixture) await fixture.close(); });

// Answers are returned in order and the last one repeats, so a resolver that changes its mind is
// modelled exactly. The proxy calls `dns.lookup` only through `policy.resolve`, once per request.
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

function proxyGet(proxy, target) {
  return new Promise((resolve, reject) => {
    const address = new URL(proxy.url);
    const request = http.request({
      hostname: address.hostname,
      port: address.port,
      path: target,
      headers: { host: new URL(target).host }
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    request.on("error", reject);
    request.end();
  });
}

function proxyConnect(proxy, target) {
  return new Promise((resolve, reject) => {
    const address = new URL(proxy.url);
    const socket = net.connect(Number(address.port), address.hostname);
    const crlf = String.fromCharCode(13, 10);
    let data = "";
    socket.once("connect", () => socket.write(`CONNECT ${target} HTTP/1.1${crlf}Host: ${target}${crlf}${crlf}`));
    socket.on("data", (chunk) => {
      data += chunk.toString();
      socket.destroy();
      resolve(data);
    });
    socket.on("error", reject);
    socket.setTimeout(3000, () => { socket.destroy(); reject(new Error("proxy connect timeout")); });
  });
}

test("the browser proxy validates HTTP and CONNECT destinations before connecting", async () => {
  const open = await startValidatingProxy({ policy: new UrlPolicy({ allowPrivate: true }) });
  const closed = await startValidatingProxy({ policy: new UrlPolicy() });
  try {
    const response = await proxyGet(open, fixture.url);
    assert.equal(response.status, 200);
    assert.match(response.body, /Controlled audit fixture/);
    const tunnel = await proxyConnect(open, `${fixture.host}:${fixture.port}`);
    assert.match(tunnel, /200 Connection Established/);
    assert.match((await proxyGet(closed, fixture.url)).body, /blocked by Inspector URL policy/);
    assert.match(await proxyConnect(closed, `${fixture.host}:${fixture.port}`), /403 Forbidden/);
    assert.ok(open.stats.httpRequests >= 1);
    assert.ok(open.stats.connections >= 1);
  } finally {
    await open.close();
    await closed.close();
  }
});

test("the validating proxy resolves a hostname once and refuses the answer it would connect to", async () => {
  const seen = [];
  const record = (request) => seen.push(request.headers.host);
  fixture.server.on("request", record);
  const closed = await startValidatingProxy({ policy: new UrlPolicy() });
  const open = await startValidatingProxy({ policy: new UrlPolicy({ allowPrivate: true }) });
  try {
    const target = `http://guard.test:${fixture.port}/`;
    // The gate here is the resolve-time one, not the connection-time one: unlike requestSafe, the
    // proxy never hands a hostname to the socket. It resolves once (`policy.resolve`, proxy.js:42)
    // and connects to the address that answered, so there is no second resolution to rebind.
    // This is the exact error behind the 403 body asserted below.
    const probe = stubDns(["127.0.0.1"]);
    try {
      await assert.rejects(
        () => new UrlPolicy().resolve(target),
        {
          name: "UrlPolicyError",
          code: "PRIVATE_ADDRESS",
          message: "hostname resolves to a blocked address: 127.0.0.1"
        }
      );
      assert.equal(probe.calls(), 1);
    } finally {
      probe.restore();
    }

    // A resolver with a second, different answer ready: each proxy request resolves once and refuses
    // on the answer it would have connected to. Both answers are loopback so no test path can ever
    // start a connection off the machine; the point is the call count, not the second value.
    const guard = stubDns(["127.0.0.1"], ["127.0.0.2"]);
    try {
      const refused = await proxyGet(closed, target);
      assert.equal(refused.status, 403);
      assert.equal(refused.body, "blocked by Inspector URL policy: hostname resolves to a blocked address: 127.0.0.1");
      assert.equal(guard.calls(), 1, "one resolution per request, so no answer can change under the socket");

      const tunnel = await proxyConnect(closed, `guard.test:${fixture.port}`);
      assert.match(tunnel, /^HTTP\/1\.1 403 Forbidden/);
      assert.equal(guard.calls(), 2, "the CONNECT path resolves once per tunnel as well");
      assert.deepEqual(seen, [], "nothing reached the destination");
    } finally {
      guard.restore();
    }

    // Counterfactual: the stub really is the only source of the address, so with a policy that
    // allows it the same request lands on the fixture - which is what makes the absence above
    // meaningful rather than a DNS failure dressed up as a refusal.
    const reachable = stubDns(["127.0.0.1"]);
    try {
      const allowed = await proxyGet(open, target);
      assert.equal(allowed.status, 200);
      assert.match(allowed.body, /Controlled audit fixture/);
      assert.deepEqual(seen, [`guard.test:${fixture.port}`]);
    } finally {
      reachable.restore();
    }
  } finally {
    fixture.server.off("request", record);
    await closed.close();
    await open.close();
  }
});

test("the proxy hands a redirect back unfollowed and re-resolves on each followed hop", async () => {
  const seen = [];
  const record = (request) => seen.push(request.headers.host);
  fixture.server.on("request", record);
  const open = await startValidatingProxy({ policy: new UrlPolicy({ allowPrivate: true }) });
  const guard = stubDns(["127.0.0.1"]);
  try {
    const origin = `http://origin.test:${fixture.port}`;
    const first = await proxyGet(open, `${origin}/redirect`);
    // The 3xx reaches the caller as-is: the proxy copies the status and headers verbatim and never
    // reads `location`, so following it is a new proxy request rather than something it does.
    assert.equal(first.status, 302);
    assert.equal(first.headers.location, "/");
    assert.equal(first.body, "", "no body is synthesised from the destination");
    assert.equal(guard.calls(), 1, "the hop that produced the 3xx resolved once");

    // Following that Location is the browser's next request, so it passes the policy again.
    const second = await proxyGet(open, new URL(first.headers.location, `${origin}/redirect`).href);
    assert.equal(second.status, 200);
    assert.match(second.body, /Controlled audit fixture/);
    assert.equal(guard.calls(), 2, "the followed hop re-entered policy.resolve exactly once");

    const moved = await proxyGet(open, `${origin}/moved-308`);
    assert.equal(moved.status, 308);
    assert.equal(moved.headers.location, "/");
    assert.equal(guard.calls(), 3, "a permanent redirect is passed through on the same per-request gate");
    assert.deepEqual(seen, [
      `origin.test:${fixture.port}`,
      `origin.test:${fixture.port}`,
      `origin.test:${fixture.port}`
    ], "every hop reached the fixture as its own request");
  } finally {
    guard.restore();
    fixture.server.off("request", record);
    await open.close();
  }
});

test("a redirect hop whose hostname resolves to a private address is refused with the resolve-time error", async () => {
  const seen = [];
  const record = (request) => seen.push(request.headers.host);
  fixture.server.on("request", record);
  const open = await startValidatingProxy({ policy: new UrlPolicy({ allowPrivate: true }) });
  const strict = await startValidatingProxy({ policy: new UrlPolicy() });
  const guard = stubDns(["127.0.0.1"]);
  try {
    // Take the hop from a real 3xx that came through the proxy, so the URL tested below is the
    // Location the proxy actually handed the browser rather than one written by hand.
    const redirecting = `http://hop.test:${fixture.port}/redirect`;
    const first = await proxyGet(open, redirecting);
    assert.equal(first.status, 302);
    const hop = new URL(first.headers.location, redirecting).href;
    assert.equal(hop, `http://hop.test:${fixture.port}/`);
    const reachedBefore = seen.length;
    const resolutions = guard.calls();

    // The gate the browser's follow-up request hits. It is the resolve-time one and not the
    // connection-time one: the proxy validates the address it then connects to, so a refused hop
    // is refused before any socket exists rather than by the socket's own lookup.
    await assert.rejects(
      () => new UrlPolicy().resolve(hop),
      {
        name: "UrlPolicyError",
        code: "PRIVATE_ADDRESS",
        message: "hostname resolves to a blocked address: 127.0.0.1"
      }
    );
    assert.equal(guard.calls(), resolutions + 1);

    const refused = await proxyGet(strict, hop);
    assert.equal(refused.status, 403);
    assert.equal(refused.body, "blocked by Inspector URL policy: hostname resolves to a blocked address: 127.0.0.1");
    assert.equal(guard.calls(), resolutions + 2, "the refused hop resolved exactly once");
    assert.deepEqual(seen.slice(reachedBefore), [], "no request reached the private destination");
  } finally {
    guard.restore();
    fixture.server.off("request", record);
    await strict.close();
    await open.close();
  }
});

test("the proxy refuses a hostname resolving to the metadata endpoint, and allowPrivate does not exempt it", async () => {
  const seen = [];
  const record = (request) => seen.push(request.headers.host);
  fixture.server.on("request", record);
  const strict = await startValidatingProxy({ policy: new UrlPolicy() });
  const open = await startValidatingProxy({ policy: new UrlPolicy({ allowPrivate: true }) });
  const guard = stubDns(["169.254.169.254"]);
  try {
    // What this distinguishes from the tests above: those pin the private-address branch and show
    // `allowPrivate` switches it off; this pins the metadata branch, which is checked earlier in
    // the same address loop and is not covered by `allowPrivate` at all. Collapsing the two
    // branches into one would leave every other proxy test green and only fail here.
    // The answer is the metadata endpoint itself, which is never connectable: it is refused during
    // resolution, so no socket is created and no connection can leave the machine.
    const target = "http://metadata.test/latest/meta-data/";
    await assert.rejects(
      () => new UrlPolicy().resolve(target),
      {
        name: "UrlPolicyError",
        code: "METADATA_ADDRESS",
        message: "hostname resolves to a metadata address: 169.254.169.254"
      }
    );
    assert.equal(guard.calls(), 1);

    const refused = await proxyGet(strict, target);
    assert.equal(refused.status, 403);
    assert.equal(refused.body, "blocked by Inspector URL policy: hostname resolves to a metadata address: 169.254.169.254");
    assert.equal(strict.stats.blocked, 1, "the proxy counted the refusal, so it never dialled the endpoint");
    assert.equal(guard.calls(), 2, "the refused request resolved exactly once");

    // The same target through a proxy that allows private addresses: still refused, because the
    // metadata branch runs before the private one and ignores `allowPrivate`.
    const stillRefused = await proxyGet(open, target);
    assert.equal(stillRefused.status, 403);
    assert.equal(stillRefused.body, "blocked by Inspector URL policy: hostname resolves to a metadata address: 169.254.169.254");
    assert.equal(open.stats.blocked, 1);
    assert.equal(guard.calls(), 3, "allowPrivate does not exempt the metadata branch");

    assert.deepEqual(seen, [], "nothing reached the destination");
  } finally {
    guard.restore();
    fixture.server.off("request", record);
    await open.close();
    await strict.close();
  }
});

test("the proxy refuses the literal metadata IP a redirect points at, without ever resolving it", async () => {
  const seen = [];
  const record = (request) => seen.push(request.headers.host);
  fixture.server.on("request", record);
  const open = await startValidatingProxy({ policy: new UrlPolicy({ allowPrivate: true }) });
  const strict = await startValidatingProxy({ policy: new UrlPolicy() });
  const guard = stubDns(["127.0.0.1"]);
  try {
    // The proxy never follows a redirect, so /redirect-private only hands the literal metadata URL
    // back to the caller; the gate fires on the caller's next request to it, which is what is
    // driven here. This is the literal-IP metadata branch, distinct from the literal-IP *private*
    // block (which reports `blocked IP address`) and from the hostname metadata test in bb45eb7
    // (which reports `hostname resolves to a metadata address`): a refactor that collapsed the two
    // metadata messages into one, or that folded this branch into the private one, fails here.
    const redirecting = `http://origin.test:${fixture.port}/redirect-private`;
    const first = await proxyGet(open, redirecting);
    assert.equal(first.status, 302);
    const hop = new URL(first.headers.location, redirecting).href;
    assert.equal(hop, "http://169.254.169.254/latest/meta-data/");
    const reachedBefore = seen.length;
    const resolutions = guard.calls();

    // `net.isIP` path: checked before the private-address branch, and outside the allowPrivate gate.
    await assert.rejects(
      () => new UrlPolicy().resolve(hop),
      {
        name: "UrlPolicyError",
        code: "METADATA_ADDRESS",
        message: "blocked metadata address: 169.254.169.254"
      }
    );
    await assert.rejects(
      () => new UrlPolicy({ allowPrivate: true }).resolve(hop),
      { name: "UrlPolicyError", code: "METADATA_ADDRESS", message: "blocked metadata address: 169.254.169.254" }
    );
    assert.equal(guard.calls(), resolutions, "a literal IP is never sent to the resolver");

    const refused = await proxyGet(strict, hop);
    assert.equal(refused.status, 403);
    assert.equal(refused.body, "blocked by Inspector URL policy: blocked metadata address: 169.254.169.254");
    assert.equal(strict.stats.blocked, 1, "the proxy counted the refusal rather than dialling the endpoint");
    assert.equal(strict.stats.bytes, 0, "no byte of the metadata endpoint was ever relayed");
    assert.equal(guard.calls(), resolutions, "the proxy took the literal-IP path too");

    assert.deepEqual(seen.slice(reachedBefore), [], "nothing reached the metadata destination");
  } finally {
    guard.restore();
    fixture.server.off("request", record);
    await strict.close();
    await open.close();
  }
});
