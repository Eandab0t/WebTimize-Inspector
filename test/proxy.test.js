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
      response.on("end", () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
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
