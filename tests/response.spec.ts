import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createPoppy,
  createResponder,
  discoveryPath,
  metadataPath,
  parseOptions,
  type PoppyOptions,
} from "../src/index.ts";

const host = "example.test";
const origin = `https://${host}`;
const organization = { name: "Shop", domain: host };
const issuer = "https://auth.example.test/tenant/";
const request = (path: string, init?: RequestInit) => new Request(origin + path, init);
const guest = createPoppy({ organization });

test("managed resource identifiers must match exactly and leave join authorization to the app", () => {
  for (const url of ["https://EXAMPLE.test/mcp", origin + "/", origin + "/mcp?a=b"]) {
    const apis = [{ type: "mcp", url, description: "Search" }];
    assert.throws(() => createPoppy({ organization, oauth: { issuer }, apis }), /managed MCP/);
    assert.doesNotThrow(() =>
      createPoppy({ organization, oauth: { issuer }, apis, manageOAuthRoute: false }),
    );
  }
  assert.throws(
    () =>
      createPoppy({
        organization,
        oauth: { issuer, resourcePaths: ["/join/authorize"] },
        web: { browser_session_endpoint: origin + metadataPath + "/join" },
      }),
    /browser_session_endpoint/,
  );
});

test("the app keeps unrelated paths and can delegate or explicitly reserve metadata", () => {
  for (const path of ["/", discoveryPath + "/", metadataPath, metadataPath + "/mcp"])
    assert.equal(guest.fetch(request(path)), undefined);
  const delegated = createPoppy({ organization, oauth: { issuer }, manageOAuthRoute: false });
  assert.equal(delegated.fetch(request(metadataPath)), undefined);
  const managed = createPoppy({ organization, manageOAuthRoute: true });
  assert.equal(managed.fetch(request(metadataPath))?.status, 404);
  const off = createPoppy({ organization, enabled: false, oauth: { issuer } });
  for (const path of off.paths) assert.equal(off.fetch(request(path))?.status, 404);
});

test("same-host MCP and explicit paths have distinct resource identifiers, not discovery URLs", async () => {
  const config = parseOptions({
    organization,
    hosts: [host, "shop.test:8443"],
    oauth: {
      issuer,
      scopes_supported: ["read", "read"],
      scopes: { read: "Read orders" },
      resourcePaths: ["/v1/orders"],
    },
    apis: [
      { type: "mcp", url: origin + "/mcp", description: "Search" },
      { type: "mcp", url: "https://else.test/external", description: "Pay" },
      { type: "openapi", url: origin + "/schema", description: "Browse" },
    ],
  } satisfies PoppyOptions);
  const handler = createResponder(config);
  assert.deepEqual(handler.paths, [
    discoveryPath,
    metadataPath,
    metadataPath + "/v1/orders",
    metadataPath + "/mcp",
  ]);
  for (const path of ["", "/mcp", "/v1/orders"]) {
    const response = handler.fetch(request(metadataPath + path));
    assert.deepEqual(await response?.json(), {
      resource: origin + path,
      authorization_servers: [issuer],
      scopes_supported: ["read"],
    });
  }
  const other = "https://shop.test:8443";
  assert.equal(handler.fetch(new Request(other + metadataPath + "/mcp"))?.status, 404);
  assert.deepEqual(await handler.fetch(new Request(other + metadataPath))?.json(), {
    resource: other,
    authorization_servers: [issuer],
    scopes_supported: ["read"],
  });
  const doc = await handler.fetch(new Request(other + discoveryPath))?.json();
  assert.deepEqual(doc.organization, { name: "Shop", domain: "shop.test:8443" });
  assert.deepEqual(doc.auth, { issuer, scopes: { read: "Read orders" } });
});

test("Fetch rejects disagreeing authorities and ignores forwarding headers", async () => {
  const handler = createPoppy({ organization, hosts: [host, "other.test"] });
  for (const value of ["other.test", host + ", " + host, host + ":8443:443", "", host + "."])
    assert.equal(handler.fetch(request(discoveryPath, { headers: { host: value } }))?.status, 404);
  const res = handler.fetch(
    request(discoveryPath + "?lang=en", {
      headers: { host: "EXAMPLE.TEST:443", "x-forwarded-host": "other.test" },
    }),
  );
  assert.deepEqual(await res?.json(), { protocol_version: "1.0", organization, web: {} });
  for (const value of [[host, host], null, "K.example", "bad.test"]) {
    assert.equal(handler.respond({ path: discoveryPath, host: value, method: "GET" })?.status, 404);
  }
  assert.equal(
    handler.respond({ path: discoveryPath, host: [host], method: "GET", authority: "other.test" })
      ?.status,
    404,
  );
});

test("flat and Fetch responses agree on status, body and cache policy", async () => {
  for (const [method, ifMatch, ifNoneMatch, status] of [
    ["GET", "*", '"old"', 200],
    ["HEAD", "*", "", 200],
    ["GET", "*", "*", 304],
    ["GET", '"old"', "*", 412],
    ["HEAD", '"old"', "", 412],
    ["POST", "*", "*", 405],
  ] as const) {
    const flat = guest.respond({ path: discoveryPath, method, host, ifMatch, ifNoneMatch })!;
    const res = guest.fetch(
      request(discoveryPath, {
        method,
        headers: { "if-match": ifMatch, "if-none-match": ifNoneMatch },
      }),
    )!;
    assert.equal(flat.status, status);
    assert.equal(res.status, status);
    assert.equal(res.headers.get("vary"), "Host");
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("allow"), status === 405 ? "GET, HEAD" : null);
    assert.equal(res.body === null, method === "HEAD" || status === 304);
    assert.equal(await res.text(), flat.body ?? "");
  }
});

test("Supabase project origins and split Payload scope declarations", async () => {
  const project = createPoppy({
    organization,
    supabaseUrl: "https://project.supabase.co/",
  } satisfies PoppyOptions);
  assert.equal(
    (await project.fetch(request(discoveryPath))?.json()).auth.issuer,
    "https://project.supabase.co/auth/v1",
  );
  const payload = createPoppy({
    organization,
    oauth: { issuer, scopes_supported: ["base"] },
    auth: { scopes: { read: "Read orders" } },
    web: { unscoped: true, browser_session_endpoint: origin + "/join" },
    extensions: {
      "mediated-sign-in": [
        { version: "1", scopes: ["pay"], fields: [{ name: "pin", label: "PIN", secret: true }] },
      ],
    },
  } satisfies PoppyOptions);
  assert.equal(payload.config.join?.path, "/join");
  const meta = await payload.fetch(request(metadataPath))?.json();
  assert.deepEqual(meta.scopes_supported, ["base", "read", "poppy:browser-sign-in", "pay"]);
  assert.match(
    (await payload.fetch(request(discoveryPath))?.json()).auth.scopes["poppy:browser-sign-in"],
    /full account access/,
  );
});
