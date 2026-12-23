import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  createPoppy,
  parseOptions,
  PoppyConfigError,
  type HttpsUrl,
  type PoppyOptions,
} from "../src/index.ts";
import * as scopes from "./fixtures/scopes.ts";

const organization = { name: "Ex", domain: "example.test" };
const oauth = { issuer: "https://auth.example.test" };
const join = "https://example.test/join";
const web = { browser_session_endpoint: join };
const vectors = new URL(
  "../../../integrations/poppy-conformance/vectors/config-vectors.json",
  import.meta.url,
);
const shared: { id: string; valid: boolean; config: unknown }[] = JSON.parse(
  readFileSync(vectors, "utf8"),
).vectors;
assert.ok(shared.length >= 50);
for (const { id, valid, config } of shared) {
  test(`conformance: ${id}`, () => {
    if (valid) assert.doesNotThrow(() => createPoppy(config));
    else assert.throws(() => createPoppy(config), PoppyConfigError);
  });
}

const v1 = [{ version: "1" }];
const ucp = (domain: string) => ({
  protocols: [{ type: "ucp", endpoint: `https://${domain}/.well-known/ucp`, description: "d" }],
});
const chat = (suffix: string) => ({
  protocols: [{ type: "poppy", endpoint: `https://example.test/chat${suffix}`, description: "d" }],
});
const link = (url: string) => ({ supported_versions: { "2.0": url } });
const cases: [string, boolean, object][] = [
  [
    "operations v1 endpoint without join",
    true,
    { extensions: { operations: [{ version: "1", endpoint: "https://example.test/ops" }] } },
  ],
  ["extension version zero", false, { extensions: { links: [{ version: "0" }] } }],
  ["padded major version", false, { supported_versions: { "01.0": "https://example.test/v" } }],
  ["localhost suffix", false, { organization: { ...organization, domain: "shop.localhost" } }],
  ["invalid A-label", false, { organization: { ...organization, domain: "xn--a.test" } }],
  ["IP extension prefix", false, { extensions: { "1.2.3.4/x": v1 } }],
  ["uppercase extension prefix", false, { extensions: { "Example.com/x": v1 } }],
  ["missing UCP declaration", false, { agent: ucp(organization.domain) }],
  ["cross-host UCP", false, { agent: ucp("other.test"), extensions: { ucp: v1 } }],
  ["UCP v2", false, { agent: ucp(organization.domain), extensions: { ucp: [{ version: "2" }] } }],
  [
    "UCP v2 alongside v1",
    true,
    { agent: ucp(organization.domain), extensions: { ucp: [{ version: "2" }, ...v1] } },
  ],
  ["Poppy endpoint with trailing slash", false, { agent: chat("/") }],
  ["Poppy endpoint with query", false, { agent: chat("?a=1") }],
  [
    "disabled sign-in with scopes",
    false,
    { oauth: { ...oauth, disabled: true, scopes_supported: ["a"] } },
  ],
  ["empty scopes", true, { oauth: { ...oauth, scopes_supported: [] } }],
  [
    "extra mediated field key",
    false,
    {
      oauth,
      extensions: {
        "mediated-sign-in": [
          {
            version: "1",
            scopes: ["a"],
            fields: [{ name: "pin", label: "PIN", secret: true, hint: "x" }],
          },
        ],
      },
    },
  ],
  ["unscoped without scope description", true, { oauth, web: { ...web, unscoped: true } }],
  ["separate slash-suffixed version", true, link("https://example.test/.well-known/poppy.json/")],
  ["literal encoded version URL", true, link("https://example.test/.well-known/%70oppy.json")],
  ["version shadows join", false, { web, ...link(join) }],
  ["disabled", true, { enabled: false }],
  ["managed issuerless metadata", true, { manageOAuthRoute: true }],
  ["space before extension version", false, { extensions: { links: [{ version: " 1" }] } }],
  ["module namespace scopes", true, { oauth: { ...oauth, scopes } }],
  [
    "getter logo",
    true,
    {
      organization: {
        ...organization,
        get logo_uri() {
          return "https://example.test/l.png";
        },
      },
    },
  ],
  [
    "class organization",
    true,
    {
      organization: new (class {
        name = "Ex";
        domain = "example.test";
      })(),
    },
  ],
  [
    "undefined optional extension key",
    true,
    { extensions: { links: [{ version: "1", x: undefined }] } },
  ],
  [
    "undefined nested JSON property",
    false,
    { extensions: { links: [{ version: "1", x: { y: undefined } }] } },
  ],
];
for (const [name, valid, options] of cases) {
  test(`adapter agreement: ${name}`, () => {
    const parse = () => createPoppy({ organization, ...options });
    if (valid) assert.doesNotThrow(parse);
    else assert.throws(parse, PoppyConfigError);
  });
}

test("disabled sign-in keeps issuer metadata but cannot advertise scopes", () => {
  const disabled = { ...oauth, disabled: true };
  const config = parseOptions({ organization, oauth: { ...disabled, scopes_supported: [] } });
  assert.equal(config.document.auth?.issuer, oauth.issuer);
  const scopes = { read: "Read" };
  const scope_hints = { read: { changes: "none", personal_data: false } };
  const cases: [string, object][] = [
    ["oauth.scopes", { oauth: { ...disabled, scopes } }],
    ["oauth.scope_hints", { oauth: { ...disabled, scope_hints } }],
    ["auth.scopes", { oauth: disabled, auth: { scopes } }],
    ["auth.scope_hints", { oauth: disabled, auth: { scope_hints } }],
    ["oauth.scopes_supported", { oauth: { ...disabled, scopes_supported: ["read"] } }],
  ];
  for (const [field, options] of cases)
    assert.throws(() => parseOptions({ organization, ...options }), {
      name: "PoppyConfigError",
      field,
    });
});

test("version links identify distinct documents without losing query or reserved escapes", () => {
  const versions = (a: string, b: string) =>
    parseOptions({ organization, supported_versions: { "0.3": a, "0.4": b } });
  const url = "https://example.test/old";
  for (const alias of [url, url + "?", "https://EXAMPLE.TEST/%6Fld"])
    assert.throws(() => versions(url, alias), {
      name: "PoppyConfigError",
      field: "supported_versions.0.4",
    });
  assert.throws(() => versions("https://example.test/?q='", "https://example.test/?q=%27"), {
    name: "PoppyConfigError",
    field: "supported_versions.0.4",
  });
  versions(url + "?v=3", url + "?v=4");
  versions(url + "%2F", url + "/");
  versions(url + "'", url + "%27");
});

test("configuration errors identify the exact array item", () => {
  const cases: [string, object][] = [
    ["agent.protocols[0].type", { agent: ucp(organization.domain) }],
    ["apis[1].url", { apis: [{ type: "mcp", url: join, description: "Read" }, { url: "/" }] }],
    ["extensions.links[1].version", { extensions: { links: [...v1, ...v1] } }],
    ["oauth.scopes_supported[1]", { oauth: { ...oauth, scopes_supported: ["read", "bad token"] } }],
  ];
  for (const [field, options] of cases)
    assert.throws(() => parseOptions({ organization, ...options }), {
      name: "PoppyConfigError",
      field,
    });
});

test("extension values cannot silently lose non-JSON objects", () => {
  for (const extra of [new Date(), new Map(), new Set()]) {
    const extensions = { links: [{ version: "1", extra }] };
    assert.throws(() => parseOptions({ organization, extensions }), {
      name: "PoppyConfigError",
      field: "extensions.links[0].extra",
    });
  }
});

test("the returned public declarations are immutable validated snapshots", () => {
  const labels = ["a"];
  const api = { type: "mcp", url: "https://example.test/mcp", description: "Read" } as const;
  const input = {
    organization,
    apis: [api],
    oauth,
    extensions: { links: [{ version: "1", labels }] },
  } satisfies PoppyOptions;
  const config = parseOptions(input);
  const issuer: HttpsUrl | undefined = config.document.auth?.issuer;
  const url: HttpsUrl | undefined = config.document.apis?.[0]?.url;
  assert.equal(issuer, oauth.issuer);
  assert.equal(url, api.url);
  labels.push("b");
  assert.throws(() => {
    // @ts-expect-error Parsed URLs are also readonly at compile time.
    config.document.apis![0]!.url = api.url;
  }, TypeError);
  assert.deepEqual(JSON.parse(JSON.stringify(config.document.extensions)), {
    links: [{ version: "1", labels: ["a"] }],
  });
});

test("rejects ambiguous or lossy URLs and invalid cross-field combinations", () => {
  for (const issuer of [
    "https://example.test:443",
    "https://0x7f.1",
    "https://example.test/a/%2e./b",
    "https://example.test/%",
    "https://example.test?",
    "https://example.test#",
    ["https://example.test"],
  ])
    assert.throws(() => parseOptions({ organization, oauth: { issuer } }), {
      name: "PoppyConfigError",
      field: "oauth.issuer",
    });
  for (const options of [
    { auth: {} },
    { supabaseUrl: "https://example.test/x" },
    { supabaseUrl: "https://example.test", oauth },
    { oauth: { ...oauth, resourcePaths: ["//evil.test"] } },
    { oauth: { ...oauth, resourcePaths: ["/a?b"] } },
    { oauth: { ...oauth, scopes_supported: ["a"] }, manageOAuthRoute: false },
    { extensions: { "browser-control": v1 } },
    { extensions: { operations: [{ version: "3", endpoint: join }] } },
    { extensions: { "mediated-sign-in": v1 } },
    { extensions: { links: [...v1, ...v1] } },
    { web, ...link(`${join}/authorize`) },
    link("https://example.test/.well-known/poppy.json?q=1"),
    link("https://else.test/x"),
    { web: { browser_session_endpoint: "https://example.test/.well-known/poppy.json" } },
  ])
    assert.throws(() => parseOptions({ organization, ...options }), PoppyConfigError);
});
