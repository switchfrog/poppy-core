import assert from "node:assert/strict";
import { test } from "node:test";
import { createResponder, discoveryPath, metadataPath, parseOptions } from "../src/index.ts";

const organization = { name: "Shop", domain: "example.test" };
const issuer = "https://auth.example.test";

test("root-only adapters preserve MCP URLs without claiming child metadata routes", () => {
  const apis = ["https://example.test/", "https://example.test/mcp?catalog=1"].map((url) => ({
    type: "mcp",
    url,
    description: "Catalog",
  }));
  const options = { organization, oauth: { issuer }, apis };
  const policy = { rootOnly: true };
  const config = parseOptions(options, policy);
  assert.deepEqual(config.document.apis, apis);
  assert.deepEqual(createResponder(config).paths, [discoveryPath, metadataPath]);
  assert.throws(() => parseOptions(options), /managed MCP/);
  assert.throws(
    () => parseOptions({ ...options, oauth: { issuer, resourcePaths: ["/orders"] } }, policy),
    /resourcePaths/,
  );
});

test("paused issuer metadata scopes do not grant sign-in capabilities", async () => {
  const oauth = { issuer, disabled: true, scopes_supported: ["catalog"] };
  const options = { organization, oauth };
  const policy = { allowPausedScopes: true };
  const handler = createResponder(parseOptions(options, policy));
  const response = handler.fetch(new Request("https://example.test" + metadataPath));
  assert.deepEqual((await response?.json()).scopes_supported, ["catalog"]);
  assert.deepEqual(handler.config.document.auth?.disabled, true);
  assert.throws(() => parseOptions(options), /scopes_supported/);
  const agent = {
    protocols: [
      {
        type: "poppy",
        endpoint: "https://example.test/agent",
        access: "signed_in",
        description: "Help",
      },
    ],
  };
  assert.throws(() => parseOptions({ ...options, agent }, policy), /signed_in/);
  const extensions = {
    "mediated-sign-in": [
      { version: "1", fields: [{ name: "pin", label: "PIN", secret: true }], scopes: ["catalog"] },
    ],
  };
  assert.throws(() => parseOptions({ ...options, extensions }, policy), /mediated-sign-in/);
});
