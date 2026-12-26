# poppy-core

Serve [Personal Agent Protocol (Poppy 1.0)](https://personalagentprotocol.org/docs/1.0/spec) discovery (`/.well-known/poppy.json`) and [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) OAuth protected-resource metadata (`/.well-known/oauth-protected-resource`) from any Web `fetch` runtime or TypeScript server adapter.

A static `poppy.json` in `public/` leaks production metadata on preview URLs, and SPA catch-alls often answer missing OAuth metadata routes with `200 text/html` where agents expect a JSON `404`. `poppy-core` validates your public declarations once at startup, prebuilds the JSON per allowed host, and leaves every other route to your app. Zero runtime dependencies, dual ESM and CommonJS, for Cloudflare Workers, Bun, Deno, and Node.js 18.17+ (building and testing this package requires Node.js 22.18+).

```sh
npm install poppy-core
```

## Standalone Fetch

Compile once at startup. `poppy.fetch(request)` returns a `Response` on managed paths and `undefined` everywhere else:

```ts
import { createPoppy, type PoppyOptions } from "poppy-core";

const poppy = createPoppy({
  organization: { name: "Example", domain: "example.com" },
  manageOAuthRoute: true,
} satisfies PoppyOptions);

const res = poppy.fetch(new Request("https://example.com/.well-known/poppy.json"));
console.log(res?.status, await res?.json());
// 200 { protocol_version: "1.0", organization: { name: "Example", domain: "example.com" }, web: {} }
```

In a Worker, Bun, or Deno entry point, fall through on `undefined`: `return poppy.fetch(request) ?? app.fetch(request)`. Everything in `PoppyOptions` is public metadata, so never put secrets in it.

`organization.domain` (or `hosts: ["example.com", "shop.example.com:8443"]`) must be a dotted hostname or canonical IPv4 address without `https://`, a path, or `:443` (`localhost` and `0.0.0.0` are rejected). `poppy.fetch` requires `request.url`'s authority and any `Host` header to agree, stripping default `:443` and ignoring `X-Forwarded-Host` / `Forwarded`. Unlisted or mismatched hosts get a non-cacheable JSON `404`.

`manageOAuthRoute` defaults to `false` without an issuer and `true` when `oauth` or `supabaseUrl` is set. Passing `manageOAuthRoute: true` without an issuer claims `/.well-known/oauth-protected-resource` for a JSON `404` (`{"error":"not_found"}`) instead of an HTML fallback; set `manageOAuthRoute: false` if your app already serves RFC 9728 metadata.

## APIs, MCP, and OAuth

Point `apis` at your OpenAPI or MCP endpoints and `oauth.issuer` at your authorization server:

```ts
import { createPoppy, type PoppyOptions } from "poppy-core";

export const poppy = createPoppy({
  organization: { name: "Example", domain: "example.com" },
  apis: [
    { type: "openapi", url: "https://api.example.com/openapi.json", description: "Look up orders" },
    { type: "mcp", url: "https://example.com/mcp", description: "Search the catalog" },
  ],
  oauth: {
    issuer: "https://auth.example.com",
    scopes_supported: ["orders:read"],
    scopes: { "orders:read": "Read your order history" },
    scope_hints: { "orders:read": { changes: "none", personal_data: true } },
    resourcePaths: ["/v1/orders"],
  },
} satisfies PoppyOptions);
```

Alongside `/.well-known/poppy.json` and `/.well-known/oauth-protected-resource`, managed metadata automatically serves `/.well-known/oauth-protected-resource/mcp` for same-host `mcp` APIs (plus any `oauth.resourcePaths` such as `/.well-known/oauth-protected-resource/v1/orders`). When `manageOAuthRoute` is `true`, same-host MCP URLs must use a lowercase host with no query string and no trailing slash at the root (`https://example.com` or `https://example.com/mcp`).

`poppy-core` only publishes metadata; your services still issue and verify tokens. Your authorization server's metadata must list each protected resource URL (such as `https://example.com`, no trailing slash) in `protected_resources`. Set `oauth.disabled: true` to keep issuer identity published while adding `auth.disabled: true` to `poppy.json`, or `enabled: false` to return JSON `404` on all managed paths. `web`, `agent`, `tasks`, `extensions`, and `supported_versions` follow `PoppyOptions`.

## Server adapters

Non-Fetch frameworks and `node:http` servers use `respond()`, `paths`, and `staleHeaders`:

```ts
import { createServer } from "node:http";
import { createPoppy, staleHeaders, type PoppyOptions } from "poppy-core";

const poppy = createPoppy({
  organization: { name: "Example", domain: "example.com" },
  manageOAuthRoute: true,
} satisfies PoppyOptions);

export const server = createServer((req, res) => {
  const url = req.url ?? "/";
  const abs = /^https?:\/\//i.test(url) && URL.canParse(url) ? new URL(url) : null;
  const host = req.headersDistinct.host;
  const http80 = abs?.protocol === "http:" && host?.length === 1 && host[0]?.toLowerCase() === `${abs.host}:80`;
  const hit = poppy.respond({
    path: abs ? abs.pathname : url.startsWith("/") ? (url.split("?", 1)[0] ?? "/") : url,
    method: req.method ?? "GET",
    host,
    authority: abs && !http80 ? abs.host : undefined,
    ifMatch: req.headers["if-match"],
    ifNoneMatch: req.headers["if-none-match"],
  });
  if (!hit) return res.writeHead(200).end("app route\n");

  for (const name of staleHeaders) res.removeHeader(name);
  res.writeHead(hit.status, hit.headers).end(hit.body ?? undefined);
});
```

Pass the exact pathname without a query string (don't run origin-form `//evil.test/...` through `new URL(req.url, base)`). Pass all distinct `Host` values (`req.headersDistinct.host`) so duplicate headers fail closed to `404`, ignore `X-Forwarded-Host` / `Forwarded`, and supply transport-level URL or HTTP/2 `:authority` as `authority` when available.

Managed responses return `200`, `304` (`If-None-Match: *`), `404`, `405` (with `Allow: GET, HEAD`), or `412` (non-`*` `If-Match`) with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `Vary: Host`. On frameworks that merge upstream headers, strip `staleHeaders` and append `Host` to any existing `Vary` value rather than overwriting `Vary: Origin`. Explicit routers can mount `poppy.paths` (`discoveryPath` and `metadataPath` are also exported).

Two-stage integrations can call `const config = parseOptions(raw)` at build or startup time and pass `config` to `createResponder(config)` at runtime. Parsing returns deeply frozen `ParsedOptions` or throws `PoppyConfigError` with `err.field` and `err._tag`.

Framework adapters can pass a second argument: `parseOptions(raw, { rootOnly: true, allowPausedScopes: true })`. Both flags default to `false`. `createPoppy` keeps those defaults.

- `rootOnly` skips automatic same-host MCP child metadata routes and rejects `oauth.resourcePaths`. Use it if your router only serves origin metadata.
- `allowPausedScopes` keeps RFC 9728 `oauth.scopes_supported` available to other clients when `oauth.disabled` is `true`. Poppy sign-in stays off.

`PoppyOptions` also accepts `supabaseUrl` (derives `<origin>/auth/v1`) and top-level `auth: { scopes, scope_hints }` (auto-merges declared, `poppy:browser-sign-in`, and v1 `mediated-sign-in` scopes into `scopes_supported`).

Verify any live server or adapter with [`poppy-conformance`](https://github.com/switchfrog/poppy-conformance):

```sh
npx poppy-conformance --url http://127.0.0.1:3000 --host example.com
```

## License

[MIT](https://github.com/switchfrog/poppy-core/blob/main/LICENSE)
