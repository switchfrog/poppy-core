import { discoveryPath, metadataPath, parseOptions, type ParsedOptions } from "./parse.ts";
import type { PoppyRequest, PoppyResponse } from "./types.ts";

export * from "./types.ts";
export * from "./parse.ts";

/** Clear these on frameworks that merge inherited response headers. Preserve existing Vary fields. */
export const staleHeaders = Object.freeze([
  "CDN-Cache-Control",
  "Cloudflare-CDN-Cache-Control",
  "Vercel-CDN-Cache-Control",
  "Netlify-CDN-Cache-Control",
  "Surrogate-Control",
  "ETag",
  "Last-Modified",
  "Content-Length",
  "Content-Encoding",
  "Transfer-Encoding",
]);

function authority(value: PoppyRequest["host"]) {
  const raw = typeof value === "string" ? value : value?.length === 1 ? value[0] : undefined;
  // Only strip a single default port: example.com:8443:443 must never match example.com:8443.
  return raw && /^[a-zA-Z0-9.:-]+$/.test(raw)
    ? raw.toLowerCase().replace(/^([^:]+):443$/, "$1")
    : undefined;
}

export interface Poppy {
  readonly config: ParsedOptions;
  readonly paths: readonly string[];
  respond(request: PoppyRequest): PoppyResponse | undefined;
  fetch(request: Request): Response | undefined;
}

/** Build handlers from a trusted parseOptions result, e.g. in a framework's server entry point. */
export function createResponder(config: ParsedOptions): Poppy {
  const { enabled, organization, resources, document, scopes_supported, manageOAuthRoute } = config;
  const routes = new Map<string, Map<string, string>>();
  const discovery = new Map<string, string>();
  routes.set(discoveryPath, discovery);
  for (const { domain, paths } of resources) {
    if (enabled)
      discovery.set(
        domain,
        JSON.stringify({ ...document, organization: { ...organization, domain } }),
      );
    if (!manageOAuthRoute) continue;
    for (const path of ["", ...paths]) {
      const route = metadataPath + path;
      const metadata = routes.get(route) ?? new Map<string, string>();
      routes.set(route, metadata);
      if (enabled && document.auth)
        metadata.set(
          domain,
          JSON.stringify({
            resource: `https://${domain}${path}`,
            authorization_servers: [document.auth.issuer],
            scopes_supported,
          }),
        );
    }
  }

  function respond(request: PoppyRequest) {
    const documents = routes.get(request.path);
    if (!documents) return;
    const { method, ifMatch, ifNoneMatch } = request;
    const host = authority(request.host);
    const body =
      host &&
      (request.authority == null || authority(request.authority) === host) &&
      documents.get(host);
    function reply(status: number, content: string | null) {
      const headers: Record<string, string> = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        Vary: "Host",
      };
      if (status === 405) headers.Allow = "GET, HEAD";
      return { status, body: method === "HEAD" ? null : content, headers };
    }
    if (!body) return reply(404, '{"error":"not_found"}');
    if (method !== "GET" && method !== "HEAD") return reply(405, '{"error":"method_not_allowed"}');
    if (ifMatch != null && ifMatch.trim() !== "*")
      return reply(412, '{"error":"precondition_failed"}');
    return ifNoneMatch?.trim() === "*" ? reply(304, null) : reply(200, body);
  }

  function fetch({ url, method, headers }: Request) {
    const { host, pathname, protocol } = new URL(url);
    const raw = headers.get("host");
    // URL drops the default port on an HTTP hop, even if :80 names a distinct HTTPS site.
    const httpDefault = protocol === "http:" && raw?.toLowerCase() === `${host}:80`;
    const result = respond({
      path: pathname,
      method,
      host: protocol === "https:" || protocol === "http:" ? (raw ?? host) : undefined,
      authority: raw && raw !== host && !httpDefault ? host : undefined,
      ifMatch: headers.get("if-match"),
      ifNoneMatch: headers.get("if-none-match"),
    });
    if (result) return new Response(result.body, result);
  }
  return { config, paths: Object.freeze([...routes.keys()]), respond, fetch };
}

/** Compile once at startup. Both handlers return undefined for paths the application owns. */
export function createPoppy(options: unknown) {
  return createResponder(parseOptions(options));
}
