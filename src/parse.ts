import type { Api, Extension, Host, HttpsUrl, Json, OAuth, Protocol } from "./types.ts";

type Fields = Record<string, unknown>;

export const discoveryPath = "/.well-known/poppy.json";
export const metadataPath = "/.well-known/oauth-protected-resource";

export class PoppyConfigError extends TypeError {
  readonly _tag = "PoppyConfigError";
  readonly field: string;
  constructor(field: string, message: string) {
    super(`${field}: ${message}`);
    this.name = "PoppyConfigError";
    this.field = field;
  }
}

function invalid(field: string, message: string): never {
  throw new PoppyConfigError(field, message);
}

function object(value: unknown, path: string, keys?: readonly string[]): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    invalid(path, "expected an object");
  if (keys)
    for (const key of Object.keys(value))
      if (!keys.includes(key)) invalid(`${path}.${key}`, `expected one of ${keys.join(", ")}`);
  return value as Fields;
}

function list<T>(value: unknown, path: string, parse: (item: unknown, path: string) => T, min = 1) {
  if (!Array.isArray(value) || value.length < min)
    invalid(path, min ? "expected a non-empty array" : "expected an array");
  return Array.from(value, (item, i) => parse(item, `${path}[${i}]`));
}

function record<T>(value: unknown, path: string, parse: (item: unknown, key: string) => T) {
  return Object.fromEntries(
    Object.entries(object(value, path)).map(([key, item]) => [key, parse(item, key)]),
  );
}

function optional<T>(value: unknown, path: string, parse: (value: unknown, path: string) => T) {
  return value === undefined ? undefined : parse(value, path);
}

function flag(value: unknown, path: string) {
  return typeof value === "boolean" ? value : invalid(path, "expected true or false");
}

function text(value: unknown, path: string) {
  return (typeof value === "string" && value.trim()) || invalid(path, "expected non-empty text");
}

function oneOf<const T extends string>(value: unknown, path: string, ...options: T[]): T {
  return options.find((o) => o === value) ?? invalid(path, `expected ${options.join(" or ")}`);
}

function matching(pattern: RegExp, message: string) {
  return (value: unknown, path: string) =>
    typeof value === "string" && pattern.test(value) ? value : invalid(path, message);
}

const scopeToken = matching(/^[\x21\x23-\x5b\x5d-\x7e]+$/, "expected an OAuth scope token");
const major = matching(/^[1-9]\d*$/, "expected a major version");
const fieldName = matching(/^[\w.-]+$/, "expected a sign-in parameter name");

// URL silently rewrites :443 and legacy IPv4 spellings. Some runtimes also accept invalid short A-labels.
function host(value: unknown, path: string): Host {
  const lower =
    typeof value === "string" && /^[a-zA-Z0-9.:-]+$/.test(value) ? value.toLowerCase() : "";
  const [name = ""] = lower.split(":");
  const labels = name.split(".");
  const message = "expected a dotted host without a scheme, path or :443";
  if (
    labels.length < 2 ||
    name.length > 253 ||
    name === "0.0.0.0" ||
    labels.at(-1) === "localhost" ||
    !labels.every((label) => /^(?!xn--.$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
    /:0/.test(lower)
  )
    invalid(path, message);
  try {
    if (new URL(`https://${lower}`).host === lower) return lower as Host;
  } catch {
    invalid(path, message);
  }
  invalid(path, message);
}

// URL accepts malformed escapes and silently resolves dot segments; resource and issuer IDs must be exact.
function urlPath(suffix: string, path: string) {
  const [pathname = ""] = suffix.split("?", 1);
  if (
    /[^\w.~:/?@!$&'()*+,;=%-]|%(?![\da-f]{2})/i.test(suffix) ||
    /\/(?:\.|%2e){1,2}(?:\/|$)/i.test(pathname)
  )
    invalid(path, "remove fragments, malformed escapes and dot segments");
  return pathname || "/";
}

function https(value: unknown, path: string) {
  if (typeof value !== "string") invalid(path, "expected an HTTPS URL");
  const [, authority, rest = ""] =
    /^https:\/\/([^/?#]+)(.*)$/.exec(value) ??
    invalid(path, "expected an absolute https:// URL without a fragment");
  const domain = host(authority, path);
  return { url: value as HttpsUrl, domain, path: urlPath(rest, path) };
}

const httpsUrl = (value: unknown, path: string) => https(value, path).url;

function base(value: unknown, path: string) {
  const parsed = https(value, path);
  return parsed.url.includes("?") ? invalid(path, "remove the query") : parsed;
}

function endpointBase(value: unknown, path: string) {
  const parsed = base(value, path);
  return parsed.url.endsWith("/") ? invalid(path, "remove the trailing slash") : parsed;
}

function json(value: unknown, path: string): Json {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (Array.isArray(value)) return list(value, path, json, 0);
  if (typeof value !== "object") invalid(path, "expected JSON");
  const prototype = Object.getPrototypeOf(value);
  // Plain objects from another realm have their own Object.prototype.
  if (prototype !== null && Object.getPrototypeOf(prototype) !== null)
    invalid(path, "expected a plain JSON object");
  return record(value, path, (item, key) => json(item, `${path}.${key}`));
}

function issuer(value: unknown, project: unknown): HttpsUrl {
  if (project === undefined) return base(value, "oauth.issuer").url;
  if (value !== undefined) invalid("oauth.issuer", "choose issuer or supabaseUrl, not both");
  const { domain, path } = base(project, "supabaseUrl");
  if (path !== "/") invalid("supabaseUrl", "expected the project origin");
  return `https://${domain}/auth/v1` as HttpsUrl;
}

function resourcePath(value: unknown, path: string) {
  if (typeof value !== "string" || !/^\/[^/]/.test(value) || value.includes("?"))
    invalid(path, "expected a resource path such as /mcp");
  return urlPath(value, path);
}

function parseOAuth(value: unknown, project: unknown, auth: unknown, allowPausedScopes: boolean) {
  if (value === undefined && project === undefined) {
    if (auth !== undefined) invalid("auth", "requires an issuer");
    return;
  }
  const separate = auth !== undefined;
  const path = separate ? "auth" : "oauth";
  const keys = ["scopes", "scope_hints"];
  const o = object(value === undefined ? {} : value, "oauth", [
    "issuer",
    "disabled",
    "scopes_supported",
    "resourcePaths",
    ...(separate ? [] : keys),
  ]);
  const descriptions = separate ? object(auth, path, keys) : o;
  const disabled = optional(o.disabled, "oauth.disabled", flag);
  const scopes_supported = optional(o.scopes_supported, "oauth.scopes_supported", (v, p) =>
    list(v, p, scopeToken, 0),
  );
  if (disabled && !allowPausedScopes) {
    if (scopes_supported?.length) invalid("oauth.scopes_supported", "requires enabled sign-in");
    for (const key of keys)
      if (descriptions[key] !== undefined) invalid(`${path}.${key}`, "requires enabled sign-in");
  }
  return {
    scopes: new Set(scopes_supported),
    resourcePaths: optional(o.resourcePaths, "oauth.resourcePaths", (v, p) =>
      list(v, p, resourcePath, 0),
    ),
    autoScopes: separate,
    auth: {
      issuer: issuer(o.issuer, project),
      disabled,
      scopes: optional(descriptions.scopes, `${path}.scopes`, (v, p) =>
        record(v, p, (item, key) => text(item, `${p}.${scopeToken(key, p)}`)),
      ),
      scope_hints: optional(descriptions.scope_hints, `${path}.scope_hints`, (v, p) =>
        record(v, p, (item, key) => {
          const at = `${p}.${scopeToken(key, p)}`;
          const hint = object(item, at, ["changes", "personal_data"]);
          return {
            changes: oneOf(hint.changes, `${at}.changes`, "none", "reversible", "irreversible"),
            personal_data: flag(hint.personal_data, `${at}.personal_data`),
          };
        }),
      ),
    } satisfies OAuth & { issuer: HttpsUrl },
  };
}

function parseApi(value: unknown, path: string) {
  const input = object(value, path, ["type", "url", "description"]);
  const target = https(input.url, `${path}.url`);
  const api: Api & { url: HttpsUrl } = {
    type: oneOf(input.type, `${path}.type`, "openapi", "mcp"),
    url: target.url,
    description: text(input.description, `${path}.description`),
  };
  return { api, target };
}

function parseProtocol(value: unknown, path: string): Protocol & { endpoint: HttpsUrl } {
  const p = object(value, path, ["type", "endpoint", "description", "access"]);
  const type = text(p.type, `${path}.type`);
  return {
    type,
    endpoint: (type === "poppy" ? endpointBase : https)(p.endpoint, `${path}.endpoint`).url,
    description: text(p.description, `${path}.description`),
    access: optional(p.access, `${path}.access`, (v, at) =>
      type === "poppy" ? oneOf(v, at, "session", "signed_in") : invalid(at, "only valid for poppy"),
    ),
  };
}

const standard = "browser-control disclosures links mediated-sign-in operations ucp".split(" ");
const reserved =
  "grant_type scope client_id client_secret client_assertion client_assertion_type resource sign_in_id one_time_code".split(
    " ",
  );

function unique<K extends string, T extends Record<K, string>>(items: T[], key: K, path: string) {
  const seen = new Set<string>();
  for (const [i, item] of items.entries()) {
    if (seen.has(item[key])) invalid(`${path}[${i}].${key}`, "remove duplicates");
    seen.add(item[key]);
  }
  return items;
}

function parseCredential(value: unknown, path: string) {
  const field = object(value, path, ["name", "label", "secret"]);
  const name = fieldName(field.name, `${path}.name`);
  if (reserved.includes(name)) invalid(`${path}.name`, "reserved by OAuth");
  return {
    name,
    label: text(field.label, `${path}.label`),
    secret: flag(field.secret, `${path}.secret`),
  };
}

function parseExtension(name: string, path: string, autoScopes?: Set<string>) {
  if (!standard.includes(name)) {
    const [, prefix] = /^([a-z0-9.-]*[a-z][a-z0-9.-]*)\/[\x21-\x7e]+$/.exec(name) ?? [];
    host(prefix, path);
  }
  return (value: unknown, at: string): Extension & { endpoint?: HttpsUrl | undefined } => {
    const { version, endpoint, ...rest } = object(value, at);
    const mediated = name === "mediated-sign-in" && version === "1";
    const extra: Record<string, Json> = Object.fromEntries(
      Object.entries(rest)
        .filter(
          ([key, v]) => v !== undefined && !(mediated && (key === "scopes" || key === "fields")),
        )
        .map(([key, v]) => [key, json(v, `${at}.${key}`)]),
    );
    const scopes = mediated ? list(rest.scopes, `${at}.scopes`, scopeToken) : undefined;
    if (autoScopes && scopes) for (const token of scopes) autoScopes.add(token);
    return {
      ...extra,
      version: major(version, `${at}.version`),
      endpoint: optional(endpoint, `${at}.endpoint`, httpsUrl),
      ...(scopes && {
        scopes,
        fields: unique(list(rest.fields, `${at}.fields`, parseCredential), "name", `${at}.fields`),
      }),
    };
  };
}

type Frozen<T> = T extends string
  ? T
  : T extends Extension
    ? Readonly<T>
    : T extends object
      ? { readonly [K in keyof T]: Frozen<T[K]> }
      : T;

function freeze<T>(value: T): Frozen<T> {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value as Frozen<T>;
}

export interface AdapterPolicy {
  /** Serve only origin metadata; leave path-specific MCP metadata to the application. */
  rootOnly?: boolean;
  /** Keep scope metadata for other clients when Poppy sign-in is disabled. */
  allowPausedScopes?: boolean;
}

export function parseOptions(
  options: unknown,
  { rootOnly = false, allowPausedScopes = false }: AdapterPolicy = {},
) {
  const o = object(options, "poppy", [
    "organization",
    "agent",
    "tasks",
    "extensions",
    "protocol_version",
    "supported_versions",
    "enabled",
    "hosts",
    "manageOAuthRoute",
    "web",
    "apis",
    "oauth",
    "auth",
    "supabaseUrl",
  ]);
  const org = object(o.organization, "organization", ["name", "domain", "logo_uri"]);
  const domain = host(org.domain, "organization.domain");
  const hosts = [...new Set(optional(o.hosts, "hosts", (v, p) => list(v, p, host)) ?? [domain])];
  const { web: browsing = {} } = o;
  const w = object(browsing, "web", ["disabled", "unscoped", "browser_session_endpoint"]);
  const join = optional(w.browser_session_endpoint, "web.browser_session_endpoint", endpointBase);
  const web = {
    disabled: optional(w.disabled, "web.disabled", flag),
    unscoped: optional(w.unscoped, "web.unscoped", flag),
    browser_session_endpoint: join?.url,
  };
  const oauth = parseOAuth(o.oauth, o.supabaseUrl, o.auth, allowPausedScopes);
  const manageOAuthRoute = optional(o.manageOAuthRoute, "manageOAuthRoute", flag) ?? !!oauth;
  const { auth, scopes, resourcePaths } = oauth ?? {};
  const signIn = !!auth && !auth.disabled;
  if (rootOnly && resourcePaths?.length)
    invalid("oauth.resourcePaths", "this adapter serves only origin metadata");
  if (!manageOAuthRoute && (scopes?.size || resourcePaths?.length))
    invalid("oauth", "scopes_supported and resourcePaths require managed metadata");
  const agent = optional(o.agent, "agent", (v, p) => ({
    protocols: list(object(v, p, ["protocols"]).protocols, `${p}.protocols`, parseProtocol),
  }));
  const apis = optional(o.apis, "apis", (v, p) => list(v, p, parseApi, 0));
  if (web.disabled && (join || (!agent && !apis?.length)))
    invalid("web.disabled", "list an API or agent and remove browser_session_endpoint");
  if (web.unscoped && !join) invalid("web.unscoped", "set web.browser_session_endpoint");
  if (oauth?.autoScopes) {
    const { auth, scopes } = oauth;
    const browser = "poppy:browser-sign-in";
    if (web.unscoped && signIn) {
      auth.scopes ??= {};
      auth.scopes[browser] ??=
        "Browse the website with full account access, including everything you can see or do there.";
    }
    for (const key of Object.keys(auth.scopes ?? {})) scopes.add(key);
    if (join && signIn) scopes.add(browser);
  }
  const extensions = optional(o.extensions, "extensions", (v, p) =>
    record(v, p, (entries, name) => {
      const path = `${p}.${name}`;
      const parse = parseExtension(name, path, oauth?.autoScopes ? scopes : undefined);
      return unique(list(entries, path, parse), "version", path);
    }),
  );
  if (extensions?.["mediated-sign-in"] && !signIn)
    invalid("extensions.mediated-sign-in", "requires an enabled issuer");
  const needsJoin =
    extensions?.["browser-control"]?.some((e) => e.version === "1") ||
    extensions?.operations?.some((e) => e.version === "3" && e.endpoint);
  if (needsJoin && !join) invalid("extensions", "requires web.browser_session_endpoint");
  for (const [i, { type, access, endpoint }] of (agent?.protocols ?? []).entries()) {
    const at = `agent.protocols[${i}]`;
    if (access === "signed_in" && !signIn)
      invalid(`${at}.access`, "signed_in requires an enabled issuer");
    if (type !== "ucp") continue;
    if (!extensions?.ucp?.some((entry) => entry.version === "1"))
      invalid(`${at}.type`, "UCP Ask requires extensions.ucp version 1");
    if (hosts.length !== 1 || endpoint !== `https://${hosts[0]}/.well-known/ucp`)
      invalid(`${at}.endpoint`, "expected the serving host's /.well-known/ucp");
  }
  const reserved = new Set([discoveryPath, metadataPath]);
  const resources = hosts.map((domain) => {
    if (rootOnly) return { domain, paths: [] };
    const paths = new Set(resourcePaths);
    for (const [i, { api, target }] of (apis ?? []).entries()) {
      if (!manageOAuthRoute || api.type !== "mcp" || target.domain !== domain) continue;
      const path = target.path === "/" ? "" : target.path;
      if (api.url !== `https://${domain}${path}`)
        invalid(
          `apis[${i}].url`,
          "managed MCP URLs need a lowercase host, no query and no root slash",
        );
      if (path) paths.add(path);
    }
    for (const path of paths) reserved.add(metadataPath + path);
    return { domain, paths: [...paths] };
  });
  if (join && hosts.includes(join.domain)) {
    if (reserved.has(join.path) || reserved.has(join.path + "/authorize"))
      invalid("web.browser_session_endpoint", "choose a path separate from discovery");
    reserved.add(join.path);
    reserved.add(join.path + "/authorize");
  }
  const supported_versions = optional(o.supported_versions, "supported_versions", (v, p) => {
    const seen = new Set<string>();
    return record(v, p, (link, version) => {
      const at = `${p}.${version}`;
      if (version === "1.0" || !/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(version))
        invalid(at, "expected another major.minor version");
      const target = https(link, at);
      if (hosts.length !== 1 || target.domain !== hosts[0] || reserved.has(target.path))
        invalid(at, "use a separate document on the single serving host");
      // URL preserves encoded unreserved characters; reserved escapes must stay distinct.
      const { pathname, search } = new URL(target.url);
      const key = (pathname + search).replace(/%[\da-f]{2}/gi, (escape) => {
        const char = String.fromCharCode(parseInt(escape.slice(1), 16));
        return /[\w.~-]/.test(char) ? char : escape.toUpperCase();
      });
      if (seen.has(key)) invalid(at, "choose a distinct version document");
      seen.add(key);
      return target.url;
    });
  });
  return freeze({
    hosts,
    join,
    resources,
    manageOAuthRoute,
    enabled: optional(o.enabled, "enabled", flag) ?? true,
    scopes_supported: scopes?.size ? [...scopes] : undefined,
    organization: {
      name: text(org.name, "organization.name"),
      logo_uri: optional(org.logo_uri, "organization.logo_uri", httpsUrl),
    } as const,
    document: {
      protocol_version:
        optional(o.protocol_version, "protocol_version", (v, p) => oneOf(v, p, "1.0")) ??
        ("1.0" as const),
      supported_versions,
      web,
      auth,
      agent,
      extensions,
      apis: apis?.length ? apis.map(({ api }) => api) : undefined,
      tasks: optional(o.tasks, "tasks", (v, p) => ({
        endpoint: httpsUrl(object(v, p, ["endpoint"]).endpoint, `${p}.endpoint`),
      })),
    },
  });
}

export type ParsedOptions = ReturnType<typeof parseOptions>;
