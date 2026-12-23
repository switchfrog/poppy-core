export type Host = string & { readonly __brand: "Host" };
export type HttpsUrl = `https://${string}` & { readonly __brand: "HttpsUrl" };
export type Json =
  | string
  | number
  | boolean
  | null
  | readonly Json[]
  | { readonly [key: string]: Json };
export interface Extension {
  version: string;
  endpoint?: string | undefined;
  [key: string]: Json | undefined;
}
export interface Protocol {
  type: string;
  endpoint: string;
  description: string;
  access?: "session" | "signed_in" | undefined;
}
export interface Api {
  /** The protocol the endpoint implements. */
  type: "openapi" | "mcp";
  /** Absolute HTTPS URL of the schema or MCP server. */
  url: string;
  /** What the Personal Agent can do here. */
  description: string;
}

export interface ScopeHint {
  /** Most consequential action allowed by this scope. */
  changes: "none" | "reversible" | "irreversible";
  /** Whether any action shows or changes personal data. */
  personal_data: boolean;
}

export interface Auth {
  /** Descriptions for scopes not already described by OpenAPI. */
  scopes?: Record<string, string> | undefined;
  /** Optional consequences for each scope, published alongside descriptions. */
  scope_hints?: Record<string, ScopeHint> | undefined;
}

export interface OAuth extends Auth {
  /** Exact HTTPS issuer identifier, without query or fragment. */
  issuer: string;
  /** Keep issuer identity but offer no agent sign-in. */
  disabled?: boolean | undefined;
  /** Scope tokens in managed RFC 9728 metadata. */
  scopes_supported?: readonly string[] | undefined;
  /** Additional resource paths, e.g. /orders. Same-host MCP paths are automatic. */
  resourcePaths?: readonly string[] | undefined;
}

/** Public Poppy 1.0 declarations. Never put credentials in these options. */
export type PoppyOptions = {
  protocol_version?: "1.0" | undefined;
  supported_versions?: Record<string, string> | undefined;
  agent?: { protocols: readonly Protocol[] } | undefined;
  tasks?: { endpoint: string } | undefined;
  extensions?: Record<string, readonly Extension[]> | undefined;
  /** Company identity. */
  organization: {
    /** Public display name. */
    name: string;
    /** Exact host without scheme, path or :443. */
    domain: string;
    /** Absolute HTTPS logo URL. */
    logo_uri?: string | undefined;
  };
  /** Serve discovery. Defaults to true. */
  enabled?: boolean | undefined;
  /** Exact hosts, replacing the organization domain. */
  hosts?: readonly string[] | undefined;
  /** Defaults to true with an issuer, false otherwise. Set true for a managed issuerless 404. */
  manageOAuthRoute?: boolean | undefined;
  /** Defaults to signed-out browsing. */
  web?:
    | {
        /** Request API-only access; requires an API or agent and no browser join. */
        disabled?: boolean | undefined;
        /** Browser sign-in grants full account access. Requires browser join. */
        unscoped?: boolean | undefined;
        /** HTTPS base URL of your existing browser join flow. */
        browser_session_endpoint?: string | undefined;
      }
    | undefined;
  /** Existing Session-aware APIs, each with an HTTPS URL and short description. */
  apis?: readonly Api[] | undefined;
  /** Separate scope descriptions. Also advertise described, browser and mediated scopes in metadata. */
  auth?: Auth | undefined;
} & (
  | { supabaseUrl?: undefined; oauth?: OAuth | undefined }
  | {
      /** Project origin. Derives the issuer at /auth/v1. */
      supabaseUrl: string;
      oauth?: (Omit<OAuth, "issuer"> & { issuer?: undefined }) | undefined;
    }
);

/** Pass the original authority or all distinct Host values. Multiple values fail closed. */
export interface PoppyRequest {
  path: string;
  method: string;
  host: string | readonly string[] | null | undefined;
  authority?: string | null | undefined;
  ifMatch?: string | null | undefined;
  ifNoneMatch?: string | null | undefined;
}

export interface PoppyResponse {
  status: number;
  headers: Record<string, string>;
  body: string | null;
}
