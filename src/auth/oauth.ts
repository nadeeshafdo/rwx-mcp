import { Hono } from "hono";
import type { Context, Next } from "hono";
import { z } from "zod";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { StoredConfig } from "../cli/config.ts";
import { MAX_DCR_CLIENTS, loadPersistedClients, upsertPersistedClient } from "../cli/config.ts";

export const AllowedScopes = ["read", "write", "execute"] as const;
export type AllowedScope = (typeof AllowedScopes)[number];

const TokenRequestSchema = z.discriminatedUnion("grant_type", [
  z.object({
    grant_type: z.literal("authorization_code"),
    code: z.string().min(1),
    redirect_uri: z.string().min(1),
    client_id: z.string().min(1),
    code_verifier: z.string().min(1),
    client_secret: z.string().optional(),
  }),
  z.object({
    grant_type: z.literal("client_credentials"),
    client_id: z.string().min(1),
    client_secret: z.string().min(1),
    scope: z.string().optional(),
  }),
  z.object({
    grant_type: z.literal("refresh_token"),
    refresh_token: z.string().min(1),
    client_id: z.string().optional(),
    client_secret: z.string().optional(),
  }),
]);

const RegisterSchema = z.object({
  redirect_uris: z.array(z.string().min(1)).min(1).max(20),
  client_name: z.string().max(200).optional(),
  scope: z.string().optional(),
  grant_types: z.array(z.string().min(1)).max(10).optional(),
  token_endpoint_auth_method: z.enum(["client_secret_post", "client_secret_basic", "none"]).optional(),
});

const DCR_GRANT_TYPES = ["authorization_code"] as const;

const SUPPORTED_GRANT_TYPES = ["authorization_code", "client_credentials"] as const;

interface AuthCodeEntry {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  expiresAt: number;
  used: boolean;
}

interface ClientEntry {
  clientSecretHash: string | null; // null = public client
  redirectUris: string[];
  authMethod?: "client_secret_post" | "client_secret_basic" | "none";
  persisted?: boolean;
}

/** Cap auth-code entries per server instance (memory bound). */
const MAX_AUTH_CODES = 1000;

function base64url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input) : input;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function signHmac(data: string, secret: Buffer): string {
  return base64url(createHmac("sha256", secret).update(data).digest());
}

export interface OAuthOptions {
  publicUrl: string;
  config: StoredConfig | null;
  capabilities: { read: boolean; write: boolean; execute: boolean };
  serverSecret: Buffer;
  staticBearerEnabled: boolean;
}

function capabilityScopes(cap: OAuthOptions["capabilities"]): string[] {
  const out: string[] = [];
  if (cap.read) out.push("read");
  if (cap.write) out.push("write");
  if (cap.execute) out.push("execute");
  return out;
}

function filterScopes(requested: string[] | undefined, allowed: string[]): string[] {
  if (!requested || requested.length === 0) return [...allowed];
  return requested.filter((s) => allowed.includes(s));
}

export interface AuthResult {
  /** Granted scopes (JWT) or full server capabilities (static bearer). */
  scopes: string[];
  /** True for the static fallback bearer: unrestricted within server caps. */
  full: boolean;
  /** JWT subject client id, or null for the static bearer. */
  clientId: string | null;
}

declare module "hono" {
  interface ContextVariableMap {
    rwxAuth: AuthResult;
  }
}

export function createOAuthState(opts: OAuthOptions): {
  router: Hono;
  verifyAccessToken: (token: string) => Promise<{ clientId: string; scopes: string[] } | null>;
  verifyStaticBearer: (token: string) => Promise<boolean>;
  authenticateRequest: (req: Request) => Promise<AuthResult | null>;
  authMiddleware: (c: Context, next: Next) => Promise<Response | void>;
} {
  const codes = new Map<string, AuthCodeEntry>();
  /** Cap auth codes at 1_000: prune expired/used on insert, evict oldest. */
  const pruneCodes = (): void => {
    const now = Date.now();
    for (const [k, v] of codes) {
      if (v.used || v.expiresAt < now) codes.delete(k);
    }
    while (codes.size >= MAX_AUTH_CODES) {
      const oldest = codes.keys().next();
      if (oldest.done) break;
      codes.delete(oldest.value);
    }
  };
  const clients = new Map<string, ClientEntry>();
  if (opts.config) {
    clients.set(opts.config.client_id, {
      clientSecretHash: opts.config.client_secret_hash,
      redirectUris: [],
      authMethod: "client_secret_post",
    });
  }
  // Restore DCR-registered clients so restarts keep them working.
  // Bounded: never load more than the cap, and never shadow the owner.
  try {
    let loaded = 0;
    for (const pc of loadPersistedClients()) {
      if (loaded >= MAX_DCR_CLIENTS) break;
      if (pc.client_id === opts.config?.client_id) continue;
      if (!clients.has(pc.client_id)) {
        clients.set(pc.client_id, {
          clientSecretHash: pc.client_secret_hash,
          redirectUris: pc.redirect_uris,
          authMethod:
            pc.token_endpoint_auth_method === "none" ||
            pc.token_endpoint_auth_method === "client_secret_basic"
              ? pc.token_endpoint_auth_method
              : "client_secret_post",
          persisted: true,
        });
        loaded++;
      }
    }
  } catch {
    // persistence is best-effort; in-memory registration still applies
  }

  const capScopes = capabilityScopes(opts.capabilities);

  const resourceMetadataUrl = `${opts.publicUrl}/.well-known/oauth-protected-resource`;
  const wwwAuthenticate = `Bearer resource_metadata="${resourceMetadataUrl}"`;

  function issueToken(clientId: string, scopes: string[]): string {
    const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
    const now = Math.floor(Date.now() / 1000);
    const payload = base64url(
      JSON.stringify({
        iss: opts.publicUrl,
        sub: clientId,
        scope: scopes.join(" "),
        iat: now,
        exp: now + 3600,
      }),
    );
    const sig = signHmac(`${header}.${payload}`, opts.serverSecret);
    return `${header}.${payload}.${sig}`;
  }

  async function verifyAccessToken(token: string): Promise<{ clientId: string; scopes: string[] } | null> {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [h, p, s] = parts as [string, string, string];
    const expected = signHmac(`${h}.${p}`, opts.serverSecret);
    const a = Buffer.from(s);
    const b = Buffer.from(expected);
    if (a.length !== b.length) return null;
    try {
      if (!timingSafeEqual(a, b)) return null;
    } catch {
      return null;
    }
    try {
      const payloadJson = Buffer.from(p.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
      const payload = JSON.parse(payloadJson) as { sub?: string; scope?: string; exp?: number; iss?: string };
      if (!payload.sub || typeof payload.exp !== "number") return null;
      if (payload.exp < Math.floor(Date.now() / 1000)) return null;
      const scopes = typeof payload.scope === "string" && payload.scope !== "" ? payload.scope.split(" ") : [];
      // Enforce scopes are subset of server capabilities
      for (const sc of scopes) {
        if (!(capScopes as string[]).includes(sc)) return null;
      }
      return { clientId: payload.sub, scopes };
    } catch {
      return null;
    }
  }

  async function verifyStaticBearer(token: string): Promise<boolean> {
    if (!opts.staticBearerEnabled || !opts.config?.static_bearer_token_hash) return false;
    try {
      return await Bun.password.verify(token, opts.config.static_bearer_token_hash);
    } catch {
      return false;
    }
  }

  const router = new Hono();

  // Discovery: protected resource metadata (RFC 9728).
  // Served on the bare well-known path AND on suffixed/wildcard variants
  // because RFC 9728 path-insertion lets clients query
  // `/.well-known/oauth-protected-resource` + resource path (e.g. `/mcp`).
  const protectedResourceMetadata = {
    resource: `${opts.publicUrl}/mcp`,
    authorization_servers: [opts.publicUrl],
    scopes_supported: capScopes,
    bearer_methods_supported: ["header"],
  };
  const protectedResourceHandler = (c: { json: (o: unknown) => Response }): Response =>
    c.json(protectedResourceMetadata);
  router.get("/.well-known/oauth-protected-resource", protectedResourceHandler);
  router.get("/.well-known/oauth-protected-resource/mcp", protectedResourceHandler);
  router.get("/.well-known/oauth-protected-resource/*", protectedResourceHandler);

  // Discovery: authorization server metadata (RFC 8414)
  router.get("/.well-known/oauth-authorization-server", (c) => {
    return c.json({
      issuer: opts.publicUrl,
      authorization_endpoint: `${opts.publicUrl}/oauth/authorize`,
      token_endpoint: `${opts.publicUrl}/oauth/token`,
      registration_endpoint: `${opts.publicUrl}/oauth/register`,
      code_challenge_methods_supported: ["S256"],
      grant_types_supported: ["authorization_code", "client_credentials"],
      response_types_supported: ["code"],
      scopes_supported: capScopes,
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "none"],
    });
  });

  const escapeHtml = (s: string): string =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  function approvalPage(params: {
    clientId: string;
    redirectUri: string;
    scope: string;
    state?: string;
    codeChallenge?: string;
    error?: string;
  }): string {
    const { clientId, redirectUri, scope, state, codeChallenge, error } = params;
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Authorize rwx-mcp</title>
<style>
:root{color-scheme:dark;--bg:#000;--grid:rgba(255,255,255,.08);--panel:#1f1f1f;--card-border:rgba(255,255,255,.28);--muted:#a6a6a6;--text:#f2f2f2;--mint:#b8ecb4;--aqua:#84dcd9;--green:#8fd98a;--teal:#3aa8a4;--err:#ff9a9a}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
body{background-image:linear-gradient(var(--grid) 1px,transparent 1px),linear-gradient(90deg,var(--grid) 1px,transparent 1px);background-size:96px 96px;min-height:100vh;min-height:100dvh;display:flex;justify-content:center;padding:32px 16px}
.stage{width:100%;max-width:440px;position:relative;margin:auto}
.badges{display:flex;justify-content:center;gap:12px;margin:0 0 28px;padding:0;list-style:none}
.badge{width:44px;height:44px;border-radius:8px;display:grid;place-items:center;color:#000}
.badge svg{width:22px;height:22px;stroke:#000;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.b1{background:var(--mint)}.b2{background:var(--aqua)}.b3{background:var(--green)}.b4{background:var(--teal)}
.card{background:var(--panel);border:1px solid var(--card-border);border-radius:12px;overflow:hidden;box-shadow:0 24px 60px rgba(0,0,0,.6)}
.chrome{display:flex;align-items:center;gap:8px;padding:12px 14px;border-bottom:1px solid rgba(255,255,255,.12);background:#171717}
.dot{width:8px;height:8px;border-radius:50%;background:var(--green)}
.dot:nth-child(2),.dot:nth-child(3){background:rgba(255,255,255,.28)}
.chrome .url{margin-left:10px;flex:1;min-width:0;font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.body{padding:28px 28px 24px}
.hero{display:flex;flex-direction:column;align-items:center;text-align:center;margin-bottom:22px}
.hero .icon{width:64px;height:64px;border:1px solid rgba(255,255,255,.35);border-radius:14px;display:grid;place-items:center;margin-bottom:16px}
.hero .icon svg{width:30px;height:30px;stroke:var(--text);fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
h1{margin:0;font-size:22px;font-weight:600;letter-spacing:-.01em}
.sub{margin:6px 0 0;color:var(--muted);font-size:14px;max-width:34ch}
.facts{border:1px solid rgba(255,255,255,.12);border-radius:8px;margin:0 0 18px;padding:4px 0;background:#161616}
.fact{display:grid;grid-template-columns:104px 1fr;gap:12px;padding:10px 14px;font-size:13px;border-top:1px solid rgba(255,255,255,.07)}
.fact:first-child{border-top:0}
.fact dt{color:var(--muted)}
.fact dd{margin:0;word-break:break-all}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mint);background:rgba(184,236,180,.08);padding:1px 6px;border-radius:4px;overflow-wrap:anywhere}
.notice{display:flex;gap:10px;align-items:flex-start;font-size:13px;color:#d6d6d6;background:rgba(132,220,217,.07);border:1px solid rgba(132,220,217,.25);border-radius:8px;padding:12px 14px;margin:0 0 18px}
.notice svg{flex:none;width:18px;height:18px;margin-top:1px;stroke:var(--aqua);fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.err{display:flex;gap:10px;align-items:center;color:var(--err);background:rgba(255,154,154,.08);border:1px solid rgba(255,154,154,.4);border-radius:8px;padding:10px 14px;margin:0 0 18px;font-size:13px}
label{display:block;font-size:13px;color:var(--muted);margin-bottom:6px}
input[type=password]{width:100%;min-height:44px;padding:11px 14px;border-radius:8px;border:1px solid #3a3a3a;background:#0d0d0d;color:var(--text);font:14px ui-monospace,SFMono-Regular,Menlo,monospace;outline:none;transition:border-color .15s,box-shadow .15s}
input[type=password]:hover{border-color:#555}
input[type=password]:focus{border-color:var(--green);box-shadow:0 0 0 3px rgba(143,217,138,.22)}
button{margin-top:16px;width:100%;min-height:44px;padding:12px 16px;border:0;border-radius:8px;background:var(--green);color:#000;font-family:inherit;font-size:15px;font-weight:600;cursor:pointer;transition:filter .15s,transform .05s}
button:hover{filter:brightness(1.07)}button:active{transform:translateY(1px)}
button:disabled{opacity:.6;cursor:not-allowed}
button:focus-visible,input:focus-visible{outline:2px solid var(--aqua);outline-offset:2px}
.foot{margin:16px 0 0;text-align:center;font-size:12px;color:#8c8c8c}
@media (max-width:400px){body{padding:24px 12px}.body{padding:20px 18px 18px}.fact{grid-template-columns:88px 1fr;gap:10px;padding:8px 12px}.hero .icon{width:56px;height:56px}.badge{width:40px;height:40px}}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style>
</head><body>
<main class="stage">
<ul class="badges" aria-hidden="true">
<li class="badge b1"><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg></li>
<li class="badge b2"><svg viewBox="0 0 24 24"><path d="M4.5 11.5A8 8 0 0 1 20 11.5c0 3.2-.7 5.8-2 8"/><path d="M6.5 18c.6-5.5 2.8-9 5.5-9s4.9 3.5 5.5 9"/><path d="M9 18c.4-3.8 1.5-6 3-6s2.6 2.2 3 6"/><path d="M12 12.5V18"/></svg></li>
<li class="badge b3"><svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/><path d="M12 15v2"/></svg></li>
<li class="badge b4"><svg viewBox="0 0 24 24"><path d="M12 4v12"/><path d="M12 4L9.8 6.2M12 4l2.2 2.2"/><path d="M12 16v-3l4.2-3.2"/><path d="M12 13l-4.2-2.4"/><circle cx="7.2" cy="10" r="1.5"/><circle cx="17" cy="9.2" r="1.5"/><circle cx="12" cy="18" r="1.5"/></svg></li>
</ul>
<section class="card" aria-labelledby="title">
<div class="chrome" aria-hidden="true"><span class="dot"></span><span class="dot"></span><span class="dot"></span><span class="url">${escapeHtml(redirectUri)}</span></div>
<div class="body">
<header class="hero">
<div class="icon" aria-hidden="true"><svg viewBox="0 0 24 24"><circle cx="8" cy="12" r="3.5"/><path d="M11.5 12H20"/><path d="M17.5 12v3.5M20 12v2.5"/></svg></div>
<h1 id="title">Authorize rwx-mcp</h1>
<p class="sub">An MCP client is requesting access to this server.</p>
</header>
<dl class="facts">
<div class="fact"><dt>Client</dt><dd><code>${escapeHtml(clientId)}</code></dd></div>
<div class="fact"><dt>Scopes</dt><dd><code>${escapeHtml(scope)}</code></dd></div>
<div class="fact"><dt>Server offers</dt><dd><code>${escapeHtml(capScopes.join(" ") || "(none)")}</code></dd></div>
<div class="fact"><dt>Redirect</dt><dd><code>${escapeHtml(redirectUri)}</code></dd></div>
</dl>
<p class="notice"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"/></svg><span><strong>Server owner approval required.</strong> Enter the owner's <code>client_secret</code> printed once by <code>rwx-mcp --config</code>. It is verified locally against the stored hash and never leaves this server.</span></p>
${error ? `<p class="err" role="alert">${escapeHtml(error)}</p>` : ""}
<form method="post" action="/oauth/authorize">
<input type="hidden" name="client_id" value="${escapeHtml(clientId)}">
<input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
<input type="hidden" name="scope" value="${escapeHtml(scope)}">
<input type="hidden" name="state" value="${escapeHtml(state ?? "")}">
<input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge ?? "")}">
<label for="client_secret">Server owner client_secret (required)</label>
<input id="client_secret" type="password" name="client_secret" autocomplete="off" required autofocus>
<button type="submit">Approve access</button>
</form>
</div>
</section>
<p class="foot">rwx-mcp · Linux-first · OAuth 2.1 + PKCE</p>
</main>
</body></html>`;
  }

  router.get("/oauth/authorize", (c) => {
    const q = c.req.query();
    const clientId = (q["client_id"] ?? "").toString();
    const redirectUri = (q["redirect_uri"] ?? "").toString();
    const scope = (q["scope"] ?? capScopes.join(" ")).toString();
    const state = q["state"]?.toString();
    const codeChallenge = q["code_challenge"]?.toString() ?? "";
    const method = q["code_challenge_method"]?.toString();
    if (!clientId || !redirectUri) {
      return c.text("Missing client_id or redirect_uri", 400);
    }
    if (method !== undefined && method !== "S256") {
      return c.text("code_challenge_method must be S256", 400);
    }
    const known = clients.get(clientId);
    // For registered (persisted) clients, the redirect URI must match
    // registration exactly (prevents open-redirect misuse and broken
    // browser handoffs). Ephemeral unknown clients keep lenient mapping.
    if (
      known &&
      known.persisted === true &&
      known.redirectUris.length > 0 &&
      !known.redirectUris.includes(redirectUri)
    ) {
      return c.text("Unregistered redirect_uri for this client", 400);
    }
    // Ensure client entry exists (map unknown web clients cleanly for handshake)
    if (!known) {
      clients.set(clientId, { clientSecretHash: null, redirectUris: [redirectUri] });
    } else if (known.persisted !== true && !known.redirectUris.includes(redirectUri)) {
      known.redirectUris.push(redirectUri);
    }
    c.header("Content-Type", "text/html; charset=utf-8");
    return c.html(approvalPage({ clientId, redirectUri, scope, state, codeChallenge }));
  });

  router.post("/oauth/authorize", async (c) => {
    const body = await c.req.parseBody();
    const get = (k: string): string => {
      const v = body[k];
      if (typeof v === "string") return v;
      if (v instanceof File) return "";
      return "";
    };
    const clientId = get("client_id");
    const redirectUri = get("redirect_uri");
    const scope = get("scope") || capScopes.join(" ");
    const state = get("state");
    const codeChallenge = get("code_challenge");
    const ownerSecret = get("client_secret");
    if (!clientId || !redirectUri) return c.text("Missing client_id or redirect_uri", 400);
    if (!codeChallenge) return c.text("PKCE code_challenge (S256) is required", 400);
    // Resource-owner consent gate: EVERY approval — pre-configured client,
    // confidential DCR client, or public ("none") DCR client — must present
    // the server owner's master secret from `rwx-mcp --config`. DCR client
    // secrets are never accepted here and public clients are never
    // auto-approved. Fail closed when the server is not configured yet.
    if (!opts.config?.client_secret_hash) {
      return c.text("Server not configured: run rwx-mcp --config first", 503);
    }
    const deny = (message: string): Response => {
      c.header("Content-Type", "text/html; charset=utf-8");
      return c.html(
        approvalPage({ clientId, redirectUri, scope, state, codeChallenge, error: message }),
        401,
      );
    };
    if (!ownerSecret) {
      return deny("Server owner client_secret is required");
    }
    const ownerOk = await Bun.password.verify(ownerSecret, opts.config.client_secret_hash).catch(() => false);
    if (!ownerOk) {
      return deny("Invalid server owner client_secret");
    }
    const requested = scope.split(/[\s,]+/).filter(Boolean);
    const granted = filterScopes(requested, capScopes);
    // Never issue a code to an unregistered redirect URI for known clients.
    const issuer = clients.get(clientId);
    if (
      issuer &&
      issuer.persisted === true &&
      issuer.redirectUris.length > 0 &&
      !issuer.redirectUris.includes(redirectUri)
    ) {
      return c.text("Unregistered redirect_uri for this client", 400);
    }
    const code = base64url(randomBytes(32));
    pruneCodes();
    codes.set(code, {
      clientId,
      redirectUri,
      codeChallenge,
      scopes: granted,
      expiresAt: Date.now() + 10 * 60 * 1000,
      used: false,
    });
    const sep = redirectUri.includes("?") ? "&" : "?";
    let location = `${redirectUri}${sep}code=${encodeURIComponent(code)}`;
    if (state) location += `&state=${encodeURIComponent(state)}`;
    return c.redirect(location, 302);
  });

  router.post("/oauth/token", async (c) => {
    // client_secret_basic (RFC 6749 §2.3.1): HTTP Basic credentials apply to
    // every content type. The userid/password are application/x-www-form-
    // urlencoded, so decodeURIComponent each half after base64 decoding.
    let basicId: string | undefined;
    let basicSecret: string | undefined;
    const basicHeader = c.req.header("authorization") ?? "";
    if (/^Basic\s+/i.test(basicHeader)) {
      try {
        const decoded = Buffer.from(basicHeader.replace(/^Basic\s+/i, "").trim(), "base64").toString("utf8");
        const idx = decoded.indexOf(":");
        if (idx >= 0) {
          const rawId = decoded.slice(0, idx);
          const rawSecret = decoded.slice(idx + 1);
          try {
            basicId = decodeURIComponent(rawId);
          } catch {
            basicId = rawId;
          }
          try {
            basicSecret = decodeURIComponent(rawSecret);
          } catch {
            basicSecret = rawSecret;
          }
        }
      } catch {
        // malformed Basic header: fall through to body credentials
      }
    }
    let data: Record<string, string> = {};
    const ct = c.req.header("content-type") ?? "";
    try {
      if (ct.includes("application/json")) {
        data = (await c.req.json()) as Record<string, string>;
      } else {
        const form = await c.req.parseBody();
        for (const [k, v] of Object.entries(form)) {
          if (typeof v === "string") data[k] = v;
        }
      }
    } catch {
      return c.json({ error: "invalid_request" }, 400);
    }
    // Merge Basic credentials (client_secret_basic) with body credentials
    // (client_secret_post). A conflicting client_id between the two is
    // rejected per RFC 6749 §2.3.1.
    const bodyId = data["client_id"];
    const bodySecret = data["client_secret"];
    if (basicId !== undefined && bodyId !== undefined && bodyId !== basicId) {
      return c.json({ error: "invalid_client" }, 401);
    }
    const merged: Record<string, string> = { ...data };
    if (merged["client_id"] === undefined && basicId !== undefined) merged["client_id"] = basicId;
    if (merged["client_secret"] === undefined && basicSecret !== undefined) merged["client_secret"] = basicSecret;
    void bodySecret;
    const parsed = TokenRequestSchema.safeParse(merged);
    if (!parsed.success) {
      // Distinguish unsupported grant for refresh_token path
      if (merged["grant_type"] === "refresh_token") {
        return c.json({ error: "unsupported_grant_type" }, 400);
      }
      return c.json({ error: "invalid_request", error_description: "Invalid token request" }, 400);
    }
    const req = parsed.data;
    if (req.grant_type === "client_credentials") {
      // P0: DCR-registered clients MUST NEVER use client_credentials — that
      // grant mints tokens from the client's own secret with no owner
      // consent, which is unauthenticated RCE-as-a-service for -x servers.
      // Only the pre-configured owner client may use it, and only against
      // the owner hash. Fail closed when unconfigured.
      if (!opts.config?.client_secret_hash || req.client_id !== opts.config.client_id) {
        return c.json({ error: "invalid_client" }, 401);
      }
      const ok = await Bun.password.verify(req.client_secret, opts.config.client_secret_hash).catch(() => false);
      if (!ok) return c.json({ error: "invalid_client" }, 401);
      const requested = req.scope ? req.scope.split(/[\s,]+/).filter(Boolean) : capScopes;
      // Validate scopes non-empty subset
      for (const s of requested) {
        if (!(AllowedScopes as readonly string[]).includes(s)) {
          return c.json({ error: "invalid_scope" }, 400);
        }
        if (!capScopes.includes(s)) return c.json({ error: "invalid_scope" }, 400);
      }
      const token = issueToken(req.client_id, requested);
      return c.json({ access_token: token, token_type: "Bearer", expires_in: 3600, scope: requested.join(" ") });
    }
    if (req.grant_type === "authorization_code") {
      const entry = codes.get(req.code);
      if (!entry || entry.used || entry.expiresAt < Date.now()) {
        codes.delete(req.code);
        return c.json({ error: "invalid_grant" }, 400);
      }
      if (entry.clientId !== req.client_id) return c.json({ error: "invalid_grant" }, 400);
      if (entry.redirectUri !== req.redirect_uri) return c.json({ error: "invalid_grant" }, 400);
      // PKCE S256 verification
      const computed = base64url(createHash("sha256").update(req.code_verifier).digest());
      const a = Buffer.from(computed);
      const b = Buffer.from(entry.codeChallenge);
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return c.json({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
      }
      // Client authentication: confidential clients (a stored hash with an
      // auth method other than "none") MUST present a valid client_secret
      // (via client_secret_basic or client_secret_post). Public DCR clients
      // (authMethod "none", null hash) exchange with PKCE (S256) alone.
      const stored = clients.get(req.client_id);
      const storedHash = stored?.clientSecretHash ?? null;
      if (storedHash !== null && stored?.authMethod !== "none") {
        if (!req.client_secret) {
          return c.json({ error: "invalid_client" }, 401);
        }
        const ok = await Bun.password.verify(req.client_secret, storedHash).catch(() => false);
        if (!ok) return c.json({ error: "invalid_client" }, 401);
      }
      entry.used = true;
      codes.delete(req.code);
      const token = issueToken(req.client_id, entry.scopes);
      return c.json({
        access_token: token,
        token_type: "Bearer",
        expires_in: 3600,
        scope: entry.scopes.join(" "),
      });
    }
    return c.json({ error: "unsupported_grant_type" }, 400);
  });

  router.post("/oauth/register", async (c) => {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "invalid_client_metadata" }, 400);
    }
    const parsed = RegisterSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: "invalid_client_metadata" }, 400);
    // Validate redirect URIs: must be https or http localhost
    for (const uri of parsed.data.redirect_uris) {
      try {
        const u = new URL(uri);
        const ok =
          u.protocol === "https:" ||
          (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"));
        if (!ok) return c.json({ error: "invalid_redirect_uri" }, 400);
      } catch {
        return c.json({ error: "invalid_redirect_uri" }, 400);
      }
    }
    const requestedGrants = parsed.data.grant_types ?? [...DCR_GRANT_TYPES];
    // P0: DCR clients may only use the authorization-code grant. Allowing
    // client_credentials here would let any remote client mint tokens from
    // its own secret with no owner consent (auth bypass / RCE on -x).
    if (requestedGrants.length === 0 || requestedGrants.some((g) => !(DCR_GRANT_TYPES as readonly string[]).includes(g))) {
      return c.json({ error: "invalid_client_metadata", error_description: "DCR grant_types must be [\"authorization_code\"]" }, 400);
    }
    const authMethod = parsed.data.token_endpoint_auth_method ?? "client_secret_post";
    const isPublic = authMethod === "none";
    // Cap DCR registrations (memory/disk bound). The owner client is never
    // counted and can never be overwritten by a random colliding id.
    let dcrCount = 0;
    for (const id of clients.keys()) {
      if (id !== opts.config?.client_id) dcrCount++;
    }
    if (dcrCount >= MAX_DCR_CLIENTS) {
      return c.json({ error: "too_many_clients" }, 429);
    }
    let newId = base64url(randomBytes(24));
    let guard = 0;
    while (clients.has(newId) && guard++ < 5) newId = base64url(randomBytes(24));
    if (clients.has(newId)) return c.json({ error: "server_error" }, 500);
    let newSecret: string | null = null;
    let hash: string | null = null;
    if (!isPublic) {
      newSecret = base64url(randomBytes(48));
      hash = await Bun.password.hash(newSecret, { algorithm: "argon2id" });
    }
    const redirectUris = parsed.data.redirect_uris;
    clients.set(newId, { clientSecretHash: hash, redirectUris, authMethod, persisted: true });
    // Persist so restarts keep the registration (mode 0o600, hashes only).
    upsertPersistedClient({
      client_id: newId,
      client_secret_hash: hash,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
    });
    return c.json(
      {
        client_id: newId,
        ...(newSecret !== null ? { client_secret: newSecret } : {}),
        redirect_uris: redirectUris,
        ...(parsed.data.client_name !== undefined ? { client_name: parsed.data.client_name } : {}),
        grant_types: requestedGrants,
        token_endpoint_auth_method: authMethod,
      },
      201,
    );
  });

  /** Verify a raw request's Bearer credential (OAuth JWT or static fallback). */
  async function authenticateRequest(req: Request): Promise<AuthResult | null> {
    return authenticateHeader(req.headers.get("authorization"));
  }

  /** Verify an Authorization header value (shared by Request and Hono-context paths). */
  async function authenticateHeader(value: string | null | undefined): Promise<AuthResult | null> {
    const m = (value ?? "").match(/^Bearer\s+(.+)$/i);
    if (!m) return null;
    const token = (m[1] as string).trim();
    const jwt = await verifyAccessToken(token);
    if (jwt) return { scopes: jwt.scopes, full: false, clientId: jwt.clientId };
    if (await verifyStaticBearer(token)) return { scopes: [...capScopes], full: true, clientId: null };
    return null;
  }

  async function authMiddleware(c: Context, next: Next): Promise<Response | void> {
    // Prefer the raw Request headers; fall back to Hono's accessor so the
    // middleware also works with minimal test doubles.
    const raw = (c.req as unknown as { raw?: Request }).raw;
    const header = raw ? raw.headers.get("authorization") : c.req.header("authorization");
    const result = await authenticateHeader(header);
    if (!result) {
      c.header("WWW-Authenticate", wwwAuthenticate);
      return c.json({ error: "unauthorized" }, 401);
    }
    // Stash granted scopes for downstream per-session tool gating.
    c.set("rwxAuth", result);
    await next();
  }

  return { router, verifyAccessToken, verifyStaticBearer, authenticateRequest, authMiddleware };
}

export function wwwAuthenticateHeader(publicUrl: string): string {
  return `Bearer resource_metadata="${publicUrl}/.well-known/oauth-protected-resource"`;
}
