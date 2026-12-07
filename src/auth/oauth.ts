import { Hono } from "hono";
import { z } from "zod";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { StoredConfig } from "../cli/config.ts";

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
});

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
}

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

export function createOAuthState(opts: OAuthOptions): {
  router: Hono;
  verifyAccessToken: (token: string) => Promise<{ clientId: string; scopes: string[] } | null>;
  verifyStaticBearer: (token: string) => Promise<boolean>;
  authMiddleware: (c: { req: { header: (n: string) => string | undefined }; json: (o: unknown, s?: number) => Response; header: (n: string, v: string) => void }, next: () => Promise<void>) => Promise<Response | void>;
} {
  const codes = new Map<string, AuthCodeEntry>();
  const clients = new Map<string, ClientEntry>();
  if (opts.config) {
    clients.set(opts.config.client_id, {
      clientSecretHash: opts.config.client_secret_hash,
      redirectUris: [],
    });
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

  // Discovery: protected resource metadata (RFC 9728)
  router.get("/.well-known/oauth-protected-resource", (c) => {
    return c.json({
      resource: `${opts.publicUrl}/mcp`,
      authorization_servers: [opts.publicUrl],
      scopes_supported: capScopes,
      bearer_methods_supported: ["header"],
    });
  });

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
    return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>rwx-mcp authorization</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px}form{border:1px solid #ccc;border-radius:8px;padding:16px}input[type=text],input[type=password]{width:100%;padding:8px;margin:6px 0}button{padding:10px 16px}code{background:#f4f4f4;padding:2px 4px}.err{color:#a00}</style>
</head><body><h1>Authorize rwx-mcp</h1>
<p>Client <code>${escapeHtml(clientId)}</code> requests access with scopes <code>${escapeHtml(scope)}</code>.</p>
<p>Server capabilities: <code>${escapeHtml(capScopes.join(" ") || "(none)")}</code>. Redirect: <code>${escapeHtml(redirectUri)}</code></p>
<p>To prevent unauthorized remote consent, enter the server <code>client_secret</code>. It is verified locally and never leaves this server except as approval.</p>
${error ? `<p class="err">${escapeHtml(error)}</p>` : ""}
<form method="post" action="/oauth/authorize">
<input type="hidden" name="client_id" value="${escapeHtml(clientId)}">
<input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
<input type="hidden" name="scope" value="${escapeHtml(scope)}">
<input type="hidden" name="state" value="${escapeHtml(state ?? "")}">
<input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge ?? "")}">
<label>client_secret (required)<input type="password" name="client_secret" autocomplete="off"></label>
<button type="submit">Approve</button></form></body></html>`;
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
    // Ensure client entry exists (map unknown web clients cleanly for handshake)
    if (!clients.has(clientId)) {
      clients.set(clientId, { clientSecretHash: null, redirectUris: [redirectUri] });
    } else {
      const entry = clients.get(clientId);
      if (entry && !entry.redirectUris.includes(redirectUri)) {
        entry.redirectUris.push(redirectUri);
      }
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
    const clientSecret = get("client_secret");
    if (!clientId || !redirectUri) return c.text("Missing client_id or redirect_uri", 400);
    if (!codeChallenge) return c.text("PKCE code_challenge (S256) is required", 400);
    if (!clientSecret) {
      c.header("Content-Type", "text/html; charset=utf-8");
      return c.html(
        approvalPage({ clientId, redirectUri, scope, state, codeChallenge, error: "client_secret is required" }),
        401,
      );
    }
    // Verify against configured secret (constant-time via argon2 verify)
    if (!opts.config || clientId !== opts.config.client_id) {
      // For dynamically registered clients: allow only if they have a secret set
      const entry = clients.get(clientId);
      if (!entry?.clientSecretHash) {
        c.header("Content-Type", "text/html; charset=utf-8");
        return c.html(
          approvalPage({ clientId, redirectUri, scope, state, codeChallenge, error: "Unknown client" }),
          401,
        );
      }
      const ok = await Bun.password.verify(clientSecret, entry.clientSecretHash).catch(() => false);
      if (!ok) {
        c.header("Content-Type", "text/html; charset=utf-8");
        return c.html(
          approvalPage({ clientId, redirectUri, scope, state, codeChallenge, error: "Invalid client_secret" }),
          401,
        );
      }
    } else {
      const ok = await Bun.password.verify(clientSecret, opts.config.client_secret_hash).catch(() => false);
      if (!ok) {
        c.header("Content-Type", "text/html; charset=utf-8");
        return c.html(
          approvalPage({ clientId, redirectUri, scope, state, codeChallenge, error: "Invalid client_secret" }),
          401,
        );
      }
    }
    const requested = scope.split(/[\s,]+/).filter(Boolean);
    const granted = filterScopes(requested, capScopes);
    const code = base64url(randomBytes(32));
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
        // Also support HTTP Basic auth for client_secret_basic
        const auth = c.req.header("authorization") ?? "";
        if (auth.toLowerCase().startsWith("basic ")) {
          try {
            const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
            const idx = decoded.indexOf(":");
            if (idx >= 0) {
              if (!data["client_id"]) data["client_id"] = decoded.slice(0, idx);
              if (!data["client_secret"]) data["client_secret"] = decoded.slice(idx + 1);
            }
          } catch {
            // ignore
          }
        }
      }
    } catch {
      return c.json({ error: "invalid_request" }, 400);
    }
    const parsed = TokenRequestSchema.safeParse(data);
    if (!parsed.success) {
      // Distinguish unsupported grant for refresh_token path
      if ((data as Record<string, string>)["grant_type"] === "refresh_token") {
        return c.json({ error: "unsupported_grant_type" }, 400);
      }
      return c.json({ error: "invalid_request", error_description: "Invalid token request" }, 400);
    }
    const req = parsed.data;
    if (req.grant_type === "client_credentials") {
      const stored = clients.get(req.client_id);
      if (!stored?.clientSecretHash) return c.json({ error: "invalid_client" }, 401);
      const ok = await Bun.password.verify(req.client_secret, stored.clientSecretHash).catch(() => false);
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
      // If confidential client, verify secret
      const stored = clients.get(req.client_id);
      if (stored?.clientSecretHash && req.client_secret) {
        const ok = await Bun.password.verify(req.client_secret, stored.clientSecretHash).catch(() => false);
        if (!ok) return c.json({ error: "invalid_client" }, 401);
      } else if (stored?.clientSecretHash && opts.config && req.client_id === opts.config.client_id) {
        // confidential client must present secret? Allow public PKCE-only for compat: skip strict require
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
    const newId = base64url(randomBytes(24));
    const newSecret = base64url(randomBytes(48));
    const hash = await Bun.password.hash(newSecret, { algorithm: "argon2id" });
    clients.set(newId, { clientSecretHash: hash, redirectUris: parsed.data.redirect_uris });
    return c.json(
      {
        client_id: newId,
        client_secret: newSecret,
        redirect_uris: parsed.data.redirect_uris,
        grant_types: ["authorization_code", "client_credentials"],
        token_endpoint_auth_method: "client_secret_post",
      },
      201,
    );
  });

  async function authMiddleware(
    c: {
      req: { header: (n: string) => string | undefined };
      json: (o: unknown, s?: number) => Response;
      header: (n: string, v: string) => void;
    },
    next: () => Promise<void>,
  ): Promise<Response | void> {
    const auth = c.req.header("authorization") ?? "";
    const m = auth.match(/^Bearer\s+(.+)$/i);
    if (!m) {
      c.header("WWW-Authenticate", wwwAuthenticate);
      return c.json({ error: "unauthorized" }, 401);
    }
    const token = (m[1] as string).trim();
    const jwt = await verifyAccessToken(token);
    if (jwt) {
      await next();
      return;
    }
    if (await verifyStaticBearer(token)) {
      await next();
      return;
    }
    c.header("WWW-Authenticate", wwwAuthenticate);
    return c.json({ error: "unauthorized" }, 401);
  }

  return { router, verifyAccessToken, verifyStaticBearer, authMiddleware };
}

export function wwwAuthenticateHeader(publicUrl: string): string {
  return `Bearer resource_metadata="${publicUrl}/.well-known/oauth-protected-resource"`;
}
