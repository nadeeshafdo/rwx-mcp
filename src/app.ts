import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { secureHeaders } from "hono/secure-headers";
import { cors } from "hono/cors";
import type { CliOptions } from "./cli/args.ts";
import { effectivePublicUrl } from "./cli/args.ts";
import { getOrCreateJwtSecret, loadConfig } from "./cli/config.ts";
import type { AuthResult } from "./auth/oauth.ts";
import { createOAuthState } from "./auth/oauth.ts";
import { createMcpServer } from "./mcp/server.ts";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { assertSandboxAllowed, isBwrapAvailable } from "./security/sandbox.ts";

export interface AppBuild {
  app: Hono;
  publicUrl: string;
}

/** Hard cap on tracked rate-limit buckets per limiter (memory bound). */
const MAX_RATE_BUCKETS = 10_000;

function createRateLimiter(max: number, windowMs: number) {
  // Buckets are scoped to the limiter instance (one per buildApp), pruned of
  // expired entries on insert, and capped to bound memory under key floods.
  const buckets = new Map<string, { count: number; resetAt: number }>();
  const prune = (now: number): void => {
    for (const [k, v] of buckets) {
      if (v.resetAt < now) buckets.delete(k);
    }
    while (buckets.size > MAX_RATE_BUCKETS) {
      const oldest = buckets.keys().next();
      if (oldest.done) break;
      buckets.delete(oldest.value);
    }
  };
  return async (
    c: { req: { header: (n: string) => string | undefined }; text: (t: string, s?: number) => Response },
    next: () => Promise<void>,
  ) => {
    const ip = c.req.header("x-forwarded-for") ?? c.req.header("cf-connecting-ip") ?? "local";
    const key = `${ip}`;
    const now = Date.now();
    const bucket = buckets.get(key);
    if (!bucket || bucket.resetAt < now) {
      if (buckets.has(key)) buckets.delete(key);
      if (buckets.size >= MAX_RATE_BUCKETS) prune(now);
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      await next();
      return;
    }
    bucket.count++;
    if (bucket.count > max) {
      return c.text("Too many requests", 429);
    }
    await next();
  };
}

const STATUS_REASONS: Record<number, string> = {
  400: "invalid_request",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  405: "method_not_allowed",
  429: "rate_limited",
  500: "internal_error",
};

/** Query keys whose values must never appear in logs (secrets/tokens/codes). */
const SENSITIVE_QUERY_KEYS = new Set([
  "client_secret",
  "code",
  "access_token",
  "refresh_token",
  "id_token",
  "token",
  "code_verifier",
]);

/** Strip/redact sensitive query values; never logs headers or bodies. */
function sanitizePath(url: string): string {
  const q = url.indexOf("?");
  if (q < 0) return url;
  const base = url.slice(0, q);
  try {
    const params = new URLSearchParams(url.slice(q + 1));
    for (const key of [...params.keys()]) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) params.set(key, "[redacted]");
    }
    const rest = params.toString();
    return rest === "" ? base : `${base}?${rest}`;
  } catch {
    return base;
  }
}

/**
 * Structured HTTP request logging: method, path, status, duration_ms plus a
 * concise error reason on 4xx/5xx. Successes go to stdout, errors to stderr.
 * NEVER logs Authorization headers, client_secret values, or bearer tokens:
 * only the sanitized path and numeric status/reason are emitted.
 */
function requestLog() {
  return async (c: { req: { method: string; url: string }; res: { status: number } }, next: () => Promise<void>) => {
    const start = Date.now();
    const method = c.req.method;
    let path = "/";
    try {
      const u = new URL(c.req.url);
      path = sanitizePath(u.pathname + u.search);
    } catch {
      path = "/";
    }
    try {
      await next();
    } catch (e) {
      const durationMs = Date.now() - start;
      console.error(
        JSON.stringify({ msg: "request", method, path, status: 500, duration_ms: durationMs, error: "internal_error" }),
      );
      throw e;
    }
    const status = c.res.status;
    const durationMs = Date.now() - start;
    if (status >= 400) {
      const reason = STATUS_REASONS[status] ?? "error";
      console.error(JSON.stringify({ msg: "request", method, path, status, duration_ms: durationMs, error: reason }));
    } else {
      console.log(JSON.stringify({ msg: "request", method, path, status, duration_ms: durationMs }));
    }
  };
}

export function buildApp(opts: CliOptions): AppBuild {
  const publicUrl = effectivePublicUrl({ host: opts.host, port: opts.port, publicUrl: opts.publicUrl });
  const config = loadConfig();
  // Persistent HMAC key: restarts must not invalidate issued access tokens.
  const serverSecret = getOrCreateJwtSecret();

  if (!opts.publicUrl) {
    console.error(`[rwx-mcp] WARNING: --public-url not set; OAuth metadata uses ${publicUrl}. Remote web MCP clients require HTTPS.`);
  }

  if (opts.execute) {
    assertSandboxAllowed({
      rootRealPath: opts.rootRealPath ?? "",
      writable: opts.write,
      allowUnsafeShell: opts.allowUnsafeShell,
      bwrapAvailable: isBwrapAvailable(),
    });
  }

  const app = new Hono();

  // Middleware order: requestId -> requestLog -> secureHeaders -> cors -> rateLimit -> routes
  app.use("*", requestId());
  app.use("*", requestLog());
  app.use("*", secureHeaders());
  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
      allowHeaders: ["Content-Type", "Authorization", "Mcp-Session-Id", "mcp-protocol-version", "WWW-Authenticate"],
      exposeHeaders: ["Mcp-Session-Id", "WWW-Authenticate", "mcp-protocol-version"],
      credentials: false,
    }),
  );

  const oauth = createOAuthState({
    publicUrl,
    config,
    capabilities: { read: opts.read, write: opts.write, execute: opts.execute },
    serverSecret,
    staticBearerEnabled: Boolean(config?.static_bearer_token_hash),
  });

  // OAuth discovery + flows (rate limited brute-force surface).
  // Per-instance limiters (no shared global state); registration gets a
  // stricter budget since each hit does argon2id + disk I/O.
  app.use("/oauth/*", createRateLimiter(60, 60_000));
  app.use("/oauth/register", createRateLimiter(10, 60_000));
  app.route("/", oauth.router);

  app.get("/", (c) => c.json({ name: "rwx-mcp", publicUrl, capabilities: { read: opts.read, write: opts.write, execute: opts.execute } }));
  app.get("/health", (c) => c.text("ok"));

  // MCP endpoint with Bearer auth + per-token scope gating (stateless).
  // Stateless Streamable HTTP: every POST builds a fresh McpServer scoped
  // to server capabilities ∩ the token's granted scopes, backed by a fresh
  // per-request transport (sessionIdGenerator: undefined,
  // enableJsonResponse: true). No sessions are stored, so restarts, worker
  // switches, and parallel clients never see 404 Unknown session.
  const mcpAuth = oauth.authMiddleware as unknown as Parameters<typeof app.use>[1];

  const methodNotAllowed = (c: { header: (n: string, v: string) => void; text: (t: string, s?: number) => Response }): Response => {
    c.header("Allow", "POST");
    return c.text("Method Not Allowed", 405);
  };

  app.get("/mcp", mcpAuth, methodNotAllowed);
  app.delete("/mcp", mcpAuth, methodNotAllowed);

  app.post("/mcp", mcpAuth, async (c) => {
    const auth = c.get("rwxAuth") as AuthResult | undefined;
    // Fail closed: without stashed auth info (e.g. middleware bypassed),
    // no tools are exposed at all.
    if (!auth) {
      c.header("WWW-Authenticate", `Bearer resource_metadata="${publicUrl}/.well-known/oauth-protected-resource"`);
      return c.json({ error: "unauthorized" }, 401);
    }
    const effCaps = {
      read: opts.read && (auth.full || auth.scopes.includes("read")),
      write: opts.write && (auth.full || auth.scopes.includes("write")),
      execute: opts.execute && (auth.full || auth.scopes.includes("execute")),
    };
    const server = createMcpServer({
      rootRealPath: opts.rootRealPath ?? process.cwd(),
      read: effCaps.read,
      write: effCaps.write,
      execute: effCaps.execute,
      allowUnsafeShell: opts.allowUnsafeShell,
      allowNet: opts.allowNet,
    });
    // Fresh transport per request: stateless transports must never be reused
    // across requests (the SDK throws on reuse to avoid message-id collisions).
    // JSON responses (no SSE streams) keep this working through reverse
    // proxies and Cloudflare Tunnels.
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await server.connect(transport);
    try {
      // Stale Mcp-Session-Id headers from restarted-server clients are
      // ignored: stateless mode performs no session validation, so every
      // well-formed POST succeeds (never 404).
      const res = await transport.handleRequest(c.req.raw);
      // Preserve CORS exposure headers on the response.
      const headers = new Headers(res.headers);
      if (!headers.has("Access-Control-Expose-Headers")) {
        headers.set("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate, mcp-protocol-version");
      }
      return new Response(res.body, { status: res.status, headers });
    } catch (e) {
      console.error("[rwx-mcp] mcp handler error", e);
      return c.json({ error: "internal_error" }, 500);
    } finally {
      // Tear down per-request state. Safe here because enableJsonResponse
      // materializes the full JSON response before handleRequest returns
      // (no live SSE stream is handed out).
      try {
        await transport.close();
      } catch {
        // ignore teardown errors
      }
      try {
        await server.close();
      } catch {
        // ignore teardown errors
      }
    }
  });

  return { app, publicUrl };
}
