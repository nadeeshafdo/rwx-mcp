import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { secureHeaders } from "hono/secure-headers";
import { cors } from "hono/cors";
import { randomBytes } from "node:crypto";
import type { CliOptions } from "./cli/args.ts";
import { effectivePublicUrl } from "./cli/args.ts";
import { loadConfig } from "./cli/config.ts";
import { createOAuthState } from "./auth/oauth.ts";
import { createMcpServer, createSessionStore } from "./mcp/server.ts";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { assertSandboxAllowed, isBwrapAvailable } from "./security/sandbox.ts";

export interface AppBuild {
  app: Hono;
  publicUrl: string;
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function rateLimit(max: number, windowMs: number) {
  return async (c: { req: { header: (n: string) => string | undefined }; text: (t: string, s?: number) => Response }, next: () => Promise<void>) => {
    const ip = c.req.header("x-forwarded-for") ?? c.req.header("cf-connecting-ip") ?? "local";
    const key = `${ip}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt < now) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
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

export function buildApp(opts: CliOptions): AppBuild {
  const publicUrl = effectivePublicUrl({ host: opts.host, port: opts.port, publicUrl: opts.publicUrl });
  const config = loadConfig();
  const serverSecret = randomBytes(32);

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

  // Middleware order: requestId -> secureHeaders -> cors -> rateLimit -> routes
  app.use("*", requestId());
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

  // OAuth discovery + flows (rate limited brute-force surface)
  app.use("/oauth/*", rateLimit(60, 60_000));
  app.route("/", oauth.router);

  app.get("/", (c) => c.json({ name: "rwx-mcp", publicUrl, capabilities: { read: opts.read, write: opts.write, execute: opts.execute } }));
  app.get("/health", (c) => c.text("ok"));

  // MCP endpoint with Bearer auth
  const store = createSessionStore(async () => {
    const server = createMcpServer({
      rootRealPath: opts.rootRealPath ?? process.cwd(),
      read: opts.read,
      write: opts.write,
      execute: opts.execute,
      allowUnsafeShell: opts.allowUnsafeShell,
    });
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: () => randomBytes(16).toString("hex"),
    });
    await server.connect(transport);
    return { transport, server };
  });

  const mcpAuth = oauth.authMiddleware as unknown as Parameters<typeof app.use>[1];

  app.all("/mcp", mcpAuth, async (c) => {
    const req = c.req.raw;
    try {
      const res = await store.handle(req);
      // Ensure session id + CORS exposure headers survive
      const headers = new Headers(res.headers);
      if (!headers.has("Access-Control-Expose-Headers")) {
        headers.set("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate");
      }
      return new Response(res.body, { status: res.status, headers });
    } catch (e) {
      console.error("[rwx-mcp] mcp handler error", e);
      return c.json({ error: "internal_error" }, 500);
    }
  });

  return { app, publicUrl };
}
