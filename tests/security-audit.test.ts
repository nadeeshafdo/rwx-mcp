import { test, expect } from "bun:test";
import {
  mkdtempSync,
  mkdirSync,
  symlinkSync,
  writeFileSync,
  rmSync,
  realpathSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { createOAuthState } from "../src/auth/oauth.ts";
import { resolveJailedPath } from "../src/security/jail.ts";
import { executeSandboxed, isBwrapAvailable } from "../src/security/sandbox.ts";
import {
  generateAndSaveConfig,
  getOrCreateJwtSecret,
  loadConfig,
  loadPersistedClients,
} from "../src/cli/config.ts";
import { buildApp } from "../src/app.ts";

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function withTempXDG<T>(fn: (dir: string) => Promise<T> | T): Promise<T> {
  const prev = process.env["XDG_CONFIG_HOME"];
  const dir = mkdtempSync(path.join(tmpdir(), "rwx-audit-"));
  process.env["XDG_CONFIG_HOME"] = dir;
  const done = () => {
    if (prev === undefined) delete process.env["XDG_CONFIG_HOME"];
    else process.env["XDG_CONFIG_HOME"] = prev;
  };
  return Promise.resolve()
    .then(() => fn(dir))
    .then(
      (v) => {
        done();
        return v;
      },
      (e) => {
        done();
        throw e;
      },
    );
}

function ownerState(ownerSecret: string, serverSecret: Buffer) {
  return Bun.password.hash(ownerSecret, { algorithm: "argon2id" }).then((hash) =>
    createOAuthState({
      publicUrl: "http://127.0.0.1:3999",
      config: {
        client_id: "owner-client",
        client_secret_hash: hash,
        created_at: new Date().toISOString(),
      },
      capabilities: { read: true, write: true, execute: true },
      serverSecret,
      staticBearerEnabled: false,
    }),
  );
}

async function registerDCR(
  state: ReturnType<typeof createOAuthState>,
  redirect: string,
  authMethod: "none" | "client_secret_post",
): Promise<{ clientId: string; clientSecret?: string }> {
  const res = await state.router.request("/oauth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      redirect_uris: [redirect],
      token_endpoint_auth_method: authMethod,
    }),
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as { client_id: string; client_secret?: string };
  return { clientId: body.client_id, clientSecret: body.client_secret };
}

function pkcePair(): { verifier: string; challenge: string } {
  const verifier = b64url(randomBytes(32));
  return { verifier, challenge: b64url(createHash("sha256").update(verifier).digest()) };
}

// ---------------------------------------------------------------------------
// (a) DCR clients: no client_credentials, no self-approval
// ---------------------------------------------------------------------------

test("(a) DCR clients cannot use client_credentials", async () => {
  await withTempXDG(async () => {
    const ownerSecret = b64url(randomBytes(32));
    const state = await ownerState(ownerSecret, randomBytes(32));
    const pub = await registerDCR(state, "https://pub.example/cb", "none");
    const conf = await registerDCR(state, "https://conf.example/cb", "client_secret_post");
    expect(conf.clientSecret).toBeString();

    // Public DCR client attempting client_credentials.
    const r1 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: pub.clientId,
        client_secret: "anything",
      }).toString(),
    });
    expect(r1.status).toBe(401);

    // Confidential DCR client with its own CORRECT secret: still rejected.
    const r2 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: conf.clientId,
        client_secret: conf.clientSecret as string,
      }).toString(),
    });
    expect(r2.status).toBe(401);

    // Owner client with owner secret still works (sanity).
    const r3 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: "owner-client",
        client_secret: ownerSecret,
      }).toString(),
    });
    expect(r3.status).toBe(200);
  });
});

test("(a) DCR registration rejects client_credentials grant", async () => {
  await withTempXDG(async () => {
    const ownerSecret = b64url(randomBytes(32));
    const state = await ownerState(ownerSecret, randomBytes(32));
    for (const grantTypes of [["client_credentials"], ["authorization_code", "client_credentials"]]) {
      const res = await state.router.request("/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["https://x.example/cb"], grant_types: grantTypes }),
      });
      expect(res.status).toBe(400);
    }
  });
});

test("(a) DCR clients cannot approve authorize without the owner secret", async () => {
  await withTempXDG(async () => {
    const ownerSecret = b64url(randomBytes(32));
    const state = await ownerState(ownerSecret, randomBytes(32));
    const pub = await registerDCR(state, "https://pub.example/cb", "none");
    const conf = await registerDCR(state, "https://conf.example/cb", "client_secret_post");

    for (const cid of [pub.clientId, conf.clientId]) {
      const { challenge } = pkcePair();
      const base = {
        client_id: cid,
        redirect_uri: cid === pub.clientId ? "https://pub.example/cb" : "https://conf.example/cb",
        scope: "read",
        code_challenge: challenge,
      };
      const post = (secret?: string): Promise<Response> =>
        (async () =>
          await state.router.request("/oauth/authorize", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams(secret === undefined ? base : { ...base, client_secret: secret }).toString(),
          }))();

      // No secret, DCR's own secret, and wrong secret all fail.
      expect((await post()).status).toBe(401);
      if (cid === conf.clientId) {
        expect((await post(conf.clientSecret as string)).status).toBe(401);
      }
      expect((await post("wrong-owner-secret")).status).toBe(401);
      // Owner secret approves.
      const ok = await post(ownerSecret);
      expect(ok.status).toBe(302);
      expect(ok.headers.get("location") ?? "").toContain("code=");
    }
  });
});

test("(a) authorize fails closed (503) when server is unconfigured", async () => {
  await withTempXDG(async () => {
    const state = createOAuthState({
      publicUrl: "http://127.0.0.1:3999",
      config: null,
      capabilities: { read: true, write: false, execute: false },
      serverSecret: randomBytes(32),
      staticBearerEnabled: false,
    });
    const { challenge } = pkcePair();
    const res = await state.router.request("/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "anyone",
        redirect_uri: "https://x.example/cb",
        scope: "read",
        code_challenge: challenge,
        client_secret: "whatever",
      }).toString(),
    });
    expect(res.status).toBe(503);
  });
});

// ---------------------------------------------------------------------------
// (b) Dangling symlink write escape
// ---------------------------------------------------------------------------

test("(b) dangling symlink inside jail is rejected for write", async () => {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "rwx-dangle-")));
  const outside = path.join(tmpdir(), `outside-escape-${process.pid}.txt`);
  if (existsSync(outside)) rmSync(outside);
  symlinkSync(outside, path.join(root, "dangling.txt"));
  await expect(resolveJailedPath(root, "dangling.txt", "write")).rejects.toThrow(/symlink write target/);
  expect(existsSync(outside)).toBe(false);

  // Dangling symlink as an intermediate directory also fails.
  symlinkSync(path.join(tmpdir(), `no-such-dir-${process.pid}`), path.join(root, "dangling-dir"));
  await expect(resolveJailedPath(root, "dangling-dir/file.txt", "write")).rejects.toThrow();

  // A healthy interior symlink still resolves (no behavior regression).
  mkdirSync(path.join(root, "real"));
  writeFileSync(path.join(root, "real", "ok.txt"), "hi");
  symlinkSync(path.join(root, "real"), path.join(root, "ok-link"));
  const resolved = await resolveJailedPath(root, "ok-link/ok.txt", "write");
  expect(resolved).toBe(path.join(root, "real", "ok.txt"));
});

// ---------------------------------------------------------------------------
// (c) Root "/" handling
// ---------------------------------------------------------------------------

test("(c) resolveJailedPath('/', 'etc', 'read') succeeds", async () => {
  const resolved = await resolveJailedPath("/", "etc", "read");
  expect(resolved).toBe("/etc");
});

// ---------------------------------------------------------------------------
// (d) --config rotation revokes old JWTs
// ---------------------------------------------------------------------------

test("(d) generateAndSaveConfig invalidates previously issued JWTs", async () => {
  await withTempXDG(async () => {
    const creds1 = await generateAndSaveConfig({ withStaticBearer: false });
    const cfg1 = loadConfig();
    expect(cfg1?.client_id).toBe(creds1.clientId);
    const secret1 = getOrCreateJwtSecret();
    const st1 = createOAuthState({
      publicUrl: "http://127.0.0.1:3999",
      config: cfg1,
      capabilities: { read: true, write: true, execute: true },
      serverSecret: secret1,
      staticBearerEnabled: false,
    });
    const tokRes = await st1.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: creds1.clientId,
        client_secret: creds1.clientSecretPlain,
      }).toString(),
    });
    expect(tokRes.status).toBe(200);
    const oldToken = ((await tokRes.json()) as { access_token: string }).access_token;
    expect(await st1.verifyAccessToken(oldToken)).not.toBeNull();

    // Register a DCR client, then rotate.
    const reg = await st1.router.request("/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://keep.example/cb"] }),
    });
    expect(reg.status).toBe(201);
    expect(loadPersistedClients().length).toBeGreaterThan(0);

    await generateAndSaveConfig({ withStaticBearer: false });
    const secret2 = getOrCreateJwtSecret();
    expect(secret2.equals(secret1)).toBe(false);
    expect(loadPersistedClients()).toEqual([]);

    const st2 = createOAuthState({
      publicUrl: "http://127.0.0.1:3999",
      config: loadConfig(),
      capabilities: { read: true, write: true, execute: true },
      serverSecret: secret2,
      staticBearerEnabled: false,
    });
    expect(await st2.verifyAccessToken(oldToken)).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// (e) bwrap honors the tool cwd
// ---------------------------------------------------------------------------

test("(e) executeSandboxed runs inside the requested subdirectory", async () => {
  if (!isBwrapAvailable()) return; // needs bubblewrap
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "rwx-cwd-")));
  mkdirSync(path.join(root, "sub"));
  writeFileSync(path.join(root, "sub", "marker.txt"), "x");
  const res = await executeSandboxed(
    root,
    { command: "pwd", cwd: "sub", timeout_ms: 15000 },
    { writable: false, allowUnsafeShell: true, allowNet: false },
  );
  expect(res.exit_code).toBe(0);
  expect(res.stdout.trim()).toBe(path.join(root, "sub"));
});

test("(e) output is capped (combined 256 KiB) and huge output kills promptly", async () => {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "rwx-cap-")));
  const started = Date.now();
  const res = await executeSandboxed(
    root,
    { command: "yes | head -c 3000000", timeout_ms: 30000 },
    { writable: false, allowUnsafeShell: true, allowNet: false },
  );
  const elapsed = Date.now() - started;
  expect(res.truncated).toBe(true);
  // Retained child output obeys the combined 256 KiB cap (the kill note the
  // server appends to stderr is metadata, not child output).
  expect(Buffer.byteLength(res.stdout, "utf8")).toBeLessThanOrEqual(256 * 1024);
  expect(Buffer.byteLength(res.stdout, "utf8") + Buffer.byteLength(res.stderr, "utf8")).toBeLessThanOrEqual(
    256 * 1024 + 1024,
  );
  // Old behavior spun until the 30s timeout; the ceiling kill is far faster.
  expect(elapsed).toBeLessThan(20000);
});

// ---------------------------------------------------------------------------
// (f) token scopes gate tools on /mcp
// ---------------------------------------------------------------------------

async function mcpRpc(
  app: { request: (input: string, init?: RequestInit) => Response | Promise<Response> },
  token: string,
  body: unknown,
  sessionId?: string,
): Promise<{ status: number; headers: Headers; json: unknown }> {
  const res = await app.request("/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${token}`,
      ...(sessionId ? { "mcp-session-id": sessionId } : {}),
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json: unknown = null;
  try {
    json = text ? (JSON.parse(text) as unknown) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, json };
}

function toolNames(payload: unknown): string[] {
  const result = (payload as { result?: { tools?: { name?: string }[] } } | null)?.result;
  return (result?.tools ?? []).map((t) => t.name ?? "?").sort();
}

test("(f) stateless: stale Mcp-Session-Id never 404s; scopes isolate per request", async () => {
  await withTempXDG(async () => {
    const creds = await generateAndSaveConfig({ withStaticBearer: false });
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), "rwx-scope-")));
    const { app } = buildApp({
      help: false,
      version: false,
      config: false,
      root,
      rootRealPath: root,
      read: true,
      write: true,
      execute: true,
      host: "127.0.0.1",
      port: 3999,
      publicUrl: "http://127.0.0.1:3999",
      allowUnsafeShell: true,
      allowSystemRoot: false,
      allowNet: false,
    });
    const secret = getOrCreateJwtSecret();
    const oauth = createOAuthState({
      publicUrl: "http://127.0.0.1:3999",
      config: loadConfig(),
      capabilities: { read: true, write: true, execute: true },
      serverSecret: secret,
      staticBearerEnabled: false,
    });
    const mint = async (scope?: string): Promise<string> => {
      const params = new URLSearchParams({
        grant_type: "client_credentials",
        client_id: creds.clientId,
        client_secret: creds.clientSecretPlain,
      });
      if (scope !== undefined) params.set("scope", scope);
      const res = await oauth.router.request("/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: params.toString(),
      });
      expect(res.status).toBe(200);
      return ((await res.json()) as { access_token: string }).access_token;
    };
    const readToken = await mint("read");
    const fullToken = await mint();

    // 1. A request carrying a random/stale session id (restarted-server /
    // multi-worker simulation) succeeds with 200 and NEVER 404s. No prior
    // initialize handshake is needed: each POST is self-contained.
    const stale = await mcpRpc(
      app,
      readToken,
      { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
      "stale-session-from-restarted-server",
    );
    expect(stale.status).toBe(200);
    expect(stale.headers.get("content-type") ?? "").toContain("application/json");
    expect(toolNames(stale.json)).toEqual(["list_directory", "read_file", "search_files", "stat_path"]);

    // 2a. Read-only JWT on an -rwx server only sees read tools, per request.
    const list = await mcpRpc(app, readToken, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    expect(list.status).toBe(200);
    expect(toolNames(list.json)).toEqual(["list_directory", "read_file", "search_files", "stat_path"]);

    // Write/execute invocations with the read token fail (tool not registered
    // for this request's scoped server).
    for (const [idx, name, args] of [
      [3, "write_file", { path: "x.txt", content: "hi" }],
      [4, "execute_command", { command: "echo hi" }],
    ] as const) {
      const call = await mcpRpc(
        app,
        readToken,
        { jsonrpc: "2.0", id: idx, method: "tools/call", params: { name, arguments: args } },
      );
      expect(call.status).toBe(200);
      const payload = call.json as { error?: unknown; result?: { isError?: boolean } } | null;
      expect(payload !== null && (payload.error !== undefined || payload.result?.isError === true)).toBe(true);
    }

    // 2b. A full-scope JWT on the same server sees everything...
    const fullList = await mcpRpc(app, fullToken, { jsonrpc: "2.0", id: 5, method: "tools/list", params: {} });
    expect(fullList.status).toBe(200);
    expect(toolNames(fullList.json)).toContain("write_file");
    expect(toolNames(fullList.json)).toContain("execute_command");

    // ...with zero cross-request leakage: the read token is still read-only.
    const again = await mcpRpc(app, readToken, { jsonrpc: "2.0", id: 6, method: "tools/list", params: {} });
    expect(again.status).toBe(200);
    expect(toolNames(again.json)).toEqual(["list_directory", "read_file", "search_files", "stat_path"]);
  });
});

test("(f) GET/DELETE /mcp: authenticated 405 Allow POST, unauthenticated 401", async () => {
  await withTempXDG(async () => {
    const creds = await generateAndSaveConfig({ withStaticBearer: false });
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), "rwx-method-")));
    const { app } = buildApp({
      help: false,
      version: false,
      config: false,
      root,
      rootRealPath: root,
      read: true,
      write: false,
      execute: false,
      host: "127.0.0.1",
      port: 3999,
      publicUrl: "http://127.0.0.1:3999",
      allowUnsafeShell: false,
      allowSystemRoot: false,
      allowNet: false,
    });
    const secret = getOrCreateJwtSecret();
    const oauth = createOAuthState({
      publicUrl: "http://127.0.0.1:3999",
      config: loadConfig(),
      capabilities: { read: true, write: false, execute: false },
      serverSecret: secret,
      staticBearerEnabled: false,
    });
    const params = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: creds.clientId,
      client_secret: creds.clientSecretPlain,
    });
    const tokRes = await oauth.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: params.toString(),
    });
    expect(tokRes.status).toBe(200);
    const token = ((await tokRes.json()) as { access_token: string }).access_token;

    for (const method of ["GET", "DELETE"] as const) {
      const authed = await app.request("/mcp", {
        method,
        headers: { Authorization: `Bearer ${token}`, Accept: "application/json, text/event-stream" },
      });
      expect(authed.status).toBe(405);
      expect(authed.headers.get("allow")).toBe("POST");

      const unauthed = await app.request("/mcp", { method });
      expect(unauthed.status).toBe(401);
      expect(unauthed.headers.get("www-authenticate") ?? "").toContain("oauth-protected-resource");
    }
  });
});
