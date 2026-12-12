import { test, expect, spyOn } from "bun:test";
import {
  mkdtempSync,
  mkdirSync,
  symlinkSync,
  writeFileSync,
  readFileSync,
  readlinkSync,
  existsSync,
  realpathSync,
} from "node:fs";
import { tmpdir, homedir } from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { parseArgs, usage } from "../src/cli/args.ts";
import {
  buildBwrapArgs,
  executeSandboxed,
  isBwrapAvailable,
} from "../src/security/sandbox.ts";
import { createOAuthState } from "../src/auth/oauth.ts";
import {
  handleDeletePath,
  handleListDirectory,
  handleMovePath,
  type ToolContext,
} from "../src/mcp/tools.ts";
import { buildApp } from "../src/app.ts";
import {
  generateAndSaveConfig,
  getOrCreateJwtSecret,
  loadConfig,
  MAX_DCR_CLIENTS,
} from "../src/cli/config.ts";

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function withTempXDG<T>(fn: (dir: string) => Promise<T> | T): Promise<T> {
  const prev = process.env["XDG_CONFIG_HOME"];
  const dir = mkdtempSync(path.join(tmpdir(), "rwx-p2-"));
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

function tmpRoot(prefix: string): string {
  return realpathSync(mkdtempSync(path.join(tmpdir(), prefix)));
}

type OAuthState = ReturnType<typeof createOAuthState>;

function ownerState(ownerSecret: string, serverSecret: Buffer): Promise<OAuthState> {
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
  state: OAuthState,
  redirect: string,
  authMethod: "none" | "client_secret_post",
): Promise<{ clientId: string; clientSecret?: string }> {
  const res = await state.router.request("/oauth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirect], token_endpoint_auth_method: authMethod }),
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as { client_id: string; client_secret?: string };
  return { clientId: body.client_id, clientSecret: body.client_secret };
}

async function approve(
  state: OAuthState,
  clientId: string,
  redirect: string,
  ownerSecret: string,
): Promise<{ code: string; verifier: string }> {
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  const post = await state.router.request("/oauth/authorize", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirect,
      scope: "read",
      code_challenge: challenge,
      client_secret: ownerSecret,
    }).toString(),
  });
  expect(post.status).toBe(302);
  const code = new URL(post.headers.get("location") ?? "").searchParams.get("code");
  expect(typeof code).toBe("string");
  return { code: code as string, verifier };
}

// ---------------------------------------------------------------------------
// 1. --allow-net CLI parsing
// ---------------------------------------------------------------------------

test("CLI --allow-net defaults false and parses when passed", () => {
  const r1 = tmpRoot("rwx-p2-cli-");
  expect(parseArgs(["-d", r1, "-r"]).allowNet).toBe(false);
  const r2 = tmpRoot("rwx-p2-cli-");
  expect(parseArgs(["-d", r2, "-rwx", "--allow-net"]).allowNet).toBe(true);
  expect(usage()).toContain("--allow-net");
  expect(usage()).toContain("--unshare-net");
});

// ---------------------------------------------------------------------------
// 2. bwrap network isolation + clean env
// ---------------------------------------------------------------------------

test("buildBwrapArgs isolates net by default, omits --unshare-net with allowNet", () => {
  const root = tmpRoot("rwx-p2-bwrap-");
  const isolated = buildBwrapArgs(root, false, root, false);
  expect(isolated).toContain("--unshare-net");
  expect(isolated).toContain("--clearenv");
  const idx = isolated.indexOf("--chdir");
  expect(idx).toBeGreaterThan(-1);
  expect(isolated[idx + 1]).toBe(root);
  const allowed = buildBwrapArgs(root, false, root, true);
  expect(allowed).not.toContain("--unshare-net");
  expect(allowed).toContain("--clearenv");
});

test("sandbox env is scrubbed (HOME=/tmp, fixed PATH, no host leaks)", async () => {
  if (!isBwrapAvailable()) return; // needs bubblewrap
  const root = tmpRoot("rwx-p2-env-");
  const res = await executeSandboxed(
    root,
    { command: "env | sort", timeout_ms: 15000 },
    { writable: false, allowUnsafeShell: true, allowNet: false },
  );
  expect(res.exit_code).toBe(0);
  const lines = res.stdout.trim().split("\n");
  const get = (k: string): string | undefined =>
    lines.find((l) => l.startsWith(`${k}=`))?.slice(k.length + 1);
  expect(get("HOME")).toBe("/tmp");
  expect(get("PATH")).toBe("/usr/local/bin:/usr/bin:/bin");
  expect(get("TERM")).toBe("xterm-256color");
  expect(typeof get("LANG")).toBe("string");
  const home = homedir();
  for (const l of lines) {
    expect(l.includes(home) && home !== "/tmp").toBe(false);
  }
  expect(lines.some((l) => /fnm|sdkman|cargo|\.nvm/i.test(l))).toBe(false);
});

test("default sandbox is network-isolated; allowNet shares host netns", async () => {
  if (!isBwrapAvailable()) return; // needs bubblewrap
  const root = tmpRoot("rwx-p2-net-");
  const outside = readlinkSync("/proc/self/ns/net");
  const isolated = await executeSandboxed(
    root,
    { command: "readlink /proc/self/ns/net", timeout_ms: 15000 },
    { writable: false, allowUnsafeShell: true, allowNet: false },
  );
  expect(isolated.exit_code).toBe(0);
  expect(isolated.stdout.trim()).not.toBe(outside);
  const shared = await executeSandboxed(
    root,
    { command: "readlink /proc/self/ns/net", timeout_ms: 15000 },
    { writable: false, allowUnsafeShell: true, allowNet: true },
  );
  expect(shared.exit_code).toBe(0);
  expect(shared.stdout.trim()).toBe(outside);
});

// ---------------------------------------------------------------------------
// 3. Confidential token exchange requires the client secret
// ---------------------------------------------------------------------------

test("confidential client must present client_secret at token exchange", async () => {
  await withTempXDG(async () => {
    const ownerSecret = b64url(randomBytes(32));
    const state = await ownerState(ownerSecret, randomBytes(32));
    const redirect = "https://conf.example/cb";
    const reg = await registerDCR(state, redirect, "client_secret_post");
    const dcrSecret = reg.clientSecret as string;

    const tokenBody = (extra: Record<string, string>): string =>
      new URLSearchParams({
        grant_type: "authorization_code",
        redirect_uri: redirect,
        client_id: reg.clientId,
        ...extra,
      }).toString();

    // No secret at all -> 401 invalid_client (code stays valid).
    const first = await approve(state, reg.clientId, redirect, ownerSecret);
    const noSecret = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: tokenBody({ code: first.code, code_verifier: first.verifier }),
    });
    expect(noSecret.status).toBe(401);
    expect(((await noSecret.json()) as { error: string }).error).toBe("invalid_client");

    // Wrong secret -> 401.
    const second = await approve(state, reg.clientId, redirect, ownerSecret);
    const wrong = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: tokenBody({ code: second.code, code_verifier: second.verifier, client_secret: "wrong" }),
    });
    expect(wrong.status).toBe(401);

    // Valid secret via client_secret_post -> 200 (reuses first code).
    const post = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: tokenBody({ code: first.code, code_verifier: first.verifier, client_secret: dcrSecret }),
    });
    expect(post.status).toBe(200);

    // Valid secret via client_secret_basic -> 200.
    const third = await approve(state, reg.clientId, redirect, ownerSecret);
    const basic = await state.router.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${encodeURIComponent(reg.clientId)}:${encodeURIComponent(dcrSecret)}`).toString("base64")}`,
      },
      body: tokenBody({ code: third.code, code_verifier: third.verifier }),
    });
    expect(basic.status).toBe(200);

    // Pre-configured owner client: same rule (no secret -> 401).
    const ownerApproval = await approve(state, "owner-client", redirect, ownerSecret);
    const ownerNoSecret = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: tokenBody({
        code: ownerApproval.code,
        code_verifier: ownerApproval.verifier,
        client_id: "owner-client",
      }),
    });
    expect(ownerNoSecret.status).toBe(401);
  });
});

test("public (none) DCR client exchanges with PKCE only", async () => {
  await withTempXDG(async () => {
    const ownerSecret = b64url(randomBytes(32));
    const state = await ownerState(ownerSecret, randomBytes(32));
    const redirect = "https://pub.example/cb";
    const pub = await registerDCR(state, redirect, "none");
    const { code, verifier } = await approve(state, pub.clientId, redirect, ownerSecret);
    const tok = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirect,
        client_id: pub.clientId,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tok.status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// 4. delete/move/list edge cases
// ---------------------------------------------------------------------------

function toolCtx(root: string): ToolContext {
  return { rootRealPath: root, writableRoot: true, allowUnsafeShell: true, allowNet: false };
}

function toolText(res: { content: { type: string; text: string }[] }): string {
  const first = res.content[0];
  expect(first).toBeDefined();
  return (first as { text: string }).text;
}

test("delete_path on a symlink removes the link, keeps the target", async () => {
  const root = tmpRoot("rwx-p2-del-");
  writeFileSync(path.join(root, "target.txt"), "important");
  symlinkSync(path.join(root, "target.txt"), path.join(root, "link.txt"));
  const res = await handleDeletePath(toolCtx(root), { path: "link.txt" });
  expect("isError" in res).toBe(false);
  expect(toolText(res)).toContain('"ok"');
  expect(existsSync(path.join(root, "link.txt"))).toBe(false);
  expect(readFileSync(path.join(root, "target.txt"), "utf8")).toBe("important");
});

test("move_path with src '.' fails without touching the root jail", async () => {
  const root = tmpRoot("rwx-p2-move-");
  writeFileSync(path.join(root, "marker.txt"), "stay");
  const res = await handleMovePath(toolCtx(root), { src: ".", dest: "moved-root" });
  expect("isError" in res).toBe(true);
  expect(existsSync(path.join(root, "marker.txt"))).toBe(true);
  expect(existsSync(path.join(root, "moved-root"))).toBe(false);
  const res2 = await handleMovePath(toolCtx(root), { src: "marker.txt", dest: "." });
  expect("isError" in res2).toBe(true);
});

test("list_directory respect_gitignore:false shows .git and node_modules", async () => {
  const root = tmpRoot("rwx-p2-list-");
  mkdirSync(path.join(root, ".git"), { recursive: true });
  writeFileSync(path.join(root, ".git", "HEAD"), "ref");
  mkdirSync(path.join(root, "node_modules", "pkg"), { recursive: true });
  writeFileSync(path.join(root, "node_modules", "pkg", "index.js"), "x");
  writeFileSync(path.join(root, "real.txt"), "x");

  const off = await handleListDirectory(toolCtx(root), {
    path: ".",
    recursive: true,
    respect_gitignore: false,
  });
  expect("isError" in off).toBe(false);
  const entriesOff = (JSON.parse(toolText(off)) as { entries: string[] }).entries;
  expect(entriesOff.some((e) => e.startsWith(".git"))).toBe(true);
  expect(entriesOff.some((e) => e.startsWith("node_modules"))).toBe(true);

  const on = await handleListDirectory(toolCtx(root), {
    path: ".",
    recursive: true,
    respect_gitignore: true,
  });
  expect("isError" in on).toBe(false);
  const entriesOn = (JSON.parse(toolText(on)) as { entries: string[] }).entries;
  expect(entriesOn.some((e) => e.startsWith(".git"))).toBe(false);
  expect(entriesOn.some((e) => e.startsWith("node_modules"))).toBe(false);
});

// ---------------------------------------------------------------------------
// 5. Resource bounds: DCR client cap (stateless: no session state to bound)
// ---------------------------------------------------------------------------

test("POST /oauth/register enforces the DCR client cap", async () => {
  await withTempXDG(async () => {
    const ownerSecret = b64url(randomBytes(32));
    const state = await ownerState(ownerSecret, randomBytes(32));
    expect(MAX_DCR_CLIENTS).toBe(100);
    for (let i = 0; i < MAX_DCR_CLIENTS; i++) {
      const res = await state.router.request("/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          redirect_uris: [`https://c${i}.example/cb`],
          token_endpoint_auth_method: "none",
        }),
      });
      expect(res.status).toBe(201);
    }
    const over = await state.router.request("/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://over.example/cb"] }),
    });
    expect(over.status).toBe(429);
    expect(((await over.json()) as { error: string }).error).toBe("too_many_clients");
  });
});

function mcpPost(
  app: { request: (input: string, init?: RequestInit) => Response | Promise<Response> },
  token: string,
  body: unknown,
  sessionId?: string,
): Promise<Response> {
  return app.request("/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${token}`,
      ...(sessionId ? { "mcp-session-id": sessionId } : {}),
    },
    body: JSON.stringify(body),
  }) as Promise<Response>;
}

function statelessTestApp() {
  const root = tmpRoot("rwx-p2-stateless-");
  writeFileSync(path.join(root, "a.txt"), "hello");
  const { app } = buildApp({
    help: false,
    version: false,
    config: false,
    root,
    rootRealPath: root,
    read: true,
    write: true,
    execute: false,
    host: "127.0.0.1",
    port: 3999,
    publicUrl: "http://127.0.0.1:3999",
    allowUnsafeShell: false,
    allowSystemRoot: false,
    allowNet: false,
  });
  return { app, root };
}

async function mintTokenFor(clientId: string, clientSecret: string, scope?: string): Promise<string> {
  const secret = getOrCreateJwtSecret();
  const oauth = createOAuthState({
    publicUrl: "http://127.0.0.1:3999",
    config: loadConfig(),
    capabilities: { read: true, write: true, execute: false },
    serverSecret: secret,
    staticBearerEnabled: false,
  });
  const params = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: clientId,
    client_secret: clientSecret,
  });
  if (scope !== undefined) params.set("scope", scope);
  const res = await oauth.router.request("/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: params.toString(),
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as { access_token: string }).access_token;
}

test("tool activity logs include exact arguments, returned results, outcomes, and duration", async () => {
  await withTempXDG(async () => {
    const creds = await generateAndSaveConfig({ withStaticBearer: false });
    const { app, root } = statelessTestApp();
    const token = await mintTokenFor(creds.clientId, creds.clientSecretPlain, "read write");
    const sensitivePath = "private-name.txt";
    const sensitiveContent = "DO_NOT_LOG_THIS_FILE_CONTENT";
    const consoleSpy = spyOn(console, "log").mockImplementation(() => {});
    try {
      const write = await mcpPost(app, token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "write_file", arguments: { path: sensitivePath, content: sensitiveContent } },
      });
      expect(write.status).toBe(200);
      expect(readFileSync(path.join(root, sensitivePath), "utf8")).toBe(sensitiveContent);

      const read = await mcpPost(app, token, {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "read_file", arguments: { path: sensitivePath } },
      });
      expect(read.status).toBe(200);
      const readBody = (await read.json()) as { result?: unknown };
      expect(JSON.stringify(readBody)).toContain(sensitiveContent);

      const missing = await mcpPost(app, token, {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "read_file", arguments: { path: "missing.txt" } },
      });
      expect(missing.status).toBe(200);
      expect(JSON.stringify(await missing.json())).toContain("isError");

      const logs = consoleSpy.mock.calls.map(([line]) => String(line));
      const events = logs
        .map((line) => {
          try {
            return JSON.parse(line) as {
              msg?: string;
              tool?: string;
              status?: string;
              duration_ms?: number;
              arguments?: unknown;
              result?: unknown;
            };
          } catch {
            return null;
          }
        })
        .filter((event) => event?.msg === "tool_call");
      const started = events.filter((event) => event?.status === "started");
      const completed = events.filter((event) => event?.duration_ms !== undefined);
      expect(started).toHaveLength(3);
      expect(started.map((event) => event?.tool).sort()).toEqual(["read_file", "read_file", "write_file"]);
      const writeEvent = started.find((event) => event?.tool === "write_file");
      const writeArgs = writeEvent?.arguments as { path?: string; content?: string } | undefined;
      expect(writeArgs?.path).toBe(sensitivePath);
      expect(writeArgs?.content).toBe(sensitiveContent);
      expect(logs.join("\\n")).toContain(sensitivePath);
      expect(logs.join("\\n")).toContain(sensitiveContent);
      expect(completed).toHaveLength(3);
      const readSuccess = completed.find((event) => event?.tool === "read_file" && event.status === "ok");
      expect(readSuccess?.result).toEqual(readBody.result);
      expect(JSON.stringify(readSuccess?.result)).toContain(sensitiveContent);
      expect(completed.some((event) => event?.tool === "write_file" && event.status === "ok")).toBe(true);
      expect(completed.some((event) => event?.tool === "read_file" && event.status === "error")).toBe(true);
      expect(completed.every((event) => typeof event?.duration_ms === "number")).toBe(true);
    } finally {
      consoleSpy.mockRestore();
    }
  });
});

test("stateless: 10 concurrent POST /mcp all succeed with application/json", async () => {
  await withTempXDG(async () => {
    const creds = await generateAndSaveConfig({ withStaticBearer: false });
    const { app } = statelessTestApp();
    const token = await mintTokenFor(creds.clientId, creds.clientSecretPlain, "read");
    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        mcpPost(app, token, { jsonrpc: "2.0", id: 100 + i, method: "tools/list", params: {} }),
      ),
    );
    for (const res of results) {
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type") ?? "").toContain("application/json");
      const body = (await res.json()) as { result?: { tools?: unknown[] } };
      expect(Array.isArray(body.result?.tools)).toBe(true);
    }
  });
});

test("stateless: parallel read_file calls succeed; stale session ids never 404", async () => {
  await withTempXDG(async () => {
    const creds = await generateAndSaveConfig({ withStaticBearer: false });
    const { app } = statelessTestApp();
    const token = await mintTokenFor(creds.clientId, creds.clientSecretPlain, "read");
    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        mcpPost(
          app,
          token,
          {
            jsonrpc: "2.0",
            id: 200 + i,
            method: "tools/call",
            params: { name: "read_file", arguments: { path: "a.txt" } },
          },
          `restarted-worker-session-${i}`,
        ),
      ),
    );
    for (const res of results) {
      // Stateless: unknown/stale session ids are ignored, never 404.
      expect(res.status).toBe(200);
      const body = (await res.json()) as { result?: { content?: { text?: string }[] } };
      expect(JSON.stringify(body)).toContain("hello");
    }
  });
});
