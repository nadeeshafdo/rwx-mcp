import { test, expect } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { createOAuthState } from "../src/auth/oauth.ts";
import { buildApp } from "../src/app.ts";

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function makeState(staticToken?: string) {
  const clientSecret = "test-secret-" + randomBytes(8).toString("hex");
  const hash = await Bun.password.hash(clientSecret, { algorithm: "argon2id" });
  let staticHash: string | undefined;
  if (staticToken) staticHash = await Bun.password.hash(staticToken, { algorithm: "argon2id" });
  const opts = {
    publicUrl: "http://127.0.0.1:3999",
    config: { client_id: "test-client", client_secret_hash: hash, ...(staticHash ? { static_bearer_token_hash: staticHash } : {}), created_at: new Date().toISOString() },
    capabilities: { read: true, write: true, execute: false },
    serverSecret: randomBytes(32),
    staticBearerEnabled: Boolean(staticToken),
  };
  const state = createOAuthState(opts);
  return { state, clientSecret };
}

test("unauthenticated /mcp returns 401 with WWW-Authenticate metadata header (unit)", async () => {
  const { state } = await makeState();
  const req = new Request("http://127.0.0.1:3999/mcp", { method: "POST", body: "{}" });
  let status = 0;
  let www: string | null = null;
  const c = {
    req: { header: (n: string) => (n.toLowerCase() === "authorization" ? null as unknown as string : req.headers.get(n) ?? undefined) },
    json: (o: unknown, s = 200) => {
      status = s;
      return new Response(JSON.stringify(o), { status: s });
    },
    header: (n: string, v: string) => {
      if (n === "WWW-Authenticate") www = v;
    },
  };
  await state.authMiddleware(c as never, async () => {});
  expect(status).toBe(401);
  expect(www ?? "").toContain("oauth-protected-resource");
});

test("OAuth 2.1 PKCE flow succeeds", async () => {
  const { state, clientSecret } = await makeState();
  const app = state.router;
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  // GET authorize page
  const authUrl = `/oauth/authorize?response_type=code&client_id=test-client&redirect_uri=${encodeURIComponent("https://client.example/cb")}&scope=${encodeURIComponent("read write")}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&state=xyz`;
  const getRes = await app.request(authUrl);
  expect(getRes.status).toBe(200);
  // POST approve with correct secret
  const form = new URLSearchParams({
    client_id: "test-client",
    redirect_uri: "https://client.example/cb",
    scope: "read write",
    state: "xyz",
    code_challenge: challenge,
    client_secret: clientSecret,
  });
  const postRes = await app.request("/oauth/authorize", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  expect(postRes.status).toBe(302);
  const loc = postRes.headers.get("location") ?? "";
  expect(loc).toContain("https://client.example/cb");
  const code = new URL(loc).searchParams.get("code");
  expect(code).toBeTruthy();
  // Exchange via token endpoint (confidential client: secret required)
  const tokenForm = new URLSearchParams({
    grant_type: "authorization_code",
    code: code as string,
    redirect_uri: "https://client.example/cb",
    client_id: "test-client",
    code_verifier: verifier,
    client_secret: clientSecret,
  });
  const tokRes = await app.request("/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: tokenForm.toString(),
  });
  expect(tokRes.status).toBe(200);
  const tok = (await tokRes.json()) as { access_token: string };
  expect(typeof tok.access_token).toBe("string");
  // Verify token works via middleware
  const info = await state.verifyAccessToken(tok.access_token);
  expect(info?.clientId).toBe("test-client");
});

test("invalid secret fails token + authorize", async () => {
  const { state } = await makeState();
  const app = state.router;
  // client_credentials with wrong secret
  const form = new URLSearchParams({ grant_type: "client_credentials", client_id: "test-client", client_secret: "wrong" });
  const res = await app.request("/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  expect(res.status).toBe(401);
  // PKCE verifier mismatch
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  const form2 = new URLSearchParams({
    client_id: "test-client",
    redirect_uri: "https://client.example/cb",
    scope: "read",
    state: "s",
    code_challenge: challenge,
    client_secret: "wrong-secret",
  });
  const res2 = await app.request("/oauth/authorize", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form2.toString(),
  });
  expect([401, 400]).toContain(res2.status);
});

test("static Bearer fallback works", async () => {
  const staticToken = b64url(randomBytes(48));
  const { state } = await makeState(staticToken);
  expect(await state.verifyStaticBearer(staticToken)).toBe(true);
  expect(await state.verifyStaticBearer("nope")).toBe(false);
});

test("buildApp /mcp unauthenticated returns 401 with metadata header (integration)", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "rwx-app-"));
  const prev = process.env["XDG_CONFIG_HOME"];
  const cfgHome = mkdtempSync(path.join(tmpdir(), "rwx-cfg-"));
  process.env["XDG_CONFIG_HOME"] = cfgHome;
  try {
    const { app } = buildApp({
      help: false,
      version: false,
      config: false,
      root: dir,
      rootRealPath: dir,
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
    const res = await app.request("/mcp", { method: "POST", body: "{}" });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate") ?? "").toContain("oauth-protected-resource");
    const rm = await app.request("/.well-known/oauth-protected-resource");
    expect(rm.status).toBe(200);
    const srv = await app.request("/.well-known/oauth-authorization-server");
    expect(srv.status).toBe(200);
    const meta = (await srv.json()) as Record<string, unknown>;
    expect(meta["code_challenge_methods_supported"]).toEqual(["S256"]);
  } finally {
    if (prev === undefined) delete process.env["XDG_CONFIG_HOME"];
    else process.env["XDG_CONFIG_HOME"] = prev;
  }
});
