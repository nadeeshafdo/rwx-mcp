import { test, expect } from "bun:test";
import { mkdtempSync, statSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { createOAuthState } from "../src/auth/oauth.ts";
import {
  generateAndSaveConfig,
  getOrCreateJwtSecret,
  loadPersistedClients,
  oauthStatePath,
} from "../src/cli/config.ts";

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function withTempXDG<T>(fn: (dir: string) => Promise<T> | T): Promise<T> {
  const prev = process.env["XDG_CONFIG_HOME"];
  const dir = mkdtempSync(path.join(tmpdir(), "rwx-compat-"));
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

const URL_SAFE = /^[A-Za-z0-9_-]+$/;

test("generated secrets are strictly URL-safe base64url", async () => {
  await withTempXDG(async () => {
    const creds = await generateAndSaveConfig({ withStaticBearer: true });
    expect(creds.clientId).toMatch(URL_SAFE);
    expect(creds.clientSecretPlain).toMatch(URL_SAFE);
    expect(creds.staticBearerTokenPlain ?? "").toMatch(URL_SAFE);
    expect(creds.clientId).toHaveLength(32);
    expect(creds.clientSecretPlain).toHaveLength(256);
    expect((creds.staticBearerTokenPlain ?? "")).toHaveLength(64);
    for (const ch of ["%", "&", "+", "=", "?", "/", " ", "~", "!", "@", "#", "$"]) {
      expect(creds.clientSecretPlain.includes(ch)).toBe(false);
    }
  });
});

function confidentialState(publicUrl = "http://127.0.0.1:3999") {
  const secret = randomBytes(32);
  const clientSecret = b64url(randomBytes(32));
  return Bun.password
    .hash(clientSecret, { algorithm: "argon2id" })
    .then((hash) => ({
      clientSecret,
      state: createOAuthState({
        publicUrl,
        config: {
          client_id: "preconf-client",
          client_secret_hash: hash,
          created_at: new Date().toISOString(),
        },
        capabilities: { read: true, write: true, execute: false },
        serverSecret: secret,
        staticBearerEnabled: false,
      }),
    }));
}

test("protected-resource metadata on base, /mcp, and wildcard paths", async () => {
  await withTempXDG(async () => {
    const { state } = await confidentialState();
    const expected = {
      resource: "http://127.0.0.1:3999/mcp",
      authorization_servers: ["http://127.0.0.1:3999"],
    };
    for (const p of [
      "/.well-known/oauth-protected-resource",
      "/.well-known/oauth-protected-resource/mcp",
      "/.well-known/oauth-protected-resource/anything-else",
    ]) {
      const res = await state.router.request(p);
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body["resource"]).toBe(expected.resource);
      expect(body["authorization_servers"]).toEqual(expected.authorization_servers);
    }
  });
});

test("token endpoint accepts client_secret_basic (form + JSON) with url-decoding", async () => {
  await withTempXDG(async () => {
    const { state, clientSecret } = await confidentialState();
    const basic = (id: string, secret: string): string =>
      `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64")}`;

    // form body, secret via Basic only
    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: "preconf-client" });
    const r1 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: basic("preconf-client", clientSecret),
      },
      body: form.toString(),
    });
    expect(r1.status).toBe(200);

    // JSON body, secret via Basic only
    const r2 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: basic("preconf-client", clientSecret),
      },
      body: JSON.stringify({ grant_type: "client_credentials", client_id: "preconf-client" }),
    });
    expect(r2.status).toBe(200);

    // percent-encoded secret decodes per RFC 6749 §2.3.1
    const first = clientSecret[0] as string;
    const encoded = clientSecret.replace(first, `%${first.charCodeAt(0).toString(16).toUpperCase()}`);
    const r3 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`preconf-client:${encoded}`).toString("base64")}`,
      },
      body: new URLSearchParams({ grant_type: "client_credentials", client_id: "preconf-client" }).toString(),
    });
    expect(r3.status).toBe(200);

    // conflicting Basic vs body client_id is rejected
    const r4 = await state.router.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: basic("other-client", clientSecret),
      },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: "preconf-client",
        client_secret: clientSecret,
      }).toString(),
    });
    expect(r4.status).toBe(401);
  });
});

test("DCR public client (none) completes PKCE with owner approval", async () => {
  await withTempXDG(async () => {
    const { state, clientSecret: ownerSecret } = await confidentialState();
    const reg = await state.router.request("/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["https://gemini.example/cb"],
        client_name: "gemini-test",
        grant_types: ["authorization_code"],
        token_endpoint_auth_method: "none",
      }),
    });
    expect(reg.status).toBe(201);
    const regBody = (await reg.json()) as Record<string, unknown>;
    expect(typeof regBody["client_id"]).toBe("string");
    expect(regBody["client_secret"]).toBeUndefined();
    expect(regBody["token_endpoint_auth_method"]).toBe("none");
    const cid = regBody["client_id"] as string;

    const verifier = b64url(randomBytes(32));
    const challenge = b64url(createHash("sha256").update(verifier).digest());
    const getRes = await state.router.request(
      `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cid)}&redirect_uri=${encodeURIComponent("https://gemini.example/cb")}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`,
    );
    expect(getRes.status).toBe(200);

    // Owner approval is mandatory even for public DCR clients.
    const noSecret = await state.router.request("/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: cid,
        redirect_uri: "https://gemini.example/cb",
        scope: "read",
        code_challenge: challenge,
      }).toString(),
    });
    expect(noSecret.status).toBe(401);

    const postRes = await state.router.request("/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: cid,
        redirect_uri: "https://gemini.example/cb",
        scope: "read",
        code_challenge: challenge,
        client_secret: ownerSecret,
      }).toString(),
    });
    expect(postRes.status).toBe(302);
    const code = new URL(postRes.headers.get("location") ?? "").searchParams.get("code");
    expect(code).toBeTruthy();

    const tok = await state.router.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code as string,
        redirect_uri: "https://gemini.example/cb",
        client_id: cid,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tok.status).toBe(200);
    const tokBody = (await tok.json()) as { access_token: string };
    const info = await state.verifyAccessToken(tokBody.access_token);
    expect(info?.clientId).toBe(cid);
  });
});

test("DCR persists clients + JWT key with mode 0600 across restarts", async () => {
  await withTempXDG(async (dir) => {
    const secretA = getOrCreateJwtSecret();
    expect(getOrCreateJwtSecret().equals(secretA)).toBe(true);

    const { state } = await confidentialState();
    const reg = await state.router.request("/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["https://client.example/cb"],
        token_endpoint_auth_method: "client_secret_post",
      }),
    });
    expect(reg.status).toBe(201);
    const { client_id: cid } = (await reg.json()) as { client_id: string };

    const p = oauthStatePath();
    expect(existsSync(p)).toBe(true);
    expect(statSync(p).mode & 0o777).toBe(0o600);
    const file = JSON.parse(readFileSync(p, "utf8") as string) as {
      clients: { client_id: string; client_secret_hash: string | null }[];
    };
    expect(file.clients.some((c) => c.client_id === cid)).toBe(true);
    expect(loadPersistedClients().some((c) => c.client_id === cid)).toBe(true);

    // New router instance (simulated restart) still honors the registration.
    const { state: state2 } = await confidentialState();
    const getRes = await state2.router.request(
      `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cid)}&redirect_uri=${encodeURIComponent("https://client.example/cb")}&code_challenge=abc&code_challenge_method=S256`,
    );
    expect(getRes.status).toBe(200);
    // Unknown redirect is rejected without breaking the legitimate one.
    const bad = await state2.router.request(
      `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cid)}&redirect_uri=${encodeURIComponent("https://evil.example/cb")}&code_challenge=abc&code_challenge_method=S256`,
    );
    expect(bad.status).toBe(400);
    void dir;
  });
});
