import { z } from "zod";
import { mkdirSync, writeFileSync, readFileSync, existsSync, chmodSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";

export const StoredConfigSchema = z.object({
  client_id: z.string().min(1),
  client_secret_hash: z.string().min(1),
  static_bearer_token_hash: z.string().optional(),
  created_at: z.string(),
});

export type StoredConfig = z.infer<typeof StoredConfigSchema>;

export function configDir(): string {
  const xdg = process.env["XDG_CONFIG_HOME"];
  if (xdg && xdg.trim() !== "") return path.join(xdg, "rwx-mcp");
  return path.join(homedir(), ".config", "rwx-mcp");
}

export function configPath(): string {
  return path.join(configDir(), "config.json");
}

function toUrlSafeBase64(buf: Buffer, length: number): string {
  const b64url = buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
  if (b64url.length < length) {
    // recurse with more bytes (extremely unlikely)
    return (b64url + toUrlSafeBase64(randomBytes(32), length)).slice(0, length);
  }
  return b64url.slice(0, length);
}

function randomUrlSafe(length: number): string {
  const bytesNeeded = Math.ceil((length * 3) / 4) + 8;
  return toUrlSafeBase64(randomBytes(bytesNeeded), length);
}

export interface GeneratedCredentials {
  clientId: string;
  clientSecretPlain: string;
  staticBearerTokenPlain: string | undefined;
  path: string;
}

export async function generateAndSaveConfig(opts?: {
  withStaticBearer?: boolean;
}): Promise<GeneratedCredentials> {
  const withStatic = opts?.withStaticBearer ?? true;
  // All secrets strictly URL-safe base64url ([A-Za-z0-9_-], no punctuation).
  const clientId = randomUrlSafe(32);
  const clientSecretPlain = randomUrlSafe(256);
  const staticBearerTokenPlain = withStatic ? randomUrlSafe(64) : undefined;

  const clientSecretHash = await Bun.password.hash(clientSecretPlain, {
    algorithm: "argon2id",
  });
  let staticHash: string | undefined;
  if (staticBearerTokenPlain) {
    staticHash = await Bun.password.hash(staticBearerTokenPlain, {
      algorithm: "argon2id",
    });
  }

  const stored: StoredConfig = StoredConfigSchema.parse({
    client_id: clientId,
    client_secret_hash: clientSecretHash,
    ...(staticHash ? { static_bearer_token_hash: staticHash } : {}),
    created_at: new Date().toISOString(),
  });

  const dir = configDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const p = configPath();
  writeFileSync(p, JSON.stringify(stored, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(p, 0o600);
  } catch {
    // best-effort; file was created with 0o600 already
  }
  // Rotating credentials must revoke everything issued before: fresh JWT
  // signing key and an empty DCR client registry.
  resetOAuthState();
  return { clientId, clientSecretPlain, staticBearerTokenPlain, path: p };
}

export function loadConfig(): StoredConfig | null {
  const p = configPath();
  if (!existsSync(p)) return null;
  const raw = readFileSync(p, "utf8");
  const parsed: unknown = JSON.parse(raw);
  return StoredConfigSchema.parse(parsed);
}

export function printCredentialsOnce(creds: GeneratedCredentials): string {  const lines = [
    "Generated new rwx-mcp credentials.",
    `Config file: ${creds.path} (mode 0600, hashes only)`,
    "",
    `client_id: ${creds.clientId}`,
    `client_secret: ${creds.clientSecretPlain}`,
  ];
  if (creds.staticBearerTokenPlain) {
    lines.push(`static_bearer_token: ${creds.staticBearerTokenPlain}`);
  }
  lines.push(
    "",
    "WARNING: plaintext secrets are printed ONCE and never stored. Save them now.",
    "The config file contains ONLY argon2id hashes.",
  );
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Persistent OAuth state (DCR-registered clients + JWT signing key).
// Stored in ~/.config/rwx-mcp/oauth-state.json (or $XDG_CONFIG_HOME) with
// mode 0o600 so server restarts neither invalidate tokens nor drop
// dynamically registered web MCP clients.
// ---------------------------------------------------------------------------

export const PersistedClientSchema = z.object({
  client_id: z.string().min(1),
  client_secret_hash: z.string().nullable(),
  redirect_uris: z.array(z.string()),
  token_endpoint_auth_method: z.string().optional(),
});

export type PersistedClient = z.infer<typeof PersistedClientSchema>;

/** Hard cap on persisted DCR-registered clients (memory/disk bound). */
export const MAX_DCR_CLIENTS = 100;

export const OAuthStateFileSchema = z.object({
  server_secret: z.string().min(1),
  clients: z.array(PersistedClientSchema).default([]),
});

export type OAuthStateFile = z.infer<typeof OAuthStateFileSchema>;

export function oauthStatePath(): string {
  return path.join(configDir(), "oauth-state.json");
}

export function loadOAuthStateFile(): OAuthStateFile | null {
  const p = oauthStatePath();
  if (!existsSync(p)) return null;
  try {
    const raw = readFileSync(p, "utf8");
    return OAuthStateFileSchema.parse(JSON.parse(raw) as unknown);
  } catch {
    return null;
  }
}

function saveOAuthStateFile(state: OAuthStateFile): void {
  const dir = configDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(oauthStatePath(), JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(oauthStatePath(), 0o600);
  } catch {
    // best-effort; file was created with 0o600 already
  }
}

/** Load-or-create the persistent HMAC signing key for OAuth access tokens. */
export function getOrCreateJwtSecret(): Buffer {
  const existing = loadOAuthStateFile();
  if (existing) {
    try {
      const buf = Buffer.from(existing.server_secret, "base64");
      if (buf.length >= 16) return buf;
    } catch {
      // fall through to rotation
    }
  }
  const secret = randomBytes(32);
  const clients = existing?.clients ?? [];
  try {
    saveOAuthStateFile({ server_secret: secret.toString("base64"), clients });
  } catch {
    // best-effort: ephemeral secret still works for this boot
  }
  return secret;
}

/** Best-effort load of DCR-registered clients (empty on any failure). */
export function loadPersistedClients(): PersistedClient[] {
  return loadOAuthStateFile()?.clients ?? [];
}

/** Best-effort upsert of one DCR-registered client. Never throws. */
export function upsertPersistedClient(entry: PersistedClient): boolean {
  try {
    const current = loadOAuthStateFile();
    const secret = current?.server_secret ?? randomBytes(32).toString("base64");
    const clients = current?.clients ?? [];
    const idx = clients.findIndex((c) => c.client_id === entry.client_id);
    if (idx >= 0) {
      clients[idx] = entry;
    } else {
      // Cap persisted registrations; refuse growth past the cap.
      if (clients.length >= MAX_DCR_CLIENTS) return false;
      clients.push(entry);
    }
    saveOAuthStateFile({ server_secret: secret, clients });
    return true;
  } catch {
    // persistence is best-effort; in-memory registration still applies
    return false;
  }
}

/**
 * Rotate the JWT signing key and drop all DCR-registered clients.
 * Called by generateAndSaveConfig() so re-running `--config` revokes
 * previously issued tokens and registrations. Never throws.
 */
export function resetOAuthState(): void {
  try {
    saveOAuthStateFile({ server_secret: randomBytes(32).toString("base64"), clients: [] });
  } catch {
    // best-effort; callers must not fail because of rotation
  }
}
