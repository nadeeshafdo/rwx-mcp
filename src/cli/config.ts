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

function randomOpaque(length: number): string {
  const alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~!@#$%^&*()-+=<>?";
  const buf = randomBytes(length * 2);
  let out = "";
  for (let i = 0; i < buf.length && out.length < length; i++) {
    const b = buf[i] as number;
    out += alphabet[b % alphabet.length];
  }
  return out;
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
  const clientId = randomUrlSafe(32);
  const clientSecretPlain = randomOpaque(256);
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
  return { clientId, clientSecretPlain, staticBearerTokenPlain, path: p };
}

export function loadConfig(): StoredConfig | null {
  const p = configPath();
  if (!existsSync(p)) return null;
  const raw = readFileSync(p, "utf8");
  const parsed: unknown = JSON.parse(raw);
  return StoredConfigSchema.parse(parsed);
}

export function printCredentialsOnce(creds: GeneratedCredentials): string {
  const lines = [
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
