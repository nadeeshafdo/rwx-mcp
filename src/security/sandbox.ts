import { z } from "zod";
import path from "node:path";
import { resolveJailedPath } from "./jail.ts";

export const ExecuteInputSchema = z.object({
  command: z.string().min(1).max(20000),
  cwd: z.string().optional(),
  timeout_ms: z.number().int().min(1).max(120000).default(30000),
});

export type ExecuteInput = z.infer<typeof ExecuteInputSchema>;

export interface SandboxOptions {
  rootRealPath: string;
  writable: boolean; // true iff -w also enabled
  allowUnsafeShell: boolean;
  bwrapAvailable?: boolean;
}

export interface ExecuteResult {
  exit_code: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

const MAX_OUTPUT_BYTES = 256 * 1024;

const SAFE_ENV_ALLOW = ["PATH", "HOME", "LANG", "TERM"] as const;

function minimalEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of SAFE_ENV_ALLOW) {
    const v = process.env[k];
    if (typeof v === "string" && v !== "") out[k] = v;
  }
  if (!out["PATH"]) out["PATH"] = "/usr/bin:/bin";
  return out;
}

let cachedBwrap: boolean | undefined;

export function isBwrapAvailable(): boolean {
  if (cachedBwrap !== undefined) return cachedBwrap;
  // Bun.which is available; fall back to `command -v` style check.
  try {
    const found =
      typeof (Bun as unknown as { which?: (cmd: string) => string | null }).which === "function"
        ? (Bun as unknown as { which: (cmd: string) => string | null }).which("bwrap")
        : null;
    cachedBwrap = found !== null && found !== "";
  } catch {
    cachedBwrap = false;
  }
  if (cachedBwrap === false || cachedBwrap === undefined) {
    // Fallback: try spawning bwrap --version quickly
    try {
      const proc = Bun.spawnSync(["bwrap", "--version"], {
        stdout: "ignore",
        stderr: "ignore",
      });
      cachedBwrap = proc.exitCode === 0;
    } catch {
      cachedBwrap = false;
    }
  }
  return cachedBwrap;
}

export function assertSandboxAllowed(opts: SandboxOptions): void {
  const hasBwrap = opts.bwrapAvailable ?? isBwrapAvailable();
  if (!hasBwrap && !opts.allowUnsafeShell) {
    throw new Error(
      "bwrap (bubblewrap) not found and --allow-unsafe-shell was not passed. Refusing to register execute_command.",
    );
  }
  if (!hasBwrap && opts.allowUnsafeShell) {
    console.error(
      "[rwx-mcp] SECURITY WARNING: executing shell commands WITHOUT bwrap sandbox (--allow-unsafe-shell). Commands run as the server user with only cwd jail + env scrubbing. This is unsafe on untrusted input.",
    );
  }
}

function buildBwrapArgs(rootRealPath: string, writable: boolean): string[] {
  const args: string[] = [
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--tmpfs",
    "/tmp",
    "--ro-bind",
    "/usr",
    "/usr",
    "--ro-bind",
    "/bin",
    "/bin",
  ];
  // lib dirs may differ; bind read-only if present (bwrap fails if missing, so check)
  // Caller filters by existence.
  if (writable) {
    args.push("--bind", rootRealPath, rootRealPath);
  } else {
    args.push("--ro-bind", rootRealPath, rootRealPath);
  }
  args.push("--chdir", rootRealPath, "--unshare-pid", "--die-with-parent", "--new-session");
  return args;
}

import { existsSync } from "node:fs";

function existingBind(pathname: string): boolean {
  try {
    return existsSync(pathname);
  } catch {
    return false;
  }
}

/** Execute a shell command confined to the jail. cwd (if any) must resolve inside jail. */
export async function executeSandboxed(
  rootRealPath: string,
  input: ExecuteInput,
  opts: { writable: boolean; allowUnsafeShell: boolean },
): Promise<ExecuteResult> {
  const parsed = ExecuteInputSchema.parse(input);

  let cwdReal = rootRealPath;
  if (parsed.cwd !== undefined && parsed.cwd !== "") {
    cwdReal = await resolveJailedPath(rootRealPath, parsed.cwd, "read");
  }

  const hasBwrap = isBwrapAvailable();
  if (!hasBwrap && !opts.allowUnsafeShell) {
    throw new Error("Sandbox unavailable: bwrap missing and --allow-unsafe-shell not set");
  }

  const env = minimalEnv();
  const timeoutMs = Math.min(parsed.timeout_ms, 120000);

  let cmd: string[];
  if (hasBwrap) {
    const bwrapArgs = buildBwrapArgs(rootRealPath, opts.writable).filter((a) => {
      // filter nonexistent ro-bind sources: check pairs
      return true;
    });
    // Remove binds whose source does not exist to avoid bwrap hard failure.
    const filtered: string[] = [];
    for (let i = 0; i < bwrapArgs.length; i++) {
      const a = bwrapArgs[i] as string;
      if ((a === "--ro-bind" || a === "--bind") && i + 2 < bwrapArgs.length) {
        const src = bwrapArgs[i + 1] as string;
        const dest = bwrapArgs[i + 2] as string;
        if (a === "--ro-bind" && (src === "/usr" || src === "/bin")) {
          if (!existingBind(src)) {
            i += 2;
            continue;
          }
        }
        filtered.push(a, src, dest);
        i += 2;
      } else {
        filtered.push(a);
      }
    }
    // Optional extra ro-binds if present
    for (const extra of ["/lib", "/lib64", "/etc/alternatives"]) {
      if (existingBind(extra)) filtered.push("--ro-bind", extra, extra);
    }
    cmd = ["bwrap", ...filtered, "--", "sh", "-c", parsed.command];
  } else {
    cmd = ["sh", "-c", parsed.command];
  }

  return await runWithLimits(cmd, cwdReal, env, timeoutMs);
}

async function runWithLimits(
  cmd: string[],
  cwd: string,
  env: Record<string, string>,
  timeoutMs: number,
): Promise<ExecuteResult> {
  const first = cmd[0] as string;
  const rest = cmd.slice(1);
  const proc = Bun.spawn([first, ...rest], {
    cwd,
    env,
    stdout: "pipe",
    stderr: "pipe",
    stdin: "ignore",
  });

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
  }, timeoutMs);

  const readCapped = async (r: ReadableStream<Uint8Array> | number | null): Promise<{ text: string; hitCap: boolean }> => {
    if (r === null || typeof r === "number") return { text: "", hitCap: false };
    const reader = (r as ReadableStream<Uint8Array>).getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    let hitCap = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const remaining = MAX_OUTPUT_BYTES - total;
        if (remaining <= 0) {
          hitCap = true;
          continue;
        }
        if (value.length > remaining) {
          chunks.push(value.slice(0, remaining));
          total += remaining;
          hitCap = true;
        } else {
          chunks.push(value);
          total += value.length;
        }
        if (total >= MAX_OUTPUT_BYTES) hitCap = true;
      }
    }
    reader.releaseLock();
    const buf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
    return { text: buf.toString("utf8"), hitCap };
  };

  const [out, err, exitCode] = await Promise.all([
    readCapped(proc.stdout as unknown as ReadableStream<Uint8Array>),
    readCapped(proc.stderr as unknown as ReadableStream<Uint8Array>),
    proc.exited,
  ]);
  clearTimeout(timer);

  // Combined cap: if stdout+stderr exceed, we already capped per-stream; mark truncated if either hit cap or timed out implies truncation.
  const truncated = out.hitCap || err.hitCap || timedOut;
  let stderrText = err.text;
  if (timedOut) {
    stderrText = (stderrText ? stderrText + "\n" : "") + `[timeout after ${timeoutMs}ms, killed]`;
  }
  return {
    exit_code: timedOut ? 124 : exitCode,
    stdout: out.text,
    stderr: stderrText,
    truncated,
  };
}

export function sandboxInfo(rootRealPath: string, writable: boolean): string {
  const hasBwrap = isBwrapAvailable();
  if (hasBwrap) return `bwrap sandbox active (root ${writable ? "rw" : "ro"}: ${path.basename(rootRealPath)})`;
  return "unsafe shell (no bwrap)";
}
