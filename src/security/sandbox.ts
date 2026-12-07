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

/** Hard safety ceiling: past this much total child output, kill promptly. */
const HARD_CEILING_BYTES = 1024 * 1024;

const SAFE_ENV_ALLOW = ["PATH", "HOME", "LANG", "TERM"] as const;

/** Minimal env passthrough for the non-bwrap fallback only. */
function minimalEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of SAFE_ENV_ALLOW) {
    const v = process.env[k];
    if (typeof v === "string" && v !== "") out[k] = v;
  }
  if (!out["PATH"]) out["PATH"] = "/usr/bin:/bin";
  return out;
}

const LANG_PATTERN = /^[A-Za-z0-9_@.+-]{1,64}$/;

/**
 * Fixed sandbox environment injected via bwrap --setenv (after --clearenv).
 * Never forwards host HOME/PATH. LANG is taken from the host only when it
 * looks like a real locale string, otherwise C.UTF-8.
 */
export function sandboxEnv(): Record<string, string> {
  const lang = process.env["LANG"];
  return {
    HOME: "/tmp",
    PATH: "/usr/local/bin:/usr/bin:/bin",
    LANG: lang !== undefined && LANG_PATTERN.test(lang) ? lang : "C.UTF-8",
    TERM: "xterm-256color",
  };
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

export function buildBwrapArgs(
  rootRealPath: string,
  writable: boolean,
  chdir: string,
  allowNet: boolean,
): string[] {
  const args: string[] = ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"];
  // Network isolation by default: sandboxed commands get an empty network
  // namespace. Only omit when the operator explicitly passed --allow-net.
  if (!allowNet) args.push("--unshare-net");
  // Clean environment: never forward the host's HOME or full PATH (they
  // leak the host username and unmounted tool paths like fnm/sdkman/cargo).
  // A fixed minimal set is injected instead.
  args.push("--clearenv");
  const env = sandboxEnv();
  for (const [k, v] of Object.entries(env)) args.push("--setenv", k, v);
  // When the jail IS the filesystem root, the root bind below already covers
  // /usr, /bin, /lib, etc. Adding separate read-only binds first would be
  // redundant and conflicting, so skip them in that case.
  if (rootRealPath !== "/") {
    args.push("--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin");
  }
  // lib dirs may differ; bind read-only if present (bwrap fails if missing, so check)
  // Caller filters by existence.
  if (writable) {
    args.push("--bind", rootRealPath, rootRealPath);
  } else {
    args.push("--ro-bind", rootRealPath, rootRealPath);
  }
  // --chdir follows the tool's jailed cwd (which always resolves inside root),
  // not the root itself, so `cwd` actually works inside the sandbox.
  args.push("--chdir", chdir, "--unshare-pid", "--die-with-parent", "--new-session");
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
  opts: { writable: boolean; allowUnsafeShell: boolean; allowNet: boolean },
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

  // bwrap gets a fully scrubbed environment via --clearenv/--setenv, so the
  // outer spawn env stays empty. The unsafe fallback keeps the old minimal
  // host-env passthrough (and warns loudly in assertSandboxAllowed).
  const env = hasBwrap ? {} : minimalEnv();
  const timeoutMs = Math.min(parsed.timeout_ms, 120000);

  let cmd: string[];
  if (hasBwrap) {
    const bwrapArgs = buildBwrapArgs(rootRealPath, opts.writable, cwdReal, opts.allowNet);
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
    // Optional extra ro-binds if present (redundant when jail is /).
    if (rootRealPath !== "/") {
      for (const extra of ["/lib", "/lib64", "/etc/alternatives"]) {
        if (existingBind(extra)) filtered.push("--ro-bind", extra, extra);
      }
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

  // Shared accounting across stdout+stderr: a TRUE combined cap (retained
  // output never exceeds MAX_OUTPUT_BYTES) plus a hard safety ceiling. Past
  // the ceiling the child is killed promptly instead of draining gigabytes
  // until the command timeout fires.
  const shared = { observed: 0, retained: 0, killed: false };
  const killChild = (): void => {
    if (!shared.killed) {
      shared.killed = true;
      try {
        proc.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
  };

  const readCapped = async (r: ReadableStream<Uint8Array> | number | null): Promise<{ text: string; hitCap: boolean }> => {
    if (r === null || typeof r === "number") return { text: "", hitCap: false };
    const reader = (r as ReadableStream<Uint8Array>).getReader();
    const chunks: Uint8Array[] = [];
    let hitCap = false;
    for (;;) {
      // Stop draining as soon as the hard ceiling is breached: the child is
      // already dead (or dying) and the pipes will EOF on their own.
      if (shared.observed > HARD_CEILING_BYTES) {
        killChild();
        hitCap = true;
        break;
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        shared.observed += value.length;
        if (shared.observed > HARD_CEILING_BYTES) {
          killChild();
          hitCap = true;
          continue;
        }
        const remaining = MAX_OUTPUT_BYTES - shared.retained;
        if (remaining <= 0) {
          hitCap = true;
          continue;
        }
        if (value.length > remaining) {
          chunks.push(value.slice(0, remaining));
          shared.retained += remaining;
          hitCap = true;
        } else {
          chunks.push(value);
          shared.retained += value.length;
        }
        if (shared.retained >= MAX_OUTPUT_BYTES) hitCap = true;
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

  // Combined cap: retained stdout+stderr never exceeds MAX_OUTPUT_BYTES.
  // `truncated` is set on cap hit, hard-ceiling kill, or timeout.
  const truncated = out.hitCap || err.hitCap || timedOut || shared.killed;
  let stderrText = err.text;
  if (shared.killed && !timedOut) {
    stderrText = (stderrText ? stderrText + "\n" : "") + "[output exceeded 1 MiB, process killed]";
  }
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
