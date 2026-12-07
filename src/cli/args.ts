import { z } from "zod";
import { existsSync, statSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

export const CliOptionsSchema = z.object({
  help: z.boolean().default(false),
  version: z.boolean().default(false),
  config: z.boolean().default(false),
  root: z.string().optional(),
  rootRealPath: z.string().optional(),
  read: z.boolean().default(false),
  write: z.boolean().default(false),
  execute: z.boolean().default(false),
  host: z.string().default("127.0.0.1"),
  port: z.number().int().min(1).max(65535).default(3000),
  publicUrl: z.string().optional(),
  allowUnsafeShell: z.boolean().default(false),
  allowSystemRoot: z.boolean().default(false),
  allowNet: z.boolean().default(false),
});

export type CliOptions = z.infer<typeof CliOptionsSchema>;

export const VERSION = "0.1.0";

export function usage(): string {
  return `rwx-mcp - Self-hostable scoped Read/Write/Execute MCP server

USAGE:
  rwx-mcp -d <path> [-r] [-w] [-x] [options]
  rwx-mcp --root <path> --read [--write] [--execute] [options]

SECURITY:
  - Root directory is a canonical path jail. All file tools are confined
    inside --root via realpath verification; symlinks escaping the jail,
    null bytes, and traversal are rejected without leaking host paths.
  - Shell execution prefers bwrap (bubblewrap) sandbox with read-only
    system binds and only --root mounted (rw iff -w else ro). Without
    bwrap you must pass --allow-unsafe-shell to acknowledge the risk.
    Sandboxed commands run WITHOUT network access (--unshare-net) and
    with a scrubbed environment (HOME=/tmp) unless --allow-net is passed.
  - OAuth 2.1 (PKCE S256) + optional static Bearer fallback. Secrets are
    stored only as argon2id hashes (mode 0600). Never run as root with
    --allow-system-root unless you understand the blast radius.

OPTIONS:
  -h, --help                 Print usage, security notes, examples, exit 0
  -v, --version              Print version, exit 0
  -c, --config               Generate credentials into config file, exit 0
  -d, --root <path>          Root jail directory (required unless -h/-v/-c)
  -r, --read                 Enable scoped read tools
  -w, --write                Enable scoped write tools
  -x, --execute              Enable scoped shell execution tool
      --host <addr>          Bind address (default: 127.0.0.1)
      --port <num>           Listen port (default: 3000)
      --public-url <url>     Public HTTPS origin for OAuth metadata
                             (default: http://<host>:<port>)
      --allow-unsafe-shell   Allow -x without bwrap sandbox (loud warning)
      --allow-system-root    Allow --root / (drive root)
      --allow-net            Allow sandboxed commands network access
                             (default: network isolated via --unshare-net)

EXAMPLES:
  rwx-mcp -d "/tmp/testing" -rwx
  rwx-mcp --root "~/Downloads" --read
  rwx-mcp -d "/tmp/testing" -rw
  rwx-mcp -d "/tmp/testing" -x --allow-unsafe-shell
  rwx-mcp --config
`;
}

function expandHome(p: string): string {
  if (p === "~") return homedir();
  if (p.startsWith("~/")) return path.join(homedir(), p.slice(2));
  return p;
}

function isSystemRoot(resolved: string): boolean {
  if (resolved === "/") return true;
  // Windows drive root e.g. C:\ or C:/
  if (/^[A-Za-z]:[\\/]?$/.test(resolved)) return true;
  return false;
}

/** Parse raw argv (without node/bun prefix). Throws Error with message on failure. */
export function parseArgs(argv: string[]): CliOptions {
  let help = false;
  let version = false;
  let config = false;
  let root: string | undefined;
  let read = false;
  let write = false;
  let execute = false;
  let host: string | undefined;
  let port: number | undefined;
  let publicUrl: string | undefined;
  let allowUnsafeShell = false;
  let allowSystemRoot = false;
  let allowNet = false;

  const needValue = (flag: string, i: number): string => {
    const v = argv[i];
    if (v === undefined || v === "") {
      throw new Error(`Flag ${flag} requires a value`);
    }
    return v;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === "--") break;
    else if (arg === "-h" || arg === "--help") help = true;
    else if (arg === "-v" || arg === "--version") version = true;
    else if (arg === "-c" || arg === "--config") config = true;
    else if (arg === "-d" || arg === "--root" || arg === "--root=" || arg.startsWith("--root=")) {
      if (arg.startsWith("--root=")) {
        root = arg.slice("--root=".length);
        if (!root) throw new Error("Flag --root requires a value");
      } else {
        i++;
        root = needValue(arg, i);
      }
    } else if (arg.startsWith("-d") && arg.length > 2) {
      // -d<path> attached form
      root = arg.slice(2);
    } else if (arg === "-r" || arg === "--read") read = true;
    else if (arg === "-w" || arg === "--write") write = true;
    else if (arg === "-x" || arg === "--execute") execute = true;
    else if (arg === "--host") {
      i++;
      host = needValue("--host", i);
    } else if (arg.startsWith("--host=")) {
      host = arg.slice("--host=".length);
    } else if (arg === "--port") {
      i++;
      const raw = needValue("--port", i);
      port = parsePort(raw);
    } else if (arg.startsWith("--port=")) {
      port = parsePort(arg.slice("--port=".length));
    } else if (arg === "--public-url") {
      i++;
      publicUrl = needValue("--public-url", i);
    } else if (arg.startsWith("--public-url=")) {
      publicUrl = arg.slice("--public-url=".length);
    } else if (arg === "--allow-unsafe-shell") allowUnsafeShell = true;
    else if (arg === "--allow-system-root") allowSystemRoot = true;
    else if (arg === "--allow-net") allowNet = true;
    else if (/^-[rwxhvc]+$/.test(arg)) {
      // short-flag clustering: -rw, -rwx, -rx etc.
      for (const ch of arg.slice(1)) {
        if (ch === "r") read = true;
        else if (ch === "w") write = true;
        else if (ch === "x") execute = true;
        else if (ch === "h") help = true;
        else if (ch === "v") version = true;
        else if (ch === "c") config = true;
        else if (ch === "d") {
          // -d inside cluster requires next argv as value, only if trailing
          throw new Error("Flag -d requires a value; provide it separately (e.g. -d <path> -rwx)");
        } else {
          throw new Error(`Unknown short flag -${ch}`);
        }
      }
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag ${arg}`);
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }

  if (help || version || config) {
    return CliOptionsSchema.parse({
      help,
      version,
      config,
      root,
      read,
      write,
      execute,
      host: host ?? "127.0.0.1",
      port: port ?? 3000,
      publicUrl,
      allowUnsafeShell,
      allowSystemRoot,
      allowNet,
    });
  }

  if (!root) {
    throw new Error("Missing required --root <path> (-d). See --help.");
  }
  if (!read && !write && !execute) {
    throw new Error("Default-deny: at least one capability flag is required (-r, -w, -x). See --help.");
  }

  const expanded = expandHome(root);
  const absolute = path.isAbsolute(expanded) ? expanded : path.resolve(process.cwd(), expanded);
  if (!existsSync(absolute)) {
    throw new Error(`Root path does not exist: ${root}`);
  }
  let st;
  try {
    st = statSync(absolute);
  } catch {
    throw new Error(`Root path is not accessible: ${root}`);
  }
  if (!st.isDirectory()) {
    throw new Error(`Root path is not a directory: ${root}`);
  }
  let canonical: string;
  try {
    canonical = realpathSync(absolute);
  } catch {
    throw new Error(`Failed to canonicalize root path: ${root}`);
  }
  if (isSystemRoot(canonical) && !allowSystemRoot) {
    throw new Error(
      `Refusing to serve filesystem root (${canonical}) without --allow-system-root`,
    );
  }

  let finalPublicUrl = publicUrl;
  if (finalPublicUrl) {
    finalPublicUrl = finalPublicUrl.replace(/\/+$/, "");
    if (!/^https?:\/\//.test(finalPublicUrl)) {
      throw new Error("--public-url must be an http(s) origin URL");
    }
  }

  return CliOptionsSchema.parse({
    help,
    version,
    config,
    root: absolute,
    rootRealPath: canonical,
    read,
    write,
    execute,
    host: host ?? "127.0.0.1",
    port: port ?? 3000,
    publicUrl: finalPublicUrl,
    allowUnsafeShell,
    allowSystemRoot,
    allowNet,
  });
}

function parsePort(raw: string): number {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid --port value: ${raw}`);
  }
  return n;
}

export function effectivePublicUrl(opts: Pick<CliOptions, "host" | "port" | "publicUrl">): string {
  if (opts.publicUrl) return opts.publicUrl;
  return `http://${opts.host}:${opts.port}`;
}
