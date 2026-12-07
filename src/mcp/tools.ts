import { z } from "zod";
import path from "node:path";
import { readdir, readFile, writeFile, mkdir, rm, rename, stat, realpath, lstat } from "node:fs/promises";
import { existsSync } from "node:fs";
import { resolveJailedPath, resolveJailedLeafNoFollow } from "../security/jail.ts";
import { executeSandboxed } from "../security/sandbox.ts";

export interface ToolContext {
  rootRealPath: string;
  writableRoot: boolean;
  allowUnsafeShell: boolean;
  allowNet: boolean;
}

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_LINES_DEFAULT = 2000;

export const ListDirectorySchema = z.object({
  path: z.string().optional().default("."),
  recursive: z.boolean().optional().default(false),
  max_depth: z.number().int().min(1).max(10).optional().default(3),
  respect_gitignore: z.boolean().optional().default(true),
});

export const ReadFileSchema = z.object({
  path: z.string().min(1),
  offset_line: z.number().int().min(1).optional().default(1),
  limit_lines: z.number().int().min(1).max(10000).optional().default(2000),
});

export const SearchFilesSchema = z.object({
  query: z.string().min(1).max(500),
  path: z.string().optional().default("."),
  kind: z.enum(["glob", "text", "regex"]).optional().default("glob"),
  max_results: z.number().int().min(1).max(200).optional().default(50),
});

export const StatPathSchema = z.object({
  path: z.string().min(1),
});

export const WriteFileSchema = z.object({
  path: z.string().min(1),
  content: z.string().max(1024 * 1024),
  create_dirs: z.boolean().optional().default(false),
});

export const EditFileSchema = z.object({
  path: z.string().min(1),
  search: z.string().min(1),
  replace: z.string(),
  replace_all: z.boolean().optional().default(false),
});

export const CreateDirectorySchema = z.object({
  path: z.string().min(1),
});

export const DeletePathSchema = z.object({
  path: z.string().min(1),
});

export const MovePathSchema = z.object({
  src: z.string().min(1),
  dest: z.string().min(1),
});

export const ExecuteCommandSchema = z.object({
  command: z.string().min(1).max(20000),
  cwd: z.string().optional(),
  timeout_ms: z.number().int().min(1).max(120000).optional().default(30000),
});

function toToolText(obj: unknown): string {
  return typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
}

function toolOk(text: string): { content: { type: "text"; text: string }[] } {
  return { content: [{ type: "text" as const, text }] };
}

function toolErr(message: string): { content: { type: "text"; text: string }[]; isError: boolean } {
  return { content: [{ type: "text" as const, text: `Error: ${message}` }], isError: true };
}

async function loadGitignore(dirReal: string): Promise<string[]> {
  try {
    const raw = await readFile(path.join(dirReal, ".gitignore"), "utf8");
    return raw
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l !== "" && !l.startsWith("#"));
  } catch {
    return [];
  }
}

function ignoredBy(name: string, patterns: string[]): boolean {
  for (const p of patterns) {
    if (p.endsWith("/")) {
      if (name === p.slice(0, -1)) return true;
    } else if (p.includes("*")) {
      const re = new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
      if (re.test(name)) return true;
    } else if (name === p || name.endsWith("/" + p)) {
      return true;
    }
  }
  // Always ignore node_modules and .git by default when respecting gitignore
  if (name === ".git" || name === "node_modules" || name.endsWith("/.git") || name.endsWith("/node_modules")) {
    return true;
  }
  return false;
}

async function listDirRecursive(
  dirReal: string,
  rootRealPath: string,
  depth: number,
  maxDepth: number,
  patterns: string[],
  out: string[],
  baseRel: string,
  respectGitignore: boolean,
): Promise<void> {
  if (depth > maxDepth) return;
  const entries = await readdir(dirReal, { withFileTypes: true });
  for (const e of entries) {
    const rel = baseRel === "" ? e.name : `${baseRel}/${e.name}`;
    // When the caller explicitly opts out of gitignore handling, nothing is
    // filtered — not even .git / node_modules.
    if (respectGitignore && (ignoredBy(rel, patterns) || ignoredBy(e.name, patterns))) continue;
    out.push(rel + (e.isDirectory() ? "/" : ""));
    if (e.isDirectory() && depth < maxDepth) {
      await listDirRecursive(path.join(dirReal, e.name), rootRealPath, depth + 1, maxDepth, patterns, out, rel, respectGitignore);
    }
  }
}

export function readToolNames(ctx: { read: boolean; write: boolean; execute: boolean }): string[] {
  const names: string[] = [];
  if (ctx.read) names.push("list_directory", "read_file", "search_files", "stat_path");
  if (ctx.write) names.push("write_file", "edit_file", "create_directory", "delete_path", "move_path");
  if (ctx.execute) names.push("execute_command");
  return names;
}

export async function handleListDirectory(ctx: ToolContext, input: unknown) {
  const parsed = ListDirectorySchema.parse(input);
  try {
    const dirReal = await resolveJailedPath(ctx.rootRealPath, parsed.path, "read");
    const st = await stat(dirReal);
    if (!st.isDirectory()) return toolErr("Not a directory");
    const respect = parsed.respect_gitignore ?? true;
    const patterns = respect ? await loadGitignore(ctx.rootRealPath) : [];
    if (!parsed.recursive) {
      const entries = await readdir(dirReal, { withFileTypes: true });
      const names = entries
        .filter((e) => !respect || !ignoredBy(e.name, patterns))
        .map((e) => e.name + (e.isDirectory() ? "/" : ""))
        .sort();
      return toolOk(JSON.stringify({ path: parsed.path, entries: names }, null, 2));
    }
    const out: string[] = [];
    await listDirRecursive(dirReal, ctx.rootRealPath, 1, parsed.max_depth ?? 3, patterns, out, "", respect);
    out.sort();
    return toolOk(JSON.stringify({ path: parsed.path, entries: out }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleReadFile(ctx: ToolContext, input: unknown) {
  const parsed = ReadFileSchema.parse(input);
  try {
    const fileReal = await resolveJailedPath(ctx.rootRealPath, parsed.path, "read");
    const st = await stat(fileReal);
    if (!st.isFile()) return toolErr("Not a file");
    if (st.size > MAX_FILE_BYTES) return toolErr(`File too large (${st.size} bytes, cap ${MAX_FILE_BYTES})`);
    const buf = await readFile(fileReal);
    if (buf.includes(0)) {
      // binary detection: null byte
      return toolErr("Binary file rejected");
    }
    const text = buf.toString("utf8");
    const lines = text.split("\n");
    const start = Math.max(0, (parsed.offset_line ?? 1) - 1);
    const limit = Math.min(parsed.limit_lines ?? MAX_LINES_DEFAULT, 10000);
    const slice = lines.slice(start, start + limit);
    return toolOk(
      JSON.stringify(
        { path: parsed.path, total_lines: lines.length, offset_line: start + 1, content: slice.join("\n") },
        null,
        2,
      ),
    );
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleSearchFiles(ctx: ToolContext, input: unknown) {
  const parsed = SearchFilesSchema.parse(input);
  try {
    const baseReal = await resolveJailedPath(ctx.rootRealPath, parsed.path ?? ".", "read");
    const baseStat = await stat(baseReal);
    const startDir = baseStat.isDirectory() ? baseReal : path.dirname(baseReal);
    const results: string[] = [];
    const maxResults = parsed.max_results ?? 50;
    const kind = parsed.kind ?? "glob";

    if (kind === "glob") {
      // Simple recursive glob filename match with * and ** support
      const pattern = parsed.query;
      const regex = globToRegExp(pattern);
      await walkFiles(startDir, async (fileReal) => {
        if (results.length >= maxResults) return;
        const rel = path.relative(ctx.rootRealPath, fileReal);
        const base = path.basename(fileReal);
        if (regex.test(base) || regex.test(rel)) {
          results.push(rel);
        }
      });
    } else {
      const isRegex = kind === "regex";
      let re: RegExp;
      try {
        re = isRegex ? new RegExp(parsed.query) : new RegExp(escapeRegExp(parsed.query));
      } catch {
        return toolErr("Invalid regex");
      }
      await walkFiles(startDir, async (fileReal) => {
        if (results.length >= maxResults) return;
        try {
          const st = await stat(fileReal);
          if (!st.isFile() || st.size > MAX_FILE_BYTES) return;
          const buf = await readFile(fileReal);
          if (buf.includes(0)) return;
          const text = buf.toString("utf8");
          const lines = text.split("\n");
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i] as string;
            if (re.test(line)) {
              const rel = path.relative(ctx.rootRealPath, fileReal);
              results.push(`${rel}:${i + 1}:${line.slice(0, 300)}`);
              if (results.length >= maxResults) break;
              if (!isRegex) break; // text mode: one hit per file is enough? keep all lines? keep first
            }
          }
        } catch {
          // skip unreadable
        }
      });
    }
    return toolOk(JSON.stringify({ query: parsed.query, results }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function globToRegExp(glob: string): RegExp {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`);
}

async function walkFiles(dir: string, visit: (file: string) => Promise<void>): Promise<void> {
  const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const e of entries) {
    if (e.name === ".git" || e.name === "node_modules") continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      await walkFiles(full, visit);
    } else if (e.isFile()) {
      await visit(full);
    }
  }
}

export async function handleStatPath(ctx: ToolContext, input: unknown) {
  const parsed = StatPathSchema.parse(input);
  try {
    const real = await resolveJailedPath(ctx.rootRealPath, parsed.path, "read");
    const st = await stat(real);
    return toolOk(
      JSON.stringify(
        {
          path: parsed.path,
          type: st.isDirectory() ? "directory" : st.isFile() ? "file" : "other",
          size: st.size,
          mtime: st.mtime.toISOString(),
        },
        null,
        2,
      ),
    );
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleWriteFile(ctx: ToolContext, input: unknown) {
  const parsed = WriteFileSchema.parse(input);
  try {
    const dest = await resolveJailedPath(ctx.rootRealPath, parsed.path, "write");
    if (parsed.create_dirs) {
      await mkdir(path.dirname(dest), { recursive: true });
    }
    // Refuse if parent does not exist and create_dirs false
    if (!parsed.create_dirs && !existsSync(path.dirname(dest))) {
      return toolErr("Parent directory does not exist (use create_dirs)");
    }
    await writeFile(dest, parsed.content, "utf8");
    return toolOk(JSON.stringify({ ok: true, path: parsed.path, bytes: Buffer.byteLength(parsed.content) }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleEditFile(ctx: ToolContext, input: unknown) {
  const parsed = EditFileSchema.parse(input);
  try {
    const real = await resolveJailedPath(ctx.rootRealPath, parsed.path, "write");
    const st = await stat(real).catch(() => null);
    if (!st || !st.isFile()) return toolErr("Not a file");
    if (st.size > MAX_FILE_BYTES) return toolErr("File too large");
    const text = await readFile(real, "utf8");
    const occurrences = text.split(parsed.search).length - 1;
    if (occurrences === 0) return toolErr("Search string not found");
    if (occurrences !== 1 && !parsed.replace_all) {
      return toolErr(`Search string matches ${occurrences} times; use replace_all or refine`);
    }
    const next = parsed.replace_all ? text.split(parsed.search).join(parsed.replace) : text.replace(parsed.search, parsed.replace);
    await writeFile(real, next, "utf8");
    return toolOk(JSON.stringify({ ok: true, replacements: occurrences }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleCreateDirectory(ctx: ToolContext, input: unknown) {
  const parsed = CreateDirectorySchema.parse(input);
  try {
    const dest = await resolveJailedPath(ctx.rootRealPath, parsed.path, "write");
    await mkdir(dest, { recursive: true });
    return toolOk(JSON.stringify({ ok: true, path: parsed.path }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleDeletePath(ctx: ToolContext, input: unknown) {
  const parsed = DeletePathSchema.parse(input);
  try {
    // Resolve the parent but NOT the leaf: deleting an interior symlink must
    // remove only the link itself, never its target.
    const leafPath = await resolveJailedLeafNoFollow(ctx.rootRealPath, parsed.path);
    const rootReal = await realpath(ctx.rootRealPath);
    if (leafPath === rootReal) return toolErr("Refusing to delete the root jail itself");
    await rm(leafPath, { recursive: true, force: false });
    return toolOk(JSON.stringify({ ok: true, path: parsed.path }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleMovePath(ctx: ToolContext, input: unknown) {
  const parsed = MovePathSchema.parse(input);
  try {
    // Resolve src without following a symlink leaf (a link is moved as a
    // link); dest stays strictly jailed via the write-mode resolver.
    const srcLeaf = await resolveJailedLeafNoFollow(ctx.rootRealPath, parsed.src);
    const destReal = await resolveJailedPath(ctx.rootRealPath, parsed.dest, "write");
    const rootReal = await realpath(ctx.rootRealPath);
    if (srcLeaf === rootReal) return toolErr("Refusing to move the root jail itself");
    if (destReal === rootReal) return toolErr("Refusing to move onto the root jail itself");
    if (destReal === srcLeaf) return toolErr("Source and destination are the same");
    const srcStat = await lstat(srcLeaf).catch(() => null);
    if (srcStat === null) return toolErr("Source does not exist");
    if (srcStat.isDirectory() && destReal.startsWith(srcLeaf + path.sep)) {
      return toolErr("Cannot move a directory inside itself");
    }
    await rename(srcLeaf, destReal);
    return toolOk(JSON.stringify({ ok: true, src: parsed.src, dest: parsed.dest }, null, 2));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Access denied");
  }
}

export async function handleExecuteCommand(ctx: ToolContext, input: unknown) {
  const parsed = ExecuteCommandSchema.parse(input);
  try {
    const res = await executeSandboxed(
      ctx.rootRealPath,
      { command: parsed.command, cwd: parsed.cwd, timeout_ms: parsed.timeout_ms ?? 30000 },
      { writable: ctx.writableRoot, allowUnsafeShell: ctx.allowUnsafeShell, allowNet: ctx.allowNet },
    );
    return toolOk(toToolText(JSON.stringify(res, null, 2)));
  } catch (e) {
    return toolErr(e instanceof Error ? e.message : "Execution failed");
  }
}
