import path from "node:path";
import { realpath, lstat, stat } from "node:fs/promises";
import { existsSync } from "node:fs";

export class JailError extends Error {
  constructor(message = "Access denied: path is outside the allowed root") {
    super(message);
    this.name = "JailError";
  }
}

/** Generic denied error that never leaks host paths. */
export function denied(detail?: string): JailError {
  if (!detail) return new JailError();
  // Never include absolute host paths; only generic reason.
  return new JailError(`Access denied: ${detail}`);
}

function assertNoNullBytes(input: string): void {
  if (input.includes("\0")) {
    throw denied("null byte in path");
  }
}

function isInside(parent: string, child: string): boolean {
  if (child === parent) return true;
  return child.startsWith(parent + path.sep);
}

/**
 * Resolve a user-supplied path inside the canonical root jail.
 *
 * - Rejects null bytes.
 * - Resolves relative paths against rootRealPath.
 * - mode "read": realpath(target) must stay inside root.
 * - mode "write": nearest existing ancestor is realpath'd and must stay
 *   inside root; intermediate non-existent segments must not contain a
 *   symlink component that escapes (checked via lstat walk).
 */
export async function resolveJailedPath(
  rootRealPath: string,
  userInputPath: string,
  mode: "read" | "write",
): Promise<string> {
  assertNoNullBytes(userInputPath);
  assertNoNullBytes(rootRealPath);

  let joined: string;
  if (path.isAbsolute(userInputPath)) {
    // Treat absolute user input as jail-relative to avoid host escape intent,
    // but still canonicalize. Leading "/" maps to root.
    const rel = userInputPath.replace(/^[/\\]+/, "");
    joined = path.join(rootRealPath, rel);
  } else {
    joined = path.join(rootRealPath, userInputPath);
  }
  const normalized = path.normalize(joined);

  if (mode === "read") {
    let real: string;
    try {
      real = await realpath(normalized);
    } catch {
      throw denied("path does not exist or is not accessible");
    }
    if (!isInside(rootRealPath, real)) {
      throw denied("path escapes the allowed root");
    }
    return real;
  }

  // write mode: find nearest existing ancestor
  let cursor = normalized;
  const missing: string[] = [];
  for (;;) {
    if (existsSync(cursor)) break;
    missing.unshift(path.basename(cursor));
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      throw denied("invalid path");
    }
    cursor = parent;
    // Prevent unbounded walk; depth cap
    if (missing.length > 256) throw denied("path too deep");
  }

  let ancestorReal: string;
  try {
    ancestorReal = await realpath(cursor);
  } catch {
    throw denied("path is not accessible");
  }
  if (!isInside(rootRealPath, ancestorReal)) {
    throw denied("path escapes the allowed root");
  }

  // Ensure no intermediate segment of the existing prefix is a symlink
  // pointing outside: verify each component from root to cursor stays inside
  // when resolved. We check lstat for symlinks in the missing tail's parent
  // chain is already covered since cursor exists; now walk cursor's real
  // components relative to root.
  await assertNoEscapeSymlink(rootRealPath, cursor);

  // Reconstruct final path: ancestorReal + missing tail
  const finalPath = missing.length > 0 ? path.join(ancestorReal, ...missing) : ancestorReal;
  const finalNorm = path.normalize(finalPath);
  if (!isInside(rootRealPath, finalNorm) && finalNorm !== rootRealPath) {
    throw denied("path escapes the allowed root");
  }
  return finalNorm;
}

/** Synchronous variant used in hot paths where async is inconvenient (best-effort). */
export function resolveJailedPathSync(
  rootRealPath: string,
  userInputPath: string,
): string {
  assertNoNullBytes(userInputPath);
  let joined: string;
  if (path.isAbsolute(userInputPath)) {
    const rel = userInputPath.replace(/^[/\\]+/, "");
    joined = path.join(rootRealPath, rel);
  } else {
    joined = path.join(rootRealPath, userInputPath);
  }
  const normalized = path.normalize(joined);
  if (!isInside(rootRealPath, normalized) && normalized !== rootRealPath) {
    throw denied("path escapes the allowed root");
  }
  return normalized;
}

async function assertNoEscapeSymlink(rootRealPath: string, existingPath: string): Promise<void> {
  // Walk from root to existingPath; if any component is a symlink, resolve
  // the full prefix and ensure it stays inside the jail.
  const rel = path.relative(rootRealPath, existingPath);
  if (rel === "" || rel.startsWith("..")) {
    // existingPath is root itself or outside (outside already rejected)
    if (rel.startsWith("..")) throw denied("path escapes the allowed root");
    return;
  }
  const parts = rel.split(path.sep).filter((p) => p !== "");
  let current = rootRealPath;
  for (const part of parts) {
    if (part === "." || part === "") continue;
    if (part === "..") throw denied("path escapes the allowed root");
    current = path.join(current, part);
    let st;
    try {
      st = await lstat(current);
    } catch {
      // Component vanished; treat as denied (no leak)
      throw denied("path is not accessible");
    }
    if (st.isSymbolicLink()) {
      let real: string;
      try {
        real = await realpath(current);
      } catch {
        throw denied("symlink is not accessible");
      }
      // Also verify target stat is reachable (avoid dangling confusion)
      try {
        await stat(current);
      } catch {
        throw denied("symlink target is not accessible");
      }
      if (!isInside(rootRealPath, real) && real !== rootRealPath) {
        throw denied("symlink escapes the allowed root");
      }
      // Since symlinks can redirect the remainder, we must resolve the
      // rest of the path against the symlink target.
      const idx = parts.indexOf(part);
      const rest = parts.slice(idx + 1);
      const remapped = path.join(real, ...rest);
      // Recurse on remainder via realpath of full existing path instead:
      // simply realpath the original existingPath and check containment.
      const fullReal = await realpath(existingPath).catch(() => {
        throw denied("path is not accessible");
      });
      if (!isInside(rootRealPath, fullReal) && fullReal !== rootRealPath) {
        throw denied("symlink escapes the allowed root");
      }
      void remapped;
      return;
    }
  }
}
