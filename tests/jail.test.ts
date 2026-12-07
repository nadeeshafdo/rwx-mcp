import { test, expect } from "bun:test";
import { mkdtempSync, writeFileSync, symlinkSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { realpathSync } from "node:fs";
import { resolveJailedPath } from "../src/security/jail.ts";

function makeRoot(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "rwx-jail-"));
  return realpathSync(dir);
}

test("blocks ../ traversal (read)", async () => {
  const root = makeRoot();
  await expect(resolveJailedPath(root, "../../etc/passwd", "read")).rejects.toThrow();
});

test("blocks ../ traversal (write)", async () => {
  const root = makeRoot();
  await expect(resolveJailedPath(root, "../../tmp/evil.txt", "write")).rejects.toThrow();
});

test("blocks absolute escape", async () => {
  const root = makeRoot();
  // /etc/passwd maps jail-relative to <root>/etc/passwd which does not exist -> denied, never leaks
  await expect(resolveJailedPath(root, "/etc/passwd", "read")).rejects.toThrow(/Access denied/);
});

test("rejects null bytes", async () => {
  const root = makeRoot();
  await expect(resolveJailedPath(root, "a\0b", "read")).rejects.toThrow();
  await expect(resolveJailedPath(root, "a\0b", "write")).rejects.toThrow();
});

test("blocks URL-encoded traversal after decode confusion (literal %2e stays inside but real file escape blocked)", async () => {
  const root = makeRoot();
  // literal %2e%2e is a safe filename inside jail if created; ensure no escape
  const p = await resolveJailedPath(root, "%2e%2e/%2e%2e/etc/passwd", "write");
  expect(p.startsWith(root + path.sep) || p === root).toBe(true);
});

test("blocks symlink pointing to /etc (read)", async () => {
  const root = makeRoot();
  const link = path.join(root, "link");
  try {
    symlinkSync("/etc", link);
  } catch {
    return; // windows without privilege
  }
  await expect(resolveJailedPath(root, "link/passwd", "read")).rejects.toThrow(/Access denied/);
});

test("blocks symlink escape on write (nearest ancestor symlink)", async () => {
  const root = makeRoot();
  const outside = mkdtempSync(path.join(tmpdir(), "rwx-out-"));
  const linkDir = path.join(root, "evildir");
  symlinkSync(outside, linkDir);
  await expect(resolveJailedPath(root, "evildir/pwned.txt", "write")).rejects.toThrow(/Access denied/);
});

test("blocks nested symlink file to /etc/passwd", async () => {
  const root = makeRoot();
  const link = path.join(root, "evilfile");
  try {
    symlinkSync("/etc/passwd", link);
  } catch {
    return;
  }
  await expect(resolveJailedPath(root, "evilfile", "read")).rejects.toThrow(/Access denied/);
});

test("allows legitimate nested file", async () => {
  const root = makeRoot();
  mkdirSync(path.join(root, "sub"), { recursive: true });
  writeFileSync(path.join(root, "sub", "ok.txt"), "hi");
  const p = await resolveJailedPath(root, "sub/ok.txt", "read");
  expect(p).toBe(path.join(root, "sub", "ok.txt"));
});

test("error messages never leak host root", async () => {
  const root = makeRoot();
  try {
    await resolveJailedPath(root, "../../etc/passwd", "read");
    expect(false).toBe(true);
  } catch (e) {
    const msg = (e as Error).message;
    expect(msg).not.toContain("/etc/passwd");
    expect(msg).toMatch(/Access denied/);
  }
});
