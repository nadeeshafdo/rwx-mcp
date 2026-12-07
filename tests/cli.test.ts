import { test, expect } from "bun:test";
import { parseArgs } from "../src/cli/args.ts";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { realpathSync } from "node:fs";
import path from "node:path";

function tmpRoot(): string {
  return realpathSync(mkdtempSync(path.join(tmpdir(), "rwx-cli-")));
}

test("parses -d /tmp/x -rwx", () => {
  const root = tmpRoot();
  const o = parseArgs(["-d", root, "-rwx"]);
  expect(o.read && o.write && o.execute).toBe(true);
  expect(o.rootRealPath).toBe(root);
});

test("parses -rw cluster", () => {
  const root = tmpRoot();
  const o = parseArgs(["-d", root, "-rw"]);
  expect(o.read).toBe(true);
  expect(o.write).toBe(true);
  expect(o.execute).toBe(false);
});

test("parses -x alone", () => {
  const root = tmpRoot();
  const o = parseArgs(["-d", root, "-x"]);
  expect(o.execute).toBe(true);
});

test("parses --root ~/ style long flags", () => {
  const root = tmpRoot();
  const o = parseArgs(["--root", root, "--read"]);
  expect(o.read).toBe(true);
});

test("missing capability rejected", () => {
  const root = tmpRoot();
  expect(() => parseArgs(["-d", root])).toThrow(/at least one capability/);
});

test("root required unless help/version/config", () => {
  expect(() => parseArgs(["-r"])).toThrow(/Missing required --root/);
  expect(parseArgs(["--help"]).help).toBe(true);
  expect(parseArgs(["-v"]).version).toBe(true);
  expect(parseArgs(["-c"]).config).toBe(true);
});

test("refuses / without --allow-system-root", () => {
  expect(() => parseArgs(["-d", "/", "-r"])).toThrow(/allow-system-root/);
});

test("allows / with --allow-system-root", () => {
  const o = parseArgs(["-d", "/", "-r", "--allow-system-root"]);
  expect(o.rootRealPath).toBe("/");
});

test("rejects unknown flag", () => {
  expect(() => parseArgs(["-d", tmpRoot(), "-r", "--frobnicate"])).toThrow();
});
