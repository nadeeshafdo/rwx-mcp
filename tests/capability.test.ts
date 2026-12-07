import { test, expect } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { realpathSync } from "node:fs";
import { readToolNames } from "../src/mcp/tools.ts";
import { createMcpServer } from "../src/mcp/server.ts";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";

function root(): string {
  const d = mkdtempSync(path.join(tmpdir(), "rwx-cap-"));
  writeFileSync(path.join(d, "a.txt"), "hello");
  return realpathSync(d);
}

async function listToolsFor(flags: { read: boolean; write: boolean; execute: boolean }): Promise<string[]> {
  const r = root();
  const server = createMcpServer({
    rootRealPath: r,
    read: flags.read,
    write: flags.write,
    execute: flags.execute,
    allowUnsafeShell: true,
    allowNet: false,
  });
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0.0.0" }, { capabilities: {} });
  await Promise.all([server.connect(serverT), client.connect(clientT)]);
  const res = await client.listTools();
  await client.close();
  await server.close();
  return res.tools.map((t) => t.name).sort();
}

test("readToolNames: -r only exposes read tools", () => {
  expect(readToolNames({ read: true, write: false, execute: false })).toEqual(
    ["list_directory", "read_file", "search_files", "stat_path"].sort(),
  );
});

test("-r only exposes read tools via MCP", async () => {
  expect(await listToolsFor({ read: true, write: false, execute: false })).toEqual(
    ["list_directory", "read_file", "search_files", "stat_path"].sort(),
  );
});

test("-w only exposes write tools via MCP", async () => {
  expect(await listToolsFor({ read: false, write: true, execute: false })).toEqual(
    ["create_directory", "delete_path", "edit_file", "move_path", "write_file"].sort(),
  );
});

test("-x only exposes execute tool via MCP", async () => {
  expect(await listToolsFor({ read: false, write: false, execute: true })).toEqual(["execute_command"]);
});

test("calling unregistered tool fails", async () => {
  const r = root();
  const server = createMcpServer({ rootRealPath: r, read: true, write: false, execute: false, allowUnsafeShell: true, allowNet: false });
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0.0.0" }, { capabilities: {} });
  await Promise.all([server.connect(serverT), client.connect(clientT)]);
  let failed = false;
  try {
    const res = (await client.callTool({ name: "write_file", arguments: { path: "x.txt", content: "hi" } })) as unknown as {
      isError?: boolean;
    };
    if (res && (res as { isError?: boolean }).isError === true) failed = true;
  } catch {
    failed = true;
  }
  expect(failed).toBe(true);
  await client.close();
  await server.close();
});
