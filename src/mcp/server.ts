import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  handleListDirectory,
  handleReadFile,
  handleSearchFiles,
  handleStatPath,
  handleWriteFile,
  handleEditFile,
  handleCreateDirectory,
  handleDeletePath,
  handleMovePath,
  handleExecuteCommand,
  type ToolContext,
} from "./tools.ts";

export interface McpFactoryOptions {
  rootRealPath: string;
  read: boolean;
  write: boolean;
  execute: boolean;
  allowUnsafeShell: boolean;
  allowNet: boolean;
}

export function createMcpServer(opts: McpFactoryOptions): McpServer {
  const server = new McpServer({ name: "rwx-mcp", version: "0.1.0" }, { capabilities: { tools: {} } });
  const ctx: ToolContext = {
    rootRealPath: opts.rootRealPath,
    writableRoot: opts.write,
    allowUnsafeShell: opts.allowUnsafeShell,
    allowNet: opts.allowNet,
  };

  if (opts.read) {
    server.registerTool(
      "list_directory",
      {
        description: "List files/dirs inside the jail (scoped read)",
        inputSchema: {
          path: z.string().optional().default("."),
          recursive: z.boolean().optional().default(false),
          max_depth: z.number().int().min(1).max(10).optional().default(3),
          respect_gitignore: z.boolean().optional().default(true),
        },
      },
      async (args) => handleListDirectory(ctx, args),
    );
    server.registerTool(
      "read_file",
      {
        description: "Read a UTF-8 text file with line paging (scoped read)",
        inputSchema: {
          path: z.string().min(1),
          offset_line: z.number().int().min(1).optional().default(1),
          limit_lines: z.number().int().min(1).max(10000).optional().default(2000),
        },
      },
      async (args) => handleReadFile(ctx, args),
    );
    server.registerTool(
      "search_files",
      {
        description: "Glob filename search or text/regex search inside the jail",
        inputSchema: {
          query: z.string().min(1).max(500),
          path: z.string().optional().default("."),
          kind: z.enum(["glob", "text", "regex"]).optional().default("glob"),
          max_results: z.number().int().min(1).max(200).optional().default(50),
        },
      },
      async (args) => handleSearchFiles(ctx, args),
    );
    server.registerTool(
      "stat_path",
      {
        description: "Stat a file/dir inside the jail",
        inputSchema: { path: z.string().min(1) },
      },
      async (args) => handleStatPath(ctx, args),
    );
  }

  if (opts.write) {
    server.registerTool(
      "write_file",
      {
        description: "Create or overwrite a file inside the jail",
        inputSchema: {
          path: z.string().min(1),
          content: z.string().max(1024 * 1024),
          create_dirs: z.boolean().optional().default(false),
        },
      },
      async (args) => handleWriteFile(ctx, args),
    );
    server.registerTool(
      "edit_file",
      {
        description: "Exact-match search-and-replace inside a file (fails unless exactly 1 match unless replace_all)",
        inputSchema: {
          path: z.string().min(1),
          search: z.string().min(1),
          replace: z.string(),
          replace_all: z.boolean().optional().default(false),
        },
      },
      async (args) => handleEditFile(ctx, args),
    );
    server.registerTool(
      "create_directory",
      {
        description: "Create a directory inside the jail",
        inputSchema: { path: z.string().min(1) },
      },
      async (args) => handleCreateDirectory(ctx, args),
    );
    server.registerTool(
      "delete_path",
      {
        description: "Delete a file or directory inside the jail (never the root itself)",
        inputSchema: { path: z.string().min(1) },
      },
      async (args) => handleDeletePath(ctx, args),
    );
    server.registerTool(
      "move_path",
      {
        description: "Rename/move inside the jail (both source and destination jailed)",
        inputSchema: { src: z.string().min(1), dest: z.string().min(1) },
      },
      async (args) => handleMovePath(ctx, args),
    );
  }

  if (opts.execute) {
    server.registerTool(
      "execute_command",
      {
        description: "Run a shell command confined to the jail (bwrap sandbox when available)",
        inputSchema: {
          command: z.string().min(1).max(20000),
          cwd: z.string().optional(),
          timeout_ms: z.number().int().min(1).max(120000).optional().default(30000),
        },
      },
      async (args) => handleExecuteCommand(ctx, args),
    );
  }

  return server;
}

/** Effective capability set for one stateless request (server caps ∩ token scopes). */
export interface SessionCaps {
  read: boolean;
  write: boolean;
  execute: boolean;
}
