#!/usr/bin/env bun
import { parseArgs, usage, VERSION, effectivePublicUrl } from "../src/cli/args.ts";
import { generateAndSaveConfig, printCredentialsOnce } from "../src/cli/config.ts";
import { buildApp } from "../src/app.ts";

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
    console.error(`Try: rwx-mcp --help`);
    process.exit(2);
  }

  if (opts.help) {
    console.log(usage());
    process.exit(0);
  }
  if (opts.version) {
    try {
      const pkg = await Bun.file(new URL("../../package.json", import.meta.url)).json() as { version?: string };
      console.log(pkg.version ?? VERSION);
    } catch {
      console.log(VERSION);
    }
    process.exit(0);
  }
  if (opts.config) {
    const creds = await generateAndSaveConfig({ withStaticBearer: true });
    console.log(printCredentialsOnce(creds));
    process.exit(0);
  }

  if (!opts.rootRealPath) {
    console.error("Error: Missing required --root <path> (-d). See --help.");
    process.exit(2);
  }

  const { app, publicUrl } = buildApp(opts);
  void effectivePublicUrl;

  const server = Bun.serve({
    hostname: opts.host,
    port: opts.port,
    idleTimeout: 120,
    fetch: app.fetch,
  });

  console.error(`[rwx-mcp] serving root=${opts.rootRealPath} caps=${[opts.read ? "r" : "", opts.write ? "w" : "", opts.execute ? "x" : ""].join("")} on http://${opts.host}:${opts.port} public=${publicUrl}`);
  console.error(`[rwx-mcp] MCP endpoint: ${publicUrl}/mcp`);
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
