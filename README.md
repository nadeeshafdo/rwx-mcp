# rwx-mcp

Self-hostable scoped **Read/Write/Execute MCP server** CLI, runnable via `bunx rwx-mcp`.

> **Platform: Linux-first.** `rwx-mcp` currently supports Linux only. The `-x` sandbox requires [`bwrap`](https://github.com/containers/bubblewrap) (bubblewrap); macOS and Windows are not supported yet.

- Streamable HTTP transport at `/mcp` in **stateless mode** (`POST` only, `sessionIdGenerator: undefined`, `enableJsonResponse: true`): every request is self-contained JSON, so server restarts, multi-worker cloud MCP clients (Gemini/ChatGPT/Claude Web), and parallel calls never fail with `404 Unknown session`. `GET`/`DELETE /mcp` return `405` with `Allow: POST`.
- OAuth 2.1 Authorization Server (PKCE `S256`) + Dynamic Client Registration + static Bearer fallback
- Canonical path jail for every file op + `bwrap` sandbox for shell execution
- Dynamic MCP tool registration: only flags you pass (`-r`/`-w`/`-x`) appear in `tools/list`
- Terminal activity logs emit each tool's exact validated arguments when it starts, then its returned result, outcome, and duration as JSON when it finishes. Logs can include secrets, file contents, search terms, shell commands, and command output; stdout and any captured logs will contain them

## Install & run

```sh
bunx rwx-mcp -d "/tmp/testing" -rwx
bunx rwx-mcp --root "~/Downloads" --read
bunx rwx-mcp -d "/tmp/testing" -rw
bunx rwx-mcp -d "/tmp/testing" -x --allow-unsafe-shell
```

## CLI

```
-h, --help              usage + security notes + examples (exit 0)
-v, --version           version from package.json (exit 0)
-c, --config            generate credentials to ~/.config/rwx-mcp/config.json (0600, hashes only)
-d, --root <path>       root jail directory (required unless -h/-v/-c)
-r, --read              enable read tools
-w, --write             enable write tools
-x, --execute           enable execute_command (bwrap sandbox)
--host <addr>           default 127.0.0.1
--port <num>            default 3000
--public-url <url>      public HTTPS origin for OAuth metadata
--allow-unsafe-shell    allow -x without bwrap (loud warning)
--allow-system-root     allow --root /
```

Short flags cluster: `-rwx`, `-rw`, `-rx`, etc. Default-deny: at least one of `-r`/`-w`/`-x` is required.

## Auth

1. `bunx rwx-mcp --config` prints `client_id`, `client_secret` (256-char), and `static_bearer_token` (64-char) **once**. Only argon2id hashes are stored on disk.
2. Discovery:
   - `GET /.well-known/oauth-protected-resource` (RFC 9728)
   - `GET /.well-known/oauth-authorization-server` (RFC 8414)
3. Flows: `GET/POST /oauth/authorize` (HTML approval, requires `client_secret` + PKCE S256), `POST /oauth/token` (`authorization_code` + `client_credentials`), `POST /oauth/register` (RFC 7591, open for Claude/ChatGPT Web handshake).
4. `/mcp` accepts OAuth JWT (1h, HMAC-SHA256, scoped to server capabilities) or the static bearer token. Missing/invalid auth returns `401` with `WWW-Authenticate: Bearer resource_metadata="<public-url>/.well-known/oauth-protected-resource"`.

Remote web clients require HTTPS `--public-url` (warns otherwise).

## Security

- `src/security/jail.ts`: `resolveJailedPath(root, input, mode)` rejects null bytes, canonicalizes via `realpath`, verifies containment, checks symlink escapes on write, never leaks host paths.
- `src/security/sandbox.ts`: `bwrap` with `--ro-bind /usr /bin`, `--proc/--dev/--tmpfs`, `--bind` (rw iff `-w`) or `--ro-bind` root, `--chdir root`, `--unshare-pid --die-with-parent --new-session`. Refuses `-x` without bwrap unless `--allow-unsafe-shell`. Timeout default 30s/max 120s, 256 KiB output cap, env scrubbed to `PATH/HOME/LANG/TERM`.
- `src/mcp/server.ts`: `createMcpServer(...)` builds a fresh scoped server per `POST /mcp` (server caps ∩ token scopes); no sessions are stored anywhere.
- Hono `secureHeaders()`, strict CORS exposing `Mcp-Session-Id` + `WWW-Authenticate` + `mcp-protocol-version`, in-memory rate limiting on `/oauth/*`.

## Tools

- `-r`: `list_directory`, `read_file`, `search_files`, `stat_path`
- `-w`: `write_file`, `edit_file`, `create_directory`, `delete_path`, `move_path`
- `-x`: `execute_command`

## Layout

```
bin/rwx-mcp.ts       CLI entrypoint (shebang, Bun.serve)
src/cli/args.ts      POSIX parsing + Zod validation
src/cli/config.ts    --config generator + 0600 loader
src/security/jail.ts canonical path jail
src/security/sandbox.ts bwrap executor + fallback guard
src/auth/oauth.ts    OAuth 2.1 + PKCE + metadata + Bearer middleware
src/mcp/server.ts    MCP factory + per-request scoped tool registration (stateless, zero session state)
src/mcp/tools.ts     Zod-validated jailed tools
src/app.ts           Hono assembly (requestId -> secureHeaders -> cors -> rateLimit -> routes)
tests/               jail red-team, capability isolation, auth, CLI parsing
```

## Verify

```sh
bunx tsc --noEmit
bun test
bun run bin/rwx-mcp.ts --help
bun run bin/rwx-mcp.ts --version
XDG_CONFIG_HOME=/tmp/xdg-test bun run bin/rwx-mcp.ts --config
```
