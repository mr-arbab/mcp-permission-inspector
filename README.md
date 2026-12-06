# MCP Permission Inspector

**Know what your AI agent can access.** A local-first, read-only security inspector for MCP (Model Context Protocol) configurations. By [PhynixClub](https://joinphynixclub.com). v0.1.0, MIT.

Zero dependencies. Node.js 20+. One shared engine (`docs/core.mjs`) powers the CLI and the static browser tool.

[Open the inspector](https://mr-arbab.github.io/mcp-permission-inspector/) · [Agent Skill](https://github.com/mr-arbab/mcp-permission-inspector/blob/main/skills/mcp-permission-inspector/SKILL.md) · [PhynixClub Explore resource](https://joinphynixclub.com/explore/p/53c6857a-6d02-48ec-a250-3da3a834ab5c)

## Quick start

```sh
node bin/mcp-inspect.mjs scan examples/claude.json
node bin/mcp-inspect.mjs scan examples/codex.toml --json
node bin/mcp-inspect.mjs compare examples/before.json examples/after.json
npm test
```

Options: `--json`, `--strict` (exit 1 on any enabled medium+ finding), `--fail-on <informational|low|medium|high>`, `--format json|toml`, `--help`.
Exit codes: `0` completed, `1` risk threshold exceeded (only when `--strict`/`--fail-on` is set), `2` invalid or unsupported input.

Browser tool: open `docs/index.html` through any static server (or GitHub Pages from `/docs`). Everything runs in the tab; nothing is uploaded or stored.

## Supported formats

- **Claude-compatible JSON**: a top-level `mcpServers` object. Server fields: `command`, `args`, `env`, `cwd`, `url`, `type`/`transport`, `headers`, `disabled`.
- **Codex TOML**: `[mcp_servers.NAME]` tables with `command`, `args`, `env`, `cwd`, `url`, `enabled`, `bearer_token_env_var`, `env_vars`, plus `[mcp_servers.NAME.env]`, `.http_headers`, `.env_http_headers`.
  Supported value subset: strings, integers, booleans, arrays of scalars (single or multi-line), single-line inline tables of scalars. Other top-level TOML sections are ignored and counted.
  **Rejected** (exit 2): multi-line strings, floats/dates, dotted keys or arrays of tables under `mcp_servers`, nested subtables, duplicate keys/servers.
- Local stdio servers (`command`) and remote HTTP/SSE servers (`url`). Unknown fields are reported, not evaluated.

## Rules

| ID | Severity | Indicator |
|---|---|---|
| MCP001 | high/medium/low | Broad directory (`/`, home, drive root, `/Users`, `..`) passed to a recognized filesystem server |
| MCP002 | medium | Argument or `cwd` references `.ssh`, `.aws`, `.gnupg`, `.kube`, keychains, browser profiles, `.env`, etc. |
| MCP003 | high | Potential plaintext credential in env, headers, args, or URL (value is never shown) |
| MCP004 | medium/high | `http://` or `ws://` to a non-loopback host (high if credentials appear to be sent) |
| MCP005 | medium/low | Unpinned package/image: no version, `latest`, tag, range, or non-registry source |
| MCP006 | medium/low | Package runner downloads code at startup (`npx`, `uvx`, `pipx run`, `docker run`, ...) |
| MCP007 | medium/high | Shell wrapper (`bash -c`, `cmd /c`, `powershell -Command`); high if it downloads or evals code |
| MCP008 | medium/high | Remote-debugging / inspector endpoint (`--remote-debugging-port`, `--inspect`, `:9222`); high if non-loopback |
| MCP009 | informational | Reference to a credential-named environment variable (never resolved) |
| MCP010 | informational/low | Unrecognized server, ambiguous or incomplete declaration, unknown fields |

Each finding carries: rule ID, severity, server, sanitized evidence, explanation, mitigation, confidence, and limitation. Disabled servers are listed and flagged but excluded from summary counts and thresholds.

`compare` reports added/removed servers, changed transports/endpoints/commands/args/packages, env-key and header-name changes, newly introduced and resolved indicators. It works only on sanitized metadata.

## Privacy and security

- Reads only the files you pass. No home-directory discovery. Never launches, connects to, or modifies anything described; commands are never executed and `$VAR`/`$(...)` are never expanded.
- Credentials are redacted before reports are built; URL userinfo and sensitive query parameters are stripped; error messages never echo configuration content.
- No network, telemetry, external scripts, or storage. Browser output is rendered as text. A strict CSP is set.
- Input limits: 256 KiB, nesting 16, 100 servers, 256 args/entries, 4096 characters per string.
- Fixtures contain synthetic values only.

## Limitations

- Static analysis of declared configuration. It cannot prove what a server can actually do. Permissions are never inferred from server names.
- **Unknown does not mean safe.** No findings is not a clean bill of health.
- **Secret detection is best-effort**: pattern and name heuristics will miss some secrets and flag some non-secrets.
- Package registries and image tags are not queried; "exact version" can still be republished.
- Only the documented TOML subset is parsed.

## Layout

`docs/core.mjs` (engine) · `docs/index.html`, `app.mjs`, `styles.css` (web tool) · `bin/mcp-inspect.mjs` (CLI) · `examples/` · `tests/` · `skills/mcp-permission-inspector/SKILL.md`
