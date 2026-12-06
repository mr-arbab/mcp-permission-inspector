---
name: mcp-permission-inspector
description: Inspect explicitly provided MCP server configuration files (Claude mcpServers JSON or Codex mcp_servers TOML) for risky declarations, explain findings, and recommend changes without applying them.
---

# MCP Permission Inspector

Know what your AI agent can access. Static, read-only review of MCP configuration.

## When to use
The user names a specific MCP configuration file or pastes one and asks what it exposes, whether it is risky, or what changed between two versions.

## Authorization rules
- Inspect only files the user explicitly names or pastes. Never search home directories, read credential stores, or open other sessions' configs.
- Never launch, connect to, or execute any configured server or command.
- Never modify the inspected file. Recommend changes; let the user apply them.

## Steps
1. Run `node bin/mcp-inspect.mjs scan <file>` (add `--json` for structured output, `--strict` to fail on medium+). For two versions: `compare <before> <after>`.
2. Exit code 2 means unsupported or malformed input: report it plainly, do not guess.
3. Summarize by severity. For each finding give rule ID, server, sanitized evidence, why it matters, and the recommended mitigation.
4. Separate three things: what is declared, what is inferred risk, and what is unknown. Mention disabled servers separately.
5. Suggest concrete edits (pin versions, narrow directories, replace literals with environment references, use https, call executables directly) as text only.

## Honesty requirements
- Findings are indicators, not proof. Runtime permissions are unknown.
- Unknown does not mean safe; no findings is not a clean result.
- Secret detection is best-effort. Never repeat a secret value; if one is suspected, advise rotation.
- Do not infer capabilities (for example database write access) from server names.

## Output
A short summary, a prioritized findings list, and recommended changes, ending with the limitations above.

## Project links

[Repository](https://github.com/mr-arbab/mcp-permission-inspector) · [Online inspector](https://mr-arbab.github.io/mcp-permission-inspector/) · [PhynixClub Explore resource](https://joinphynixclub.com/explore/p/53c6857a-6d02-48ec-a250-3da3a834ab5c)
