# Know What Your AI Agent Can Access: Inspecting MCP Configurations Locally

*PhynixClub Explore · MCP Permission Inspector v0.1.0*

An MCP configuration is a short list of commands and URLs, and each entry can give an AI agent access to files, credentials, browsers, or remote services. Most people paste a snippet from a README and never look at it again. MCP Permission Inspector reads that configuration and tells you what it declares, what looks risky, and what it cannot know.

## What it is

A zero-dependency, read-only tool with a CLI and a static web page. It parses Claude-style `mcpServers` JSON and a documented subset of Codex `mcp_servers` TOML. It never runs a server, never contacts an endpoint, and never uploads anything.

## A synthetic example

```json
{
  "mcpServers": {
    "files":  { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"] },
    "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"],
                "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_SYNTHETICFAKETOKEN0000000000000000" } },
    "docs":   { "url": "http://mcp.example.com/sse?api_key=synthetic-query-key-123456" }
  }
}
```

Running `node bin/mcp-inspect.mjs scan config.json` reports, with all values redacted:

- **files**: HIGH MCP001, the filesystem root is passed to a filesystem server. MEDIUM MCP005/MCP006, no pinned version and automatic download with `-y`.
- **github**: HIGH MCP003, an env value looks like a literal credential. The report names the variable (`env GITHUB_PERSONAL_ACCESS_TOKEN`) and never prints the value.
- **docs**: HIGH MCP003 and MCP004, a credential-like query parameter sent over unencrypted HTTP to a non-loopback host.

The fixes are ordinary: narrow the directory, pin versions, reference an environment variable, use HTTPS.

## Comparing changes

`compare before.json after.json` lists added or removed servers, changed endpoints and arguments, and the indicators that appeared or disappeared. This suits reviewing a teammate's config change, and `--strict` makes it a CI gate.

## What it does not claim

Static analysis cannot prove what a server can do. A clean report is not a safety certificate: unknown does not mean safe. Permissions are never guessed from server names, and secret detection is best-effort. The tool separates declared configuration, inferred risk indicators, and unknown runtime permissions in every report.

## Privacy

Everything runs on your machine or in your browser tab. No telemetry, no external requests, no stored configuration. Credentials are redacted before any report is built.

## Try it

Source, rules, and the supported TOML subset are in the repository README. MIT licensed.
