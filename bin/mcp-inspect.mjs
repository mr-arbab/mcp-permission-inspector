#!/usr/bin/env node
// MCP Permission Inspector CLI. Reads only the files given on the command line.
// Never launches, connects to, or modifies anything described by those files.
import { readFileSync, statSync } from 'node:fs';
import { extname } from 'node:path';
import { inspect, compare, exceeds, comparisonExceeds, sanitizeText, InspectError, LIMITS, SEVERITIES, VERSION } from '../docs/core.mjs';

const HELP = `mcp-inspect ${VERSION} — Know what your AI agent can access.

Usage:
  mcp-inspect scan <config.json|config.toml> [--json] [--strict] [--fail-on <severity>] [--format json|toml]
  mcp-inspect compare <before> <after>        [--json] [--strict] [--fail-on <severity>] [--format json|toml]

Options:
  --json              Print a sanitized JSON report
  --strict            Exit 1 if any enabled server has a finding of medium or higher
  --fail-on <sev>     Exit 1 at informational|low|medium|high (overrides --strict)
  --format <fmt>      Force json or toml (default: by file extension)
  -h, --help          Show this help

Exit codes: 0 completed, 1 risk threshold exceeded, 2 invalid/unsupported input.
Static analysis only: nothing is executed or contacted. Secret detection is best-effort.`;

const fail = (msg) => { process.stderr.write(`error: ${sanitizeText(msg, 300)}\n`); process.exit(2); };

function load(path, forced) {
  let st;
  try { st = statSync(path); } catch { fail('cannot read input file'); }
  if (!st.isFile()) fail('input is not a regular file');
  if (st.size > LIMITS.maxBytes) fail(`input exceeds ${LIMITS.maxBytes} bytes`);
  let text;
  try { text = readFileSync(path, 'utf8'); } catch { fail('cannot read input file'); }
  const ext = extname(path).toLowerCase();
  const format = forced ?? (ext === '.json' ? 'json' : ext === '.toml' ? 'toml' : undefined);
  return inspect(text, { format });
}

function printReport(r) {
  const s = r.summary;
  const out = [`MCP Permission Inspector ${r.version} (${r.format})`,
    `Servers: ${s.servers.total} (${s.servers.enabled} enabled, ${s.servers.disabled} disabled)`,
    `Findings (enabled): ${SEVERITIES.slice().reverse().map((x) => `${x}=${s.findings[x]}`).join(' ')}` + (s.disabledFindings ? `  [+${s.disabledFindings} on disabled servers]` : ''), ''];
  for (const v of r.servers) {
    out.push(`- ${v.id} [${v.enabled ? 'enabled' : 'DISABLED'}, ${v.transport}] ${v.declared.url ?? [v.declared.command, ...v.declared.args].filter(Boolean).join(' ')}`);
    for (const f of r.findings.filter((x) => x.server === v.id)) {
      out.push(`    ${f.severity.toUpperCase().padEnd(13)} ${f.ruleId} ${f.title}${f.enabled ? '' : ' (disabled server)'}`, `      evidence: ${f.evidence}`, `      fix: ${f.mitigation}`);
    }
  }
  out.push('', ...r.notes, 'Limitations:', ...r.limitations.map((l) => `  - ${l}`));
  console.log(out.join('\n'));
}

function printComparison(c) {
  const s = c.summary;
  const out = [`Comparison: +${s.added} servers, -${s.removed} servers, ~${s.changed} changed, ${s.introduced} new indicators, ${s.resolved} resolved`];
  for (const x of c.added) out.push(`+ server ${x.id} [${x.enabled ? 'enabled' : 'disabled'}, ${x.transport}] ${x.endpoint ?? ''}`);
  for (const x of c.removed) out.push(`- server ${x.id}`);
  for (const x of c.changed) for (const ch of x.changes) out.push(`~ ${x.id}.${ch.field}: ` + ('added' in ch ? `+[${ch.added}] -[${ch.removed}]` : `${ch.before} -> ${ch.after}`));
  for (const f of c.introduced) out.push(`NEW      ${f.severity.toUpperCase()} ${f.ruleId} ${f.server}: ${f.evidence}`);
  for (const f of c.resolved) out.push(`RESOLVED ${f.severity.toUpperCase()} ${f.ruleId} ${f.server}: ${f.evidence}`);
  out.push('', 'Limitations:', ...c.limitations.map((l) => `  - ${l}`));
  console.log(out.join('\n'));
}

function main(argv) {
  const pos = [];
  const o = { json: false, strict: false, failOn: null, format: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') { console.log(HELP); return 0; }
    else if (a === '--json') o.json = true;
    else if (a === '--strict') o.strict = true;
    else if (a === '--fail-on') o.failOn = argv[++i];
    else if (a === '--format') o.format = argv[++i];
    else if (a.startsWith('-')) fail('unknown option (see --help)');
    else pos.push(a);
  }
  if (o.failOn && !SEVERITIES.includes(o.failOn)) fail('--fail-on must be one of ' + SEVERITIES.join('|'));
  if (o.format && !['json', 'toml'].includes(o.format)) fail('--format must be json or toml');
  const threshold = o.failOn ?? (o.strict ? 'medium' : null);
  const [cmd, ...files] = pos;
  if (cmd === 'scan' && files.length === 1) {
    const r = load(files[0], o.format);
    o.json ? console.log(JSON.stringify(r, null, 2)) : printReport(r);
    return threshold && exceeds(r, threshold) ? 1 : 0;
  }
  if (cmd === 'compare' && files.length === 2) {
    const c = compare(load(files[0], o.format), load(files[1], o.format));
    o.json ? console.log(JSON.stringify(c, null, 2)) : printComparison(c);
    return threshold && comparisonExceeds(c, threshold) ? 1 : 0;
  }
  console.error(HELP);
  return 2;
}

try { process.exitCode = main(process.argv.slice(2)); }
catch (e) { fail(e instanceof InspectError ? e.message : 'unexpected internal error'); }
