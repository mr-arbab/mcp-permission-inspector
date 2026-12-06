// Browser UI. All processing is local. Content is rendered with textContent only (never as markup).
import { inspect, compare, InspectError, SEVERITIES } from './core.mjs';

const $ = (id) => document.getElementById(id);
const DEMO = JSON.stringify({
  mcpServers: {
    files: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    github: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github@1.2.3'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: 'ghp_SYNTHETICFAKETOKEN0000000000000000' } },
    'remote-docs': { url: 'http://mcp.example.com/sse?api_key=synthetic-query-key-123456', headers: { Authorization: 'Bearer ${DOCS_API_TOKEN}' } },
    browser: { command: 'npx', args: ['@playwright/mcp@0.0.40', '--browser-url=http://localhost:9222'] },
    'old-server': { command: 'uvx', args: ['some-mcp-server'], disabled: true },
  },
}, null, 2);

let current = null; // sanitized report or comparison only; raw input is never retained

function el(tag, { text, cls } = {}, children = []) {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (cls) n.className = cls;
  for (const c of children) n.append(c);
  return n;
}
const sev = (s) => el('span', { text: s, cls: `sev ${s}` });
const clear = (n) => n.replaceChildren();

function showError(msg) { const e = $('error'); e.textContent = msg; e.hidden = !msg; }
function fail(err) {
  showError(err instanceof InspectError ? `Cannot inspect: ${err.message}` : 'Cannot inspect: unexpected error');
}

function renderReport(r) {
  const sum = $('summary'); clear(sum);
  sum.append(el('span', { cls: 'chip', text: `${r.summary.servers.total} servers (${r.summary.servers.enabled} enabled, ${r.summary.servers.disabled} disabled)` }));
  for (const s of [...SEVERITIES].reverse()) sum.append(el('span', { cls: 'chip' }, [sev(s), el('b', { text: String(r.summary.findings[s]) })]));
  if (r.summary.disabledFindings) sum.append(el('span', { cls: 'chip', text: `${r.summary.disabledFindings} findings on disabled servers (not counted)` }));
  for (const n of r.notes) sum.append(el('span', { cls: 'chip', text: n }));

  const inv = $('inventory'); clear(inv);
  for (const s of r.servers) {
    const d = s.declared;
    const line = d.url ?? [d.command, ...d.args].filter(Boolean).join(' ');
    const card = el('div', { cls: `card${s.enabled ? '' : ' disabled'}` }, [
      el('h3', { text: s.id }),
      el('div', { cls: 'meta', text: `${s.enabled ? 'ENABLED' : 'DISABLED'} · ${s.transport}${s.recognizedAs ? ' · recognized: ' + s.recognizedAs : ''}` }),
      el('div', { cls: 'meta', text: line || '(no command or url)' }),
      el('div', { cls: 'meta', text: `env keys: ${d.envKeys.join(', ') || '—'} · headers: ${d.headerNames.join(', ') || '—'} · runtime permissions: unknown` }),
    ]);
    inv.append(card);
  }
  if (!r.servers.length) inv.append(el('p', { text: 'No servers declared.' }));

  const fnd = $('findings'); clear(fnd);
  for (const f of r.findings) {
    fnd.append(el('div', { cls: `card finding${f.enabled ? '' : ' disabled'}` }, [
      el('div', {}, [sev(f.severity), el('strong', { text: `${f.ruleId} ${f.title}` }), el('span', { cls: 'tagx', text: f.server }), ...(f.enabled ? [] : [el('span', { cls: 'tagx', text: 'disabled server' })])]),
      el('p', {}, [el('code', { text: f.evidence })]),
      el('p', { text: f.explanation }),
      el('p', { text: `Mitigation: ${f.mitigation}` }),
      el('p', { cls: 'meta', text: `Confidence: ${f.confidence}. ${f.limitation}` }),
    ]));
  }
  if (!r.findings.length) fnd.append(el('p', { text: 'No findings. This does not mean the configuration is safe.' }));
}

function renderComparison(c) {
  const body = $('cmpbody'); clear(body);
  const s = c.summary;
  body.append(el('p', { text: `+${s.added} servers · −${s.removed} servers · ${s.changed} changed · ${s.introduced} new indicators · ${s.resolved} resolved` }));
  const list = (title, items) => {
    if (!items.length) return;
    body.append(el('h3', { text: title }));
    body.append(el('ul', { cls: 'plain' }, items.map((t) => el('li', { text: t }))));
  };
  list('Added servers', c.added.map((x) => `${x.id} (${x.transport}) ${x.endpoint ?? ''}`));
  list('Removed servers', c.removed.map((x) => x.id));
  list('Changed', c.changed.flatMap((x) => x.changes.map((ch) => `${x.id}.${ch.field}: ` + ('added' in ch ? `+[${ch.added}] −[${ch.removed}]` : `${ch.before} → ${ch.after}`))));
  list('Newly introduced indicators', c.introduced.map((f) => `${f.severity.toUpperCase()} ${f.ruleId} ${f.server}: ${f.evidence}`));
  list('Resolved indicators', c.resolved.map((f) => `${f.severity.toUpperCase()} ${f.ruleId} ${f.server}: ${f.evidence}`));
  $('comparison').hidden = false;
}

const fmt = () => ($('format').value === 'auto' ? undefined : $('format').value);

function run() {
  showError('');
  try {
    const report = inspect($('input').value, { format: fmt() });
    current = report;
    renderReport(report);
    $('comparison').hidden = true;
    $('results').hidden = false;
  } catch (e) { current = null; $('results').hidden = true; fail(e); }
}

function runCompare() {
  showError('');
  try {
    const after = inspect($('input').value, { format: fmt() });
    const before = inspect($('baseline').value, { format: fmt() });
    const cmp = compare(before, after);
    current = { tool: cmp.tool, version: cmp.version, kind: 'comparison-bundle', comparison: cmp, report: after };
    renderReport(after);
    renderComparison(cmp);
    $('results').hidden = false;
  } catch (e) { current = null; $('results').hidden = true; fail(e); }
}

const json = () => JSON.stringify(current, null, 2);

$('inspect').addEventListener('click', run);
$('compare').addEventListener('click', runCompare);
$('demo').addEventListener('click', () => { $('input').value = DEMO; $('format').value = 'json'; run(); });
$('copy').addEventListener('click', async () => {
  if (!current) return;
  try { await navigator.clipboard.writeText(json()); showError(''); $('copy').textContent = 'Copied'; setTimeout(() => ($('copy').textContent = 'Copy sanitized JSON'), 1500); }
  catch { showError('Clipboard unavailable. Use Export JSON instead.'); }
});
$('export').addEventListener('click', () => {
  if (!current) return;
  const url = URL.createObjectURL(new Blob([json()], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url; a.download = 'mcp-inspector-report.json';
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
