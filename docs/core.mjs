// MCP Permission Inspector — shared, browser-compatible engine.
// Pure functions only: no I/O, no network, no process execution, no dependencies.
// Configuration content is untrusted data. It is parsed, never executed or expanded.

export const VERSION = '0.1.0';
export const TOOL = 'mcp-permission-inspector';
export const LIMITS = Object.freeze({
  maxBytes: 262144,
  maxDepth: 16,
  maxServers: 100,
  maxArgs: 256,
  maxEntries: 256,
  maxString: 4096,
});
export const SEVERITIES = Object.freeze(['informational', 'low', 'medium', 'high']);
const RANK = { informational: 0, low: 1, medium: 2, high: 3 };

export const LIMITATIONS = Object.freeze([
  'Static analysis of declared configuration only. Nothing was executed, connected to, or resolved.',
  'Findings are risk indicators, not proof. Actual tool permissions and runtime behavior are unknown.',
  'Unknown does not mean safe: servers without findings may still hold broad access.',
  'Secret detection is best-effort and will miss some credentials and flag some non-secrets.',
]);

export class InspectError extends Error {
  constructor(message, code = 'INVALID') {
    super(message);
    this.name = 'InspectError';
    this.code = code; // INVALID | MALFORMED | UNSUPPORTED | LIMIT
  }
}

/* ------------------------------------------------------------------ rules */

export const RULES = Object.freeze({
  MCP001: {
    title: 'Broad filesystem scope',
    explanation: 'A recognized filesystem server is configured with a very broad directory (root, home, or a system/user parent directory).',
    mitigation: 'Restrict the server to the specific project directories it needs.',
    limitation: 'Only recognized filesystem server packages are checked. Server-side restrictions are not visible.',
  },
  MCP002: {
    title: 'Sensitive directory reference',
    explanation: 'An argument or working directory references a location that commonly holds credentials or keys.',
    mitigation: 'Remove the reference or move required data to a dedicated, non-sensitive directory.',
    limitation: 'Path matching is textual. The server may not actually read the location.',
  },
  MCP003: {
    title: 'Potential plaintext credential',
    explanation: 'A value in the configuration looks like a literal credential rather than a reference.',
    mitigation: 'Use an environment-variable reference or a secret manager, rotate the exposed value, and keep it out of version control.',
    limitation: 'Best-effort heuristics: may miss credentials or flag non-secrets. The value is never displayed.',
  },
  MCP004: {
    title: 'Unencrypted remote endpoint',
    explanation: 'A non-loopback endpoint uses http:// or ws://, so traffic (and any credentials) can be observed or modified in transit.',
    mitigation: 'Use https:// or wss://, or bind the endpoint to loopback only.',
    limitation: 'Network path and any upstream TLS termination are unknown.',
  },
  MCP005: {
    title: 'Unpinned package version',
    explanation: 'The launched package or image has no exact version (missing, latest, tag, or range), so its content can change without review.',
    mitigation: 'Pin an exact version (or image digest) and update deliberately.',
    limitation: 'Registry state is not queried. An exact version can still be republished or compromised.',
  },
  MCP006: {
    title: 'Automatic package download at startup',
    explanation: 'The server is started through a package runner that downloads and executes code on launch.',
    mitigation: 'Install a reviewed, pinned version ahead of time and launch it directly.',
    limitation: 'Local caches may avoid the download. Package contents are not inspected.',
  },
  MCP007: {
    title: 'Shell-wrapper execution',
    explanation: 'The server is launched through a shell interpreter with an inline command, which widens what runs and how arguments are interpreted.',
    mitigation: 'Invoke the server executable directly with explicit arguments.',
    limitation: 'The inline command is not parsed or executed. Review it manually.',
  },
  MCP008: {
    title: 'Browser debugging endpoint',
    explanation: 'A remote-debugging or inspector endpoint is declared. Anything that can reach it can control the browser or process.',
    mitigation: 'Bind debugging to loopback only, avoid fixed shared ports, and do not expose it to other hosts.',
    limitation: 'Whether the endpoint is reachable depends on host firewall and runtime behavior.',
  },
  MCP009: {
    title: 'Sensitive environment variable reference',
    explanation: 'The configuration passes or references an environment variable whose name suggests a credential.',
    mitigation: 'Confirm the server needs this credential and that it is scoped to least privilege.',
    limitation: 'Reference only: the variable value is never resolved or read.',
  },
  MCP010: {
    title: 'Unknown or ambiguous configuration',
    explanation: 'The server is not a recognized pattern, or the declaration is ambiguous or incomplete. Its runtime permissions are unknown.',
    mitigation: 'Review the server source and clarify the declaration (one transport, explicit command or URL).',
    limitation: 'Unknown does not mean safe. No permissions are inferred from server names.',
  },
});

const KNOWN_PACKAGES = Object.freeze({
  '@modelcontextprotocol/server-filesystem': 'filesystem',
  '@modelcontextprotocol/server-github': 'github',
  '@modelcontextprotocol/server-postgres': 'postgres',
  '@modelcontextprotocol/server-memory': 'memory',
  '@modelcontextprotocol/server-puppeteer': 'browser-automation',
  '@modelcontextprotocol/server-brave-search': 'search',
  '@modelcontextprotocol/server-sequential-thinking': 'reasoning',
  '@playwright/mcp': 'browser-automation',
  'chrome-devtools-mcp': 'browser-automation',
  'mcp-server-fetch': 'fetch',
  'mcp-server-git': 'git',
  'mcp-server-sqlite': 'sqlite',
});

/* ------------------------------------------------------------- sanitizers */

const CTRL = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g;
const SENS_NAME = /(pass(word|wd)?|pwd|secret|token|api[-_]?key|apikey|auth|credential|private[-_]?key|access[-_]?key|session|cookie|bearer|signature|dsn|connection[-_]?string|(^|[_.-])key($|[_.-]))/i;
const SENS_FLAG = /^--?[a-z0-9_-]*(token|key|secret|pass(word|wd)?|pwd|auth|credential)[a-z0-9_-]*$/i;
const NOT_VALUE_FLAG = /(file|path|dir|env|name|url)$/i;
const TOKEN_RES = [
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b[A-Fa-f0-9]{32,}\b/,
  /[A-Za-z0-9_-]{40,}/,
];
const REDACTIONS = [
  [/([A-Za-z0-9_.-]{0,40}(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|apikey|auth\w*|credential\w*|private[-_]?key|access[-_]?key)[A-Za-z0-9_.-]{0,40}["']?\s*[=:]\s*)(?!\$|%|\[REDACTED\])("[^"]*"|'[^']*'|[^\s&;"',]+)/gi, '$1[REDACTED]'],
  [/\b(Bearer|Basic)\s+(?!\$|%|\[REDACTED\])[A-Za-z0-9._~+\/=-]{8,}/gi, '$1 [REDACTED]'],
  ...TOKEN_RES.map((re) => [new RegExp(re.source, 'g'), '[REDACTED]']),
  [/(\b[a-z][a-z0-9+.-]*:\/\/)[^\/\s@]*@/gi, '$1[REDACTED]@'],
  [/([?&][^=&\s#]{0,40}(?:token|key|secret|sig|signature|auth|pass|pwd|session|code|credential)[^=&\s#]{0,40}=)[^&\s#]*/gi, '$1[REDACTED]'],
];

/** Strip control/bidi characters, redact secret-like content, truncate. */
export function sanitizeText(value, max = 200) {
  let t = String(value).replace(CTRL, ' ');
  for (const [re, rep] of REDACTIONS) t = t.replace(re, rep);
  return t.length > max ? t.slice(0, max - 1) + '…' : t;
}

const REF_RE = /\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}/;
const isRef = (v) => REF_RE.test(String(v));
const isPlaceholder = (v) => /^<[^>]*>$/.test(v.trim()) || /^(your[-_ ]|xxx|\.\.\.|changeme|placeholder|todo|example)/i.test(v.trim());
const isSensName = (n) => SENS_NAME.test(n);
const looksTokenLike = (v) => TOKEN_RES.some((re) => re.test(v));
function plausibleSecret(v) {
  const s = String(v).trim();
  return s.length >= 6 && !/^(true|false|yes|no|on|off|null|none|\d+)$/i.test(s) && !isRef(s) && !isPlaceholder(s);
}
function refNames(str) {
  const out = [];
  for (const m of String(str).matchAll(/\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%/g)) out.push(m[1] || m[2] || m[3]);
  return out;
}
const safeName = (s) => sanitizeText(s, 64);

function isLoopbackHost(h) {
  const x = String(h).toLowerCase().replace(/^\[|\]$/g, '');
  return x === 'localhost' || x.endsWith('.localhost') || x === '::1' || /^127(\.\d{1,3}){3}$/.test(x);
}

function parseUrl(raw) {
  const s = String(raw).trim();
  let u;
  try { u = new URL(s); } catch {
    return { ok: false, text: sanitizeText(s.replace(/[?#].*$/, ''), 200), raw: s };
  }
  const params = [];
  let sensitiveQuery = false;
  const queryNames = [];
  for (const [k, v] of u.searchParams) {
    const sens = isSensName(k);
    if (sens && plausibleSecret(v)) { sensitiveQuery = true; queryNames.push(safeName(k)); }
    params.push(`${safeName(k)}=${sens ? '[REDACTED]' : sanitizeText(v, 60)}`);
  }
  const path = u.pathname.replace(/[A-Za-z0-9_-]{32,}/g, '[REDACTED]');
  const hasUserinfo = Boolean(u.username || u.password);
  const userinfoLiteral = hasUserinfo && plausibleSecret(decodeURIComponent(u.password || u.username));
  const text = sanitizeText(`${u.protocol}//${u.host}${path}${params.length ? '?' + params.join('&') : ''}`, 240);
  return { ok: true, text, scheme: u.protocol.replace(':', ''), host: u.hostname, loopback: isLoopbackHost(u.hostname), hasUserinfo, userinfoLiteral, sensitiveQuery, queryNames };
}
export const sanitizeUrl = (raw) => parseUrl(raw).text;

/* ---------------------------------------------------------------- parsing */

const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const nullMap = () => Object.create(null);

function checkSize(text) {
  if (typeof text !== 'string') throw new InspectError('input must be text');
  if (text.length > LIMITS.maxBytes || new TextEncoder().encode(text).length > LIMITS.maxBytes) {
    throw new InspectError(`input exceeds ${LIMITS.maxBytes} bytes`, 'LIMIT');
  }
}

function checkJsonDepth(text) {
  let depth = 0, inStr = false, esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false; continue; }
    if (c === '"') inStr = true;
    else if (c === '{' || c === '[') { if (++depth > LIMITS.maxDepth) throw new InspectError('configuration nesting exceeds limit', 'LIMIT'); }
    else if (c === '}' || c === ']') depth--;
  }
}

export function detectFormat(text, hint) {
  if (hint === 'json' || hint === 'toml') return hint;
  return /^\s*\{/.test(text.replace(/^﻿/, '')) ? 'json' : 'toml';
}

const BENIGN_KEYS = new Set(['startup_timeout_sec', 'tool_timeout_sec', 'startup_timeout_ms', 'timeout', 'enabled_tools', 'disabled_tools', 'description']);

function reqStr(v, where, k) {
  if (typeof v !== 'string') throw new InspectError(`${where}: "${safeName(k)}" must be a string`, 'UNSUPPORTED');
  if (v.length > LIMITS.maxString) throw new InspectError(`${where}: "${safeName(k)}" exceeds length limit`, 'LIMIT');
  return v;
}
const scalar = (v) => ['string', 'number', 'boolean'].includes(typeof v);
function reqList(v, where, k) {
  if (!Array.isArray(v) || !v.every(scalar)) throw new InspectError(`${where}: "${safeName(k)}" must be an array of scalars`, 'UNSUPPORTED');
  if (v.length > LIMITS.maxArgs) throw new InspectError(`${where}: "${safeName(k)}" exceeds item limit`, 'LIMIT');
  return v.map((x) => reqStr(String(x), where, k));
}
function reqMap(v, where, k) {
  if (!isPlain(v)) throw new InspectError(`${where}: "${safeName(k)}" must be a table/object`, 'UNSUPPORTED');
  const entries = Object.entries(v);
  if (entries.length > LIMITS.maxEntries) throw new InspectError(`${where}: "${safeName(k)}" exceeds entry limit`, 'LIMIT');
  const out = nullMap();
  for (const [ek, ev] of entries) {
    if (!scalar(ev)) throw new InspectError(`${where}: "${safeName(k)}" values must be scalars`, 'UNSUPPORTED');
    out[ek] = reqStr(String(ev), where, k);
  }
  return out;
}

function normalizeServer(name, raw, idx) {
  const where = `server #${idx + 1}`;
  if (!isPlain(raw)) throw new InspectError(`${where}: definition must be an object/table`, 'UNSUPPORTED');
  if (name.length > LIMITS.maxString) throw new InspectError(`${where}: name exceeds length limit`, 'LIMIT');
  const s = { idx, name, command: null, args: [], env: nullMap(), url: null, headers: nullMap(), type: null, enabled: true, cwd: null, bearerEnv: null, envVars: [], envHeaders: nullMap(), unknown: [] };
  for (const [k, v] of Object.entries(raw)) {
    switch (k) {
      case 'command': s.command = reqStr(v, where, k); break;
      case 'args': s.args = reqList(v, where, k); break;
      case 'env': s.env = reqMap(v, where, k); break;
      case 'url': s.url = reqStr(v, where, k); break;
      case 'type': case 'transport': s.type = reqStr(v, where, k).toLowerCase(); break;
      case 'headers': case 'http_headers': Object.assign(s.headers, reqMap(v, where, k)); break;
      case 'env_http_headers': s.envHeaders = reqMap(v, where, k); break;
      case 'cwd': s.cwd = reqStr(v, where, k); break;
      case 'bearer_token_env_var': s.bearerEnv = reqStr(v, where, k); break;
      case 'env_vars': s.envVars = reqList(v, where, k); break;
      case 'disabled': case 'enabled':
        if (typeof v !== 'boolean') throw new InspectError(`${where}: "${k}" must be a boolean`, 'UNSUPPORTED');
        if ((k === 'disabled' && v) || (k === 'enabled' && !v)) s.enabled = false;
        break;
      default: if (!BENIGN_KEYS.has(k)) s.unknown.push(k);
    }
  }
  return s;
}

function parseJsonConfig(text) {
  checkJsonDepth(text);
  let data;
  try { data = JSON.parse(text.replace(/^﻿/, '')); } catch { throw new InspectError('malformed JSON', 'MALFORMED'); }
  if (!isPlain(data)) throw new InspectError('top-level JSON value must be an object', 'UNSUPPORTED');
  const root = Object.hasOwn(data, 'mcpServers') ? data.mcpServers : undefined;
  if (!isPlain(root)) throw new InspectError('missing "mcpServers" object (supported: Claude-compatible mcpServers JSON)', 'UNSUPPORTED');
  const entries = Object.entries(root);
  if (entries.length > LIMITS.maxServers) throw new InspectError(`more than ${LIMITS.maxServers} servers`, 'LIMIT');
  return { servers: entries.map(([n, v], i) => normalizeServer(n, v, i)), notes: [] };
}

/* --- TOML subset: [mcp_servers.NAME] (+ .env / .http_headers / .env_http_headers),
       strings, integers, booleans, single-line-or-multiline arrays of scalars,
       single-line inline tables of scalars. Everything else under mcp_servers is rejected. --- */

const TOML_SUBTABLES = new Set(['env', 'http_headers', 'env_http_headers']);
const tomlBad = (m) => new InspectError(`unsupported or malformed TOML: ${m}`, 'UNSUPPORTED');

function stripTomlComment(line) {
  let q = null, esc = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q === '"') { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') q = null; }
    else if (q === "'") { if (c === "'") q = null; }
    else if (c === '"' || c === "'") q = c;
    else if (c === '#') return line.slice(0, i);
  }
  return line;
}
function bracketBalance(s) {
  let q = null, esc = false, d = 0;
  for (const c of s) {
    if (q === '"') { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') q = null; }
    else if (q === "'") { if (c === "'") q = null; }
    else if (c === '"' || c === "'") q = c;
    else if (c === '[') d++;
    else if (c === ']') d--;
  }
  return d;
}
function parseTomlBasic(src) {
  let out = '';
  for (let i = 1; i < src.length; i++) {
    const c = src[i];
    if (c === '"') return [out, src.slice(i + 1)];
    if (c !== '\\') { out += c; continue; }
    const n = src[++i];
    const simple = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
    if (n in simple) out += simple[n];
    else if (n === 'u' || n === 'U') {
      const len = n === 'u' ? 4 : 8, hex = src.slice(i + 1, i + 1 + len);
      if (!new RegExp(`^[0-9A-Fa-f]{${len}}$`).test(hex)) throw tomlBad('invalid escape');
      try { out += String.fromCodePoint(parseInt(hex, 16)); } catch { throw tomlBad('invalid escape'); }
      i += len;
    } else throw tomlBad('invalid escape');
  }
  throw tomlBad('unterminated string');
}
function parseTomlKey(src) {
  src = src.trimStart();
  if (src[0] === '"') return parseTomlBasic(src);
  if (src[0] === "'") { const e = src.indexOf("'", 1); if (e < 0) throw tomlBad('unterminated string'); return [src.slice(1, e), src.slice(e + 1)]; }
  const m = /^[A-Za-z0-9_-]+/.exec(src);
  if (!m) throw tomlBad('invalid key');
  return [m[0], src.slice(m[0].length)];
}
function parseTomlValue(src, nested = false) {
  src = src.trimStart();
  const c = src[0];
  if (c === '"') return parseTomlBasic(src);
  if (c === "'") { const e = src.indexOf("'", 1); if (e < 0) throw tomlBad('unterminated string'); return [src.slice(1, e), src.slice(e + 1)]; }
  if (c === '[' || c === '{') {
    if (nested) throw tomlBad('nested arrays/tables');
    const close = c === '[' ? ']' : '}';
    const out = c === '[' ? [] : nullMap();
    let rest = src.slice(1).trimStart();
    while (rest[0] !== close) {
      if (c === '[') { const [v, r] = parseTomlValue(rest, true); out.push(v); rest = r; }
      else {
        const [k, r1] = parseTomlKey(rest);
        const r2 = r1.trimStart();
        if (r2[0] !== '=') throw tomlBad('dotted or invalid inline key');
        const [v, r] = parseTomlValue(r2.slice(1), true);
        if (Object.hasOwn(out, k)) throw tomlBad('duplicate key');
        out[k] = v; rest = r;
      }
      rest = rest.trimStart();
      if (rest[0] === ',') rest = rest.slice(1).trimStart();
      else if (rest[0] !== close) throw tomlBad('expected , or closing bracket');
    }
    return [out, rest.slice(1)];
  }
  const m = /^[^\s,\]}]+/.exec(src);
  if (!m) throw tomlBad('missing value');
  const t = m[0];
  if (t === 'true') return [true, src.slice(t.length)];
  if (t === 'false') return [false, src.slice(t.length)];
  if (/^[+-]?\d+(_\d+)*$/.test(t)) return [Number(t.replace(/_/g, '')), src.slice(t.length)];
  throw tomlBad('unsupported value type');
}

function parseTomlConfig(text) {
  if (/"""|'''/.test(text)) throw tomlBad('multi-line strings');
  const lines = text.replace(/^﻿/, '').split(/\r\n|\n|\r/);
  const servers = new Map();
  const subSeen = new Set();
  let cur = null, ignored = 0;
  for (let i = 0; i < lines.length; i++) {
    let line = stripTomlComment(lines[i]).trim();
    if (!line) continue;
    if (/^[^=\[]*=\s*\[/.test(line)) {
      let guard = 0;
      while (bracketBalance(line) > 0) {
        if (++i >= lines.length || ++guard > LIMITS.maxEntries * 4) throw tomlBad('unterminated array');
        line += ' ' + stripTomlComment(lines[i]).trim();
      }
    }
    if (line.startsWith('[[')) {
      if (/^\[\[\s*"?mcp_servers/.test(line)) throw tomlBad('arrays of tables under mcp_servers');
      cur = { skip: true }; ignored++; continue;
    }
    if (line[0] === '[') {
      if (line[line.length - 1] !== ']') throw tomlBad('invalid table header');
      let rest = line.slice(1, -1), parts = [];
      for (;;) {
        const [k, r] = parseTomlKey(rest);
        parts.push(k); rest = r.trimStart();
        if (!rest) break;
        if (rest[0] !== '.') throw tomlBad('invalid table header');
        rest = rest.slice(1);
      }
      if (parts[0] !== 'mcp_servers') { cur = { skip: true }; ignored++; continue; }
      if (parts.length === 1) throw tomlBad('bare [mcp_servers] table');
      const name = parts[1];
      if (parts.length === 2) {
        if (servers.has(name)) throw tomlBad('duplicate server');
        if (servers.size >= LIMITS.maxServers) throw new InspectError(`more than ${LIMITS.maxServers} servers`, 'LIMIT');
        servers.set(name, nullMap());
        cur = { server: servers.get(name) };
      } else if (parts.length === 3 && TOML_SUBTABLES.has(parts[2])) {
        if (!servers.has(name)) { servers.set(name, nullMap()); }
        const obj = servers.get(name), sk = `${name}\0${parts[2]}`;
        if (subSeen.has(sk) || Object.hasOwn(obj, parts[2])) throw tomlBad('duplicate table');
        subSeen.add(sk);
        obj[parts[2]] = nullMap();
        cur = { server: obj[parts[2]] };
      } else throw tomlBad('unsupported nested table under mcp_servers');
      continue;
    }
    if (/^"?mcp_servers"?\s*[.=]/.test(line)) throw tomlBad('dotted or inline mcp_servers keys');
    if (!cur || cur.skip) continue;
    const [k, r1] = parseTomlKey(line);
    const r2 = r1.trimStart();
    if (r2[0] !== '=') throw tomlBad('dotted or invalid key');
    const [v, r3] = parseTomlValue(r2.slice(1));
    if (r3.trim()) throw tomlBad('trailing content after value');
    if (Object.hasOwn(cur.server, k)) throw tomlBad('duplicate key');
    cur.server[k] = v;
  }
  const out = [];
  let idx = 0;
  for (const [name, raw] of servers) out.push(normalizeServer(name, raw, idx++));
  return { servers: out, notes: ignored ? [`${ignored} non-MCP TOML section(s) ignored`] : [] };
}

/* --------------------------------------------------------------- analysis */

const baseName = (c) => String(c).split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|cmd|bat)$/, '');

function classifyVersion(v) {
  if (v == null || v === '') return 'none';
  if (v === 'latest') return 'latest';
  if (/^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]*)?$/.test(v)) return 'exact';
  if (/^[\^~*><=x]|\s|\|\||^v?\d+(\.\d+)?(\.[x*])?$/.test(v)) return 'range';
  return 'tag';
}
function parsePackage(mode, spec) {
  if (/^(git\+|github:|https?:|file:)|\.(tgz|whl)$|:\/\//.test(spec)) return { name: spec, version: null, pin: 'external' };
  if (mode === 'docker') {
    if (spec.includes('@sha256:')) return { name: spec.split('@')[0], version: 'digest', pin: 'exact' };
    const slash = spec.lastIndexOf('/'), colon = spec.indexOf(':', slash + 1);
    if (colon < 0) return { name: spec, version: null, pin: 'none' };
    const tag = spec.slice(colon + 1);
    return { name: spec.slice(0, colon), version: tag, pin: tag === 'latest' ? 'latest' : /^v?\d+(\.\d+)+/.test(tag) ? 'exact' : 'tag' };
  }
  const py = /^(.+?)(==|~=|>=|<=|!=|>|<)(.+)$/.exec(spec);
  if (py) return { name: py[1], version: `${py[2]}${py[3]}`, pin: py[2] === '==' ? 'exact' : 'range' };
  const at = spec.lastIndexOf('@');
  if (at > 0) { const v = spec.slice(at + 1); return { name: spec.slice(0, at), version: v, pin: classifyVersion(v) }; }
  return { name: spec, version: null, pin: 'none' };
}

const PY_VALUE_FLAGS = new Set(['--from', '--with', '--python', '-p', '--index', '--index-url', '--extra-index-url', '--with-requirements', '--directory']);
const DOCKER_VALUE_FLAGS = new Set(['-e', '-v', '-p', '-w', '-u', '-l', '--name', '--env', '--volume', '--mount', '--network', '--entrypoint', '--env-file', '--user', '--workdir', '--label', '--platform', '--publish']);

function detectLauncher(command, args) {
  const base = baseName(command);
  let mode, runner, off = 0;
  if (['npx', 'bunx', 'pnpx'].includes(base)) { mode = 'npm'; runner = base; }
  else if (['pnpm', 'yarn'].includes(base) && args[0] === 'dlx') { mode = 'npm'; runner = `${base} dlx`; off = 1; }
  else if (base === 'npm' && args[0] === 'exec') { mode = 'npm'; runner = 'npm exec'; off = 1; }
  else if (base === 'bun' && args[0] === 'x') { mode = 'npm'; runner = 'bun x'; off = 1; }
  else if (base === 'uvx') { mode = 'py'; runner = 'uvx'; }
  else if (base === 'pipx' && args[0] === 'run') { mode = 'py'; runner = 'pipx run'; off = 1; }
  else if (base === 'uv' && args[0] === 'tool' && args[1] === 'run') { mode = 'py'; runner = 'uv tool run'; off = 2; }
  else if (base === 'docker' && args[0] === 'run') { mode = 'docker'; runner = 'docker run'; off = 1; }
  else return null;
  let pkg = null, firstPos = -1, autoConfirm = false, noInstall = false;
  for (let i = off; i < args.length; i++) {
    const a = args[i];
    if (a === '--') continue;
    if (a === '-y' || a === '--yes') { autoConfirm = true; continue; }
    if (a === '--no-install' || a === '--no') { noInstall = true; continue; }
    if (mode === 'npm' && (a === '-p' || a === '--package')) { pkg = args[++i] ?? null; continue; }
    if (mode === 'npm' && a.startsWith('--package=')) { pkg = a.slice(10); continue; }
    if (mode === 'py' && a === '--from') { pkg = args[++i] ?? null; continue; }
    if (mode === 'py' && a.startsWith('--from=')) { pkg = a.slice(7); continue; }
    if (mode === 'py' && PY_VALUE_FLAGS.has(a)) { i++; continue; }
    if (mode === 'docker' && DOCKER_VALUE_FLAGS.has(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    firstPos = i; break;
  }
  if (firstPos < 0 && pkg == null) return { runner, mode, pkg: null, firstPos, autoConfirm, noInstall };
  const spec = pkg ?? args[firstPos];
  return { runner, mode, pkg: parsePackage(mode, spec), firstPos, autoConfirm, noInstall };
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'fish', 'ksh', 'csh', 'tcsh', 'cmd', 'powershell', 'pwsh']);
const SENSITIVE_PATHS = [
  [/(^|[\\/~])\.ssh([\\/]|$)|id_(rsa|ed25519|ecdsa|dsa)\b/i, 'SSH keys'],
  [/\.aws([\\/]|$)/i, 'AWS credentials'],
  [/\.gnupg([\\/]|$)/i, 'GPG keyring'],
  [/\.kube([\\/]|$)/i, 'Kubernetes config'],
  [/\.config[\\/]gcloud|\.azure([\\/]|$)/i, 'cloud CLI credentials'],
  [/\.docker[\\/]config|\.netrc|\.npmrc|\.pypirc|\.git-credentials/i, 'tool credential file'],
  [/Library[\\/]Keychains|\bKeychains?\b/, 'OS keychain'],
  [/\/etc\/(shadow|passwd|sudoers)/, 'system account file'],
  [/(Chrome|Chromium|Firefox|Brave|Edge)[\\/].*(Default|Profiles?|User Data)|Login Data/i, 'browser profile'],
  [/(^|[\\/])\.env(\.[\w-]+)?$/i, '.env file'],
];

function broadPath(p) {
  const t = p.trim().replace(/^["']|["']$/g, '');
  const norm = t.length > 1 ? t.replace(/[\\/]+$/, '') : t;
  if (t === '/' || /^[A-Za-z]:[\\/]*$/.test(t) || /^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%)$/i.test(norm) || norm === '*') return ['high', 'filesystem root or home directory'];
  if (/^(\/(Users|home|etc|var|usr|opt|Volumes|mnt|root|private)|[A-Za-z]:[\\/]Users|[A-Za-z]:[\\/]Windows)$/i.test(norm)) return ['medium', 'system or all-users parent directory'];
  if (/(^|[\\/])\.\.([\\/]|$)/.test(t)) return ['medium', 'parent-directory traversal'];
  if (t === '.') return ['low', 'relative path depends on launch directory'];
  return null;
}

function analyzeServer(s, id) {
  const findings = [];
  const add = (ruleId, severity, evidence, confidence = 'medium', extra = '') => {
    const r = RULES[ruleId];
    findings.push({
      ruleId, title: r.title, severity, server: id, enabled: s.enabled,
      evidence: sanitizeText(evidence, 240), explanation: r.explanation + (extra ? ' ' + extra : ''),
      mitigation: r.mitigation, confidence, limitation: r.limitation,
    });
  };
  const args = s.args;
  const url = s.url != null ? parseUrl(s.url) : null;
  const launcher = s.command != null ? detectLauncher(s.command, args) : null;
  const cmdBase = s.command != null ? baseName(s.command) : null;

  // transport
  const declared = s.type;
  const remoteTypes = ['http', 'sse', 'streamable-http', 'streamable_http', 'streamablehttp'];
  let transport;
  if (s.command != null && s.url != null) transport = 'ambiguous';
  else if (s.command != null) transport = 'stdio';
  else if (s.url != null) transport = declared && remoteTypes.includes(declared) ? declared : 'http';
  else transport = 'unknown';

  // MCP010 ambiguity
  if (transport === 'ambiguous') add('MCP010', 'low', 'both "command" and "url" declared', 'high');
  if (transport === 'unknown') add('MCP010', 'low', 'neither "command" nor "url" declared', 'high');
  if (declared && ![...remoteTypes, 'stdio'].includes(declared)) add('MCP010', 'low', `unrecognized transport type "${declared}"`, 'high');
  else if (declared === 'stdio' && s.url != null && s.command == null) add('MCP010', 'low', 'type "stdio" declared with url only', 'high');
  else if (declared && remoteTypes.includes(declared) && s.command != null && s.url == null) add('MCP010', 'low', `type "${declared}" declared with command only`, 'high');
  if (url && !url.ok) add('MCP010', 'low', `unparseable url: ${url.text}`, 'high');
  else if (url && !['http', 'https', 'ws', 'wss'].includes(url.scheme)) add('MCP010', 'low', `unsupported url scheme "${url.scheme}"`, 'high');
  if (s.unknown.length) add('MCP010', 'informational', `unrecognized field(s): ${s.unknown.slice(0, 10).map(safeName).join(', ')}`, 'high', 'Fields are not evaluated by this tool.');

  // package / known pattern
  const pkg = launcher?.pkg ?? null;
  const recognizedAs = pkg ? KNOWN_PACKAGES[pkg.name] ?? null : null;
  if (!recognizedAs && transport !== 'ambiguous' && transport !== 'unknown') {
    add('MCP010', 'informational', url ? 'remote server: server-side permissions unknown' : 'unrecognized server executable/package: runtime permissions unknown', 'high');
  }

  // MCP005 / MCP006
  if (launcher && pkg) {
    const sev = { none: 'medium', latest: 'medium', tag: 'medium', range: 'low', external: 'low' }[pkg.pin];
    if (sev) add('MCP005', sev, `${launcher.runner} ${sanitizeText(pkg.name, 80)}${pkg.version ? ' @ ' + sanitizeText(pkg.version, 40) : ' (no version)'} [${pkg.pin}]`, pkg.pin === 'external' ? 'low' : 'high');
  }
  if (launcher && !launcher.noInstall) {
    add('MCP006', pkg && pkg.pin === 'exact' ? 'low' : 'medium', launcher.runner, 'medium', launcher.autoConfirm ? 'Auto-confirm (-y/--yes) skips the install prompt.' : '');
  }

  // MCP007 shell wrapper
  if (s.command != null && SHELLS.has(cmdBase)) {
    const i = args.findIndex((a) => /^(-[a-z]*c|\/c|\/k|-command|-c)$/i.test(a));
    if (i >= 0) {
      const inner = args.slice(i + 1).join(' ');
      const risky = /(curl|wget|iwr|Invoke-WebRequest)[^|]*\|\s*(ba|z)?sh|\beval\b|base64\s+-d|\$\(.*(curl|wget)/i.test(inner);
      add('MCP007', risky ? 'high' : 'medium', `${cmdBase} ${args[i]} "${sanitizeText(inner, 100)}"`, 'high', risky ? 'The inline command downloads or evaluates code.' : '');
    }
  }

  // MCP001 broad filesystem
  if (launcher && pkg && recognizedAs === 'filesystem' && launcher.firstPos >= 0) {
    const dirs = args.slice(launcher.firstPos + 1).filter((a) => !a.startsWith('-'));
    for (const d of dirs) {
      const b = broadPath(d);
      if (b) add('MCP001', b[0], `directory argument "${sanitizeText(d, 80)}" (${b[1]})`, 'high');
    }
    if (!dirs.length) add('MCP001', 'low', 'no directory arguments declared', 'low', 'Allowed directories may be provided at runtime.');
  }

  // MCP002 sensitive paths
  const pathSources = args.map((a, i) => [a, `arg #${i + 1}`]);
  if (s.cwd) pathSources.push([s.cwd, 'cwd']);
  const seen002 = new Set();
  for (const [v, where] of pathSources) {
    if (v.length > 1024) continue;
    for (const [re, label] of SENSITIVE_PATHS) {
      if (re.test(v)) {
        const key = `${where}|${label}`;
        if (!seen002.has(key)) { seen002.add(key); add('MCP002', 'medium', `${where} references ${label}: "${sanitizeText(v, 80)}"`, 'medium'); }
      }
    }
  }

  // MCP003 plaintext credentials (evidence names locations only, never values)
  const cred = (where) => add('MCP003', 'high', where, 'medium');
  for (const [k, v] of Object.entries(s.env)) {
    if (isRef(v) || isPlaceholder(v)) continue;
    if (looksTokenLike(v) || (isSensName(k) && plausibleSecret(v))) cred(`env ${safeName(k)}`);
  }
  for (const [k, v] of Object.entries(s.headers)) {
    if (isRef(v) || isPlaceholder(v)) continue;
    if (looksTokenLike(v) || /^(Bearer|Basic)\s+\S{6,}/i.test(v) || (isSensName(k) && plausibleSecret(v))) cred(`header ${safeName(k)}`);
  }
  args.forEach((a, i) => {
    const n = i + 1;
    const eq = a.indexOf('=');
    const flag = a.startsWith('-') ? (eq > 0 ? a.slice(0, eq) : a) : null;
    if (flag && SENS_FLAG.test(flag) && !NOT_VALUE_FLAG.test(flag)) {
      const val = eq > 0 ? a.slice(eq + 1) : args[i + 1];
      if (val != null && !val.startsWith('-') && plausibleSecret(val)) return cred(`arg #${n} (${safeName(flag)})`);
    }
    if (/:\/\/[^\/\s:@]+:[^\/\s@]+@/.test(a)) {
      const pw = a.replace(/^[^:]*:\/\/[^:@\/]+:/, '').split('@')[0];
      if (plausibleSecret(pw)) return cred(`arg #${n} (URL userinfo)`);
    }
    if (!a.startsWith('-') && looksTokenLike(a) && !/[\\/]/.test(a)) cred(`arg #${n}`);
    else if (flag && eq > 0 && looksTokenLike(a.slice(eq + 1))) cred(`arg #${n} (${safeName(flag)})`);
  });
  if (url?.ok) {
    if (url.userinfoLiteral) cred('url userinfo');
    for (const q of url.queryNames) cred(`url query parameter ${q}`);
  }
  args.forEach((a, i) => {
    if (/^https?:\/\//i.test(a)) { const u = parseUrl(a); if (u.ok && u.sensitiveQuery) u.queryNames.forEach((q) => cred(`arg #${i + 1} URL query parameter ${q}`)); }
  });

  // MCP004 cleartext non-loopback
  const hasCred = findings.some((f) => f.ruleId === 'MCP003') || Object.keys(s.headers).some((k) => isSensName(k)) || Boolean(s.bearerEnv);
  const clear = [];
  if (url?.ok && ['http', 'ws'].includes(url.scheme) && !url.loopback) clear.push(['url', url]);
  args.forEach((a, i) => {
    if (/^(http|ws):\/\//i.test(a)) { const u = parseUrl(a); if (u.ok && !u.loopback) clear.push([`arg #${i + 1}`, u]); }
  });
  for (const [where, u] of clear) add('MCP004', hasCred ? 'high' : 'medium', `${where}: ${u.text}`, 'high', hasCred ? 'Credentials appear to be sent over this connection.' : '');

  // MCP008 browser debugging
  const dbgSources = args.map((a, i) => [a, `arg #${i + 1}`]);
  if (url?.ok) dbgSources.push([s.url, 'url']);
  for (const [a, where] of dbgSources) {
    if (a.length > 1024) continue;
    const isFlag = /^--remote-debugging-(port|address|pipe)\b|^--inspect(-brk|-port)?(=|$)|^--(browser-?url|cdp-endpoint|ws-?endpoint)\b/i.test(a);
    const isPort = /:9222\b/.test(a);
    if (!isFlag && !isPort) continue;
    let exposed = false;
    const addr = /(?:--remote-debugging-address=|--inspect(?:-brk)?=)([^:\s]+)/i.exec(a);
    if (addr && !isLoopbackHost(addr[1]) && addr[1] !== '9229') exposed = true;
    const u = /[a-z]+:\/\/[^\s]+/i.exec(a);
    if (u) { const pu = parseUrl(u[0]); if (pu.ok && !pu.loopback) exposed = true; }
    add('MCP008', exposed ? 'high' : 'medium', `${where}: ${sanitizeText(a, 100)}`, 'medium', exposed ? 'The endpoint appears to be non-loopback.' : 'The endpoint appears to be loopback-only, but any local process can still reach it.');
  }

  // MCP009 sensitive env references
  const refs = new Set();
  const noteRef = (name, where) => { if (isSensName(name)) refs.add(`${where} references $${name}`); };
  for (const [k, v] of Object.entries(s.env)) refNames(v).forEach((n) => noteRef(n, `env ${safeName(k)}`));
  for (const [k, v] of Object.entries(s.headers)) refNames(v).forEach((n) => noteRef(n, `header ${safeName(k)}`));
  args.forEach((a, i) => refNames(a).forEach((n) => noteRef(n, `arg #${i + 1}`)));
  if (s.url) refNames(s.url).forEach((n) => noteRef(n, 'url'));
  for (const v of s.envVars) if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(v)) noteRef(v, 'env_vars');
  for (const [k, v] of Object.entries(s.envHeaders)) if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(v)) noteRef(v, `env_http_headers ${safeName(k)}`);
  if (s.bearerEnv && /^[A-Za-z_][A-Za-z0-9_]*$/.test(s.bearerEnv)) refs.add(`bearer_token_env_var references $${s.bearerEnv}`);
  for (const e of refs) add('MCP009', 'informational', e, 'high');

  // dedupe
  const uniq = new Map();
  for (const f of findings) uniq.set(`${f.ruleId}|${f.evidence}`, f);

  const inventory = {
    id,
    enabled: s.enabled,
    transport,
    declared: {
      command: s.command != null ? sanitizeText(s.command, 160) : null,
      args: args.slice(0, 32).map((a, i) => sanitizeArg(args, i)).concat(args.length > 32 ? [`(+${args.length - 32} more)`] : []),
      url: url ? url.text : null,
      cwd: s.cwd ? sanitizeText(s.cwd, 160) : null,
      envKeys: Object.keys(s.env).map(safeName).sort(),
      headerNames: Object.keys(s.headers).map(safeName).sort(),
      package: pkg ? { name: sanitizeText(pkg.name, 100), version: pkg.version ? sanitizeText(pkg.version, 40) : null, pin: pkg.pin, runner: launcher.runner } : null,
    },
    recognizedAs,
    inferred: [...new Set([...uniq.values()].map((f) => f.ruleId))].sort(),
    unknown: ['actual tool permissions', 'runtime behavior', 'server-side access scope'],
  };
  return { inventory, findings: [...uniq.values()] };
}

function sanitizeArg(args, i) {
  const a = args[i];
  const prev = args[i - 1];
  if (prev && prev.startsWith('-') && !prev.includes('=') && SENS_FLAG.test(prev) && !NOT_VALUE_FLAG.test(prev) && plausibleSecret(a)) return '[REDACTED]';
  return sanitizeText(a, 160);
}

/* ------------------------------------------------------------- public API */

/** Parse and analyze configuration text. Returns a fully sanitized, deterministic report. */
export function inspect(text, opts = {}) {
  checkSize(text);
  const format = detectFormat(text, opts.format);
  const { servers, notes } = format === 'json' ? parseJsonConfig(text) : parseTomlConfig(text);
  const used = new Set();
  const inventory = [], findings = [];
  for (const s of servers) {
    let id = safeName(s.name) || '(unnamed)';
    if (used.has(id)) { let n = 2; while (used.has(`${id}#${n}`)) n++; id = `${id}#${n}`; }
    used.add(id);
    const r = analyzeServer(s, id);
    inventory.push(r.inventory);
    findings.push(...r.findings);
  }
  findings.sort((a, b) => RANK[b.severity] - RANK[a.severity] || inventory.findIndex((x) => x.id === a.server) - inventory.findIndex((x) => x.id === b.server) || a.ruleId.localeCompare(b.ruleId) || a.evidence.localeCompare(b.evidence));
  const sev = Object.fromEntries(SEVERITIES.map((x) => [x, 0]));
  let disabledFindings = 0, highest = null;
  for (const f of findings) {
    if (!f.enabled) { disabledFindings++; continue; }
    sev[f.severity]++;
    if (highest === null || RANK[f.severity] > RANK[highest]) highest = f.severity;
  }
  const enabledCount = inventory.filter((x) => x.enabled).length;
  return {
    tool: TOOL, version: VERSION, format,
    summary: { servers: { total: inventory.length, enabled: enabledCount, disabled: inventory.length - enabledCount }, findings: sev, disabledFindings, highest },
    servers: inventory, findings, notes, limitations: [...LIMITATIONS],
  };
}

/** True when any finding on an enabled server meets or exceeds the severity threshold. */
export function exceeds(report, threshold) {
  return report.findings.some((f) => f.enabled && RANK[f.severity] >= RANK[threshold]);
}

const findingKey = (f) => `${f.ruleId}|${f.server}|${f.evidence}`;
const brief = (f) => ({ ruleId: f.ruleId, severity: f.severity, server: f.server, evidence: f.evidence });

/** Compare two reports (already sanitized). No raw configuration is touched. */
export function compare(before, after) {
  const b = new Map(before.servers.map((s) => [s.id, s]));
  const a = new Map(after.servers.map((s) => [s.id, s]));
  const added = [...a.values()].filter((s) => !b.has(s.id)).map((s) => ({ id: s.id, enabled: s.enabled, transport: s.transport, endpoint: s.declared.url ?? s.declared.command }));
  const removed = [...b.values()].filter((s) => !a.has(s.id)).map((s) => ({ id: s.id, enabled: s.enabled, transport: s.transport, endpoint: s.declared.url ?? s.declared.command }));
  const changed = [];
  const fields = [
    ['enabled', (s) => String(s.enabled)], ['transport', (s) => s.transport],
    ['command', (s) => s.declared.command], ['args', (s) => s.declared.args.join(' ')],
    ['url', (s) => s.declared.url], ['cwd', (s) => s.declared.cwd],
    ['package', (s) => (s.declared.package ? `${s.declared.package.name}@${s.declared.package.version ?? 'unversioned'}` : null)],
  ];
  for (const [id, sa] of a) {
    const sb = b.get(id);
    if (!sb) continue;
    const changes = [];
    for (const [name, get] of fields) { const x = get(sb), y = get(sa); if (x !== y) changes.push({ field: name, before: x, after: y }); }
    for (const [name, key] of [['envKeys', 'envKeys'], ['headerNames', 'headerNames']]) {
      const addedK = sa.declared[key].filter((k) => !sb.declared[key].includes(k));
      const removedK = sb.declared[key].filter((k) => !sa.declared[key].includes(k));
      if (addedK.length || removedK.length) changes.push({ field: name, added: addedK, removed: removedK });
    }
    if (changes.length) changed.push({ id, changes });
  }
  const active = (r) => new Map(r.findings.filter((f) => f.enabled).map((f) => [findingKey(f), f]));
  const fb = active(before), fa = active(after);
  const introduced = [...fa].filter(([k]) => !fb.has(k)).map(([, f]) => brief(f));
  const resolved = [...fb].filter(([k]) => !fa.has(k)).map(([, f]) => brief(f));
  const introducedBySeverity = Object.fromEntries(SEVERITIES.map((x) => [x, introduced.filter((f) => f.severity === x).length]));
  return {
    tool: TOOL, version: VERSION, kind: 'comparison',
    summary: { added: added.length, removed: removed.length, changed: changed.length, introduced: introduced.length, resolved: resolved.length, introducedBySeverity },
    added, removed, changed, introduced, resolved,
    limitations: [...LIMITATIONS],
  };
}

export function comparisonExceeds(cmp, threshold) {
  return cmp.introduced.some((f) => RANK[f.severity] >= RANK[threshold]);
}
