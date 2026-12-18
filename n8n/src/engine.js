// n8n security review — analysis engine for the n8n-hosted workflow.
//
// A line-for-line port of the Python package (n8naudit/): same controls, same rules, same
// scoring, same guarantees. tests/test_n8n_parity.py runs this file and the Python analyzer on
// identical input and requires identical results, so a change here must be made there too.
//
// Python semantics kept on purpose where JavaScript differs: truthiness of empty lists and
// objects (truthy), str() of None/True, round() (half to even), naive timestamps (UTC).

const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
const NO_ENV = 'no platform configuration source was provided (Azure, az export or env file)';
const notInApi = (what) => `${what} not exposed by the public API`;

// --------------------------------------------------------------------------- python semantics
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const truthy = (v) => (Array.isArray(v) ? v.length > 0 : isObj(v) ? Object.keys(v).length > 0 : !!v);
const or = (v, d) => (truthy(v) ? v : d);
const get = (o, k, d = null) => (isObj(o) && o[k] !== undefined ? o[k] : d);
const pyStr = (v) => (v === null || v === undefined ? 'None' : v === true ? 'True' : v === false ? 'False' : String(v));
const cmp = (a, b) => { // python tuple ordering
  if (Array.isArray(a)) { for (let i = 0; i < a.length; i++) { const c = cmp(a[i], b[i]); if (c) return c; } return 0; }
  if (typeof a === 'boolean') { a = +a; b = +b; }
  return a < b ? -1 : a > b ? 1 : 0;
};
const sortBy = (arr, key) => [...arr].sort((x, y) => cmp(key(x), key(y)));
const maxBy = (arr, key) => arr.reduce((m, x) => (m === undefined || cmp(key(x), key(m)) > 0 ? x : m), undefined);

function pyFixed(x, n) { // f"{x:.nf}": correctly rounded from the exact binary value, ties to even
  if (Object.is(x, -0)) return '-' + (0).toFixed(n);
  const exact = Math.abs(x).toFixed(100), dot = exact.indexOf('.');
  if (/^50*$/.test(exact.slice(dot + 1 + n))) { // an exact tie: toFixed would round it away from zero
    const kept = exact.slice(0, n ? dot + 1 + n : dot);
    const up = +kept[kept.length - 1] % 2 === 1;
    const mag = up ? (Number(kept) + 10 ** -n).toFixed(n) : kept;
    return (x < 0 ? '-' : '') + mag;
  }
  return x.toFixed(n);
}
const pyRound = (x, n = 0) => Number(pyFixed(x, n));

function parseTs(v) {
  if (!v) return null;
  let s = String(v);
  if (s.includes('T') && !/(Z|[+-]\d\d:?\d\d)$/i.test(s)) s += 'Z'; // naive means UTC, as in the Python
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : t;
}
const daysSince = (v) => { const t = parseTs(v); return t === null ? null : Math.floor((Date.now() - t) / 86400000); };
const nowIso = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
function pyIsoUtc(ms) { // datetime.isoformat() of an aware UTC datetime
  const d = new Date(ms), f = d.getUTCMilliseconds();
  return d.toISOString().slice(0, 19) + (f ? '.' + String(f * 1000).padStart(6, '0') : '') + '+00:00';
}
const reEscape = (s) => s.replace(/[.*+?^${}()|[\]\\\/-]/g, '\\$&');

// --------------------------------------------------------------------------- patterns (patterns.py)
// Full extent, not just a prefix: the redactor replaces whatever these match.
const SECRET_PATTERNS = [
  ['-{5}BEGIN [A-Z ]*PRIVATE KEY(?:-{5}[\\s\\S]*?-{5}END [A-Z ]*PRIVATE KEY-{5})?', 'private_key'],
  ['\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]*', 'jwt'],
  ['\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b', 'aws_access_key'],
  ['\\bgh[pousr]_[A-Za-z0-9]{30,}\\b', 'github_token'],
  ['\\bxox[baprs]-[A-Za-z0-9-]{15,}\\b', 'slack_token'],
  ['\\bsk-[A-Za-z0-9_-]{25,}\\b', 'openai_key'],
  ['\\bglpat-[A-Za-z0-9_-]{15,}\\b', 'gitlab_token'],
  ['\\bAIza[0-9A-Za-z_-]{30,}\\b', 'google_api_key'],
];
const SECRET_NAME = /(api[_-]?key|apikey|password|passwd|secret|token|bearer|authorization|client[_-]?secret|private[_-]?key)/i;
const PLACEHOLDER = /^(\s*|<[^>]*>|\{\{.*\}\}|=.*|x{3,}|\*{3,}|changeme|placeholder|your[_-].*|todo|n\/a|null|undefined)\n?$/is;
const ID_ = '(?:user(?:name)?|login|account|acct|uid|client[_ -]?id)';
const SEC_ = '(?:pass(?:word|wd)?|pwd|secret|api[_ -]?key|token|client[_ -]?secret)';
const CRED_DOC = [new RegExp(ID_ + '\\s*[:=]\\s*\\S+[\\s\\S]{0,120}?' + SEC_ + '\\s*[:=]\\s*\\S+', 'i'),
                  new RegExp(SEC_ + '\\s*[:=]\\s*\\S+[\\s\\S]{0,120}?' + ID_ + '\\s*[:=]\\s*\\S+', 'i')];
const INPUT_REF = /\$json|\$input\b|\$\(\s*['"]|\$node\s*\[|\$binary|\$execution\.|\$prevNode/;
const EXPR = /\{\{[\s\S]*\}\}/;

function scanSecret(value, keyName = null) {
  const s = value === null || value === undefined ? '' : pyStr(value);
  if (!s || PLACEHOLDER.test(s)) return null;
  for (const [src, kind] of SECRET_PATTERNS) if (new RegExp(src).test(s)) return kind;
  if (keyName !== null && keyName !== undefined && SECRET_NAME.test(pyStr(keyName)) && s.length >= 16 && !s.startsWith('='))
    return 'secret_named_literal';
  return null;
}
const credentialDocumentation = (text) => CRED_DOC.some((rx) => rx.test(text || ''));
function walk(obj, path = [], out = []) { // [dotted path, string value, last key] for every string leaf
  if (obj === null || obj === undefined) return out;
  if (typeof obj === 'string') out.push([path.map(pyStr).join('.'), obj, path.length ? path[path.length - 1] : null]);
  else if (Array.isArray(obj)) obj.forEach((v, i) => walk(v, [...path, i], out));
  else if (isObj(obj)) for (const [k, v] of Object.entries(obj)) walk(v, [...path, k], out);
  return out;
}
const isExpr = (s) => typeof s === 'string' && s.startsWith('=') && EXPR.test(s);
const exprOnInput = (s) => isExpr(s) && INPUT_REF.test(s);

// --------------------------------------------------------------------------- redaction (redact.py)
const REDACT_PATTERNS = [...SECRET_PATTERNS, ['\\b[A-Fa-f0-9]{40,}\\b', 'hex_blob'], ['\\b[A-Za-z0-9+/]{48,}={0,2}', 'base64_blob']];
const SECRET_KEY = /(api[_-]?key|apikey|password|passwd|pwd|secret|token|bearer|authorization|client[_-]?secret|private[_-]?key|credential)/i;
const R_PLACEHOLDER = /^(\s*|<[^>]*>|x{3,}|\*{3,}|changeme|placeholder|your[_-].*|todo|n\/a|null|undefined)\n?$/i;
const EMAIL = '\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b';
const PRIVATE_IP = '\\b(?:10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|169\\.254\\.\\d{1,3}\\.\\d{1,3})\\b';
const INTERNAL_TLD = '\\b[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.(?:local|internal|intranet|corp|lan|home|test)\\b(?!\\.[A-Za-z])';

class Redactor {
  constructor(internalDomains = [], redactEmails = true, redactHosts = true) {
    this.tokens = new Map(); this.counts = {};
    this.redactEmails = redactEmails; this.redactHosts = redactHosts;
    this.domainRx = (internalDomains || []).filter((d) => d.trim()).map((d) =>
      new RegExp('\\b[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.?' + reEscape(d.trim()) + '\\b(?!\\.[A-Za-z])', 'gi'));
  }
  tok(kind, value) {
    const k = kind + '\u0000' + value;
    if (!this.tokens.has(k)) {
      this.counts[kind] = (this.counts[kind] || 0) + 1;
      this.tokens.set(k, `[${kind.toUpperCase()}_${this.counts[kind]}]`);
    }
    return this.tokens.get(k);
  }
  text(s, keyName = null) {
    if (typeof s !== 'string' || !s) return s;
    let out = s;
    for (const [src, kind] of REDACT_PATTERNS) out = out.replace(new RegExp(src, 'g'), (m) => this.tok(kind, m));
    if (this.redactEmails) out = out.replace(new RegExp(EMAIL, 'g'), (m) => this.tok('email', m));
    if (this.redactHosts) {
      for (const rx of this.domainRx) out = out.replace(rx, (m) => this.tok('internal_host', m));
      out = out.replace(new RegExp(INTERNAL_TLD, 'gi'), (m) => this.tok('internal_host', m));
      out = out.replace(new RegExp(PRIVATE_IP, 'g'), (m) => this.tok('internal_host', m));
    }
    if (keyName !== null && keyName !== undefined && SECRET_KEY.test(pyStr(keyName)) && out.length >= 12
        && !R_PLACEHOLDER.test(out) && !out.startsWith('=') && !out.includes('{{')) out = this.tok('secret_value', out);
    return out;
  }
  tree(node, keyHint = null) {
    if (node === null || node === undefined) return null;
    if (typeof node === 'string') return this.text(node, keyHint);
    if (Array.isArray(node)) return node.map((v) => this.tree(v, keyHint));
    if (isObj(node)) {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        // n8n stores name/value pairs; carry the sibling name so {name: Authorization, value: ...} is secret-named
        out[k] = this.tree(v, k === 'value' && typeof node.name === 'string' ? node.name : k);
      }
      return out;
    }
    return node;
  }
  verifyClean(payload) { // re-scan after redaction; anything left is a redactor bug and the caller must stop
    const blob = JSON.stringify(payload);
    return SECRET_PATTERNS.filter(([src]) => new RegExp(src).test(blob))
      .map(([src, kind]) => ({kind, count: (blob.match(new RegExp(src, 'g')) || []).length}));
  }
}

// --------------------------------------------------------------------------- collectors (collectors/*.py)
const SEMVER = /(?<![\d.])(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?\b/;
const FLOATING_TAGS = /^(latest|stable|next|beta|dev|main|master|nightly)$/i;
const ERROR_STATES = new Set(['error', 'crashed', 'failed']);
const PERSONAL_PROJECT = /<([^<>\s]+@[^<>\s]+)>\s*$/;
const LICENCE_HINT = /licen[cs]e|feature.*not.*(enabled|available)|upgrade/i;
const SECRETISH = /(KEY|PASSWORD|PASSWD|SECRET|TOKEN|JWT|CREDENTIAL|CONNECTION_STRING)/i;
const DRIFT_SENSITIVE = ['N8N_ENCRYPTION_KEY', 'N8N_BLOCK_ENV_ACCESS_IN_NODE', 'N8N_RUNNERS_ENABLED', 'N8N_RUNNERS_MODE',
  'N8N_BLOCK_FILE_ACCESS_TO_N8N_FILES', 'N8N_RESTRICT_FILE_ACCESS_TO', 'NODE_FUNCTION_ALLOW_EXTERNAL',
  'NODE_FUNCTION_ALLOW_BUILTIN', 'NODES_EXCLUDE', 'DB_TYPE', 'DB_POSTGRESDB_SSL_ENABLED', 'DB_POSTGRESDB_SSL_REJECT_UNAUTHORIZED'];
const SEV_WORD = {CRITICAL: 9.5, HIGH: 8.0, MODERATE: 5.5, MEDIUM: 5.5, LOW: 2.5};

const semver = (v) => { if (v === null || v === undefined) return null; const m = SEMVER.exec(pyStr(v)); return m ? m[0] : null; };
const vkey = (v) => String(v).replace(/^v+/, '').split('-')[0].split('.').slice(0, 3).map((x) => (/^\d+$/.test(x) ? +x : 0));
const cvssBand = (s) => (s === null ? 'unknown' : s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : 'low');

/** One API listing from the pages an HTTP Request node returned (full response, never error).
 *  Same shape as N8nApi.list: {ok, rows, pages, status, error, truncated}. */
function listResult(pages, maxPages = 50, stop = null) {
  pages = pages || [];
  const failed = pages.find((p) => p.error !== undefined || (p.statusCode || 0) >= 400);
  if (failed) {
    const err = failed.error !== undefined ? failed.error : failed.body;
    const status = failed.statusCode || get(failed.error, 'httpCode', null) || get(failed.error, 'status', null);
    return {ok: false, rows: [], pages: 0, status: status ? Number(status) : null,
            error: (typeof err === 'string' ? err : JSON.stringify(err)).slice(0, 300), truncated: false};
  }
  const rows = [];
  for (const p of pages) { const b = p.body; rows.push(...(Array.isArray(b) ? b : get(b, 'data', []) || [])); }
  const last = pages.length ? pages[pages.length - 1].body : null;
  const lastData = get(last, 'data', []) || [];
  const truncated = !!get(last, 'nextCursor') && pages.length >= maxPages && !(stop && stop(lastData));
  return {ok: true, rows, pages: pages.length, status: 200, error: null, truncated};
}

function collectInventory(L, baseUrl, windowDays = 7, abandonDays = 90) {
  const U = L.users, W = L.workflows, P = L.projects, C = L.credentials, V = L.variables, K = L.packages, E = L.executions;
  if (!U.ok) throw new Error(`n8n: cannot list users (${pyStr(U.status)}: ${U.error}). The API key must belong to the instance owner or an admin, and hold user:list.`);
  if (!W.ok) throw new Error(`n8n: cannot list workflows (${pyStr(W.status)}: ${W.error}).`);

  let edition = 'unknown', editionSource = 'no licensed-only endpoint answered conclusively';
  const refusals = [P, V].filter((r) => !r.ok && [401, 403].includes(r.status) && LICENCE_HINT.test(r.error || ''));
  if (P.ok || V.ok) [edition, editionSource] = ['enterprise', 'licensed endpoints (projects/variables) answered'];
  else if (refusals.length) [edition, editionSource] = ['community', 'licensed endpoints refused with a licence error'];

  const users = U.rows.map((u) => ({
    id: pyStr(get(u, 'id')), email: get(u, 'email'),
    role: or(get(u, 'role'), get(or(get(u, 'globalRole'), {}), 'name')),
    disabled: get(u, 'disabled') === true,
    mfa_enabled: typeof get(u, 'mfaEnabled') === 'boolean' ? u.mfaEnabled : null,
    is_pending: get(u, 'isPending') === true, created_at: get(u, 'createdAt'),
  }));

  // The project listing no longer carries members: a team project lists them on its own endpoint,
  // in L.members by project id (a personal project is named after its owner, see ownerOf).
  const projects = P.rows.map((p) => {
    let members = (or(get(p, 'relations'), or(get(p, 'members'), []))).map((m) =>
      ({user_id: pyStr(or(get(m, 'userId'), get(or(get(m, 'user'), {}), 'id'))), role: get(m, 'role')}));
    const listed = (L.members || {})[pyStr(get(p, 'id'))];
    if (!members.length && listed && listed.ok) members = listed.rows.map((u) => ({user_id: pyStr(get(u, 'id')), role: get(u, 'role')}));
    return {id: pyStr(get(p, 'id')), name: get(p, 'name'), type: get(p, 'type'), members};
  });
  const byProject = Object.fromEntries(projects.map((p) => [p.id, p]));
  const userByEmail = Object.fromEntries(U.rows.filter((u) => get(u, 'email')).map((u) => [pyStr(u.email).toLowerCase(), pyStr(get(u, 'id'))]));
  const ownerOf = (pid, project) => {
    const p = pid ? byProject[pyStr(pid)] : null;
    if (p && p.members.length)
      return (p.members.find((m) => /personalOwner|project:admin/.test(m.role || '')) || p.members[0]).user_id;
    // The project listing no longer carries members. A personal project is named
    // "First Last <email>" (or "<email>"), so its owner is the user with that email.
    const m = project.type === 'personal' ? PERSONAL_PROJECT.exec(project.name || '') : null;
    return m ? userByEmail[m[1].toLowerCase()] ?? null : null;
  };

  const cutoff = Date.now() - windowDays * 86400000;
  const agg = {};
  for (const e of E.rows) {
    const a = agg[pyStr(get(e, 'workflowId'))] ||= {last: null, total: 0, err: 0};
    const t = parseTs(get(e, 'startedAt'));
    if (t !== null) {
      if (a.last === null || t > a.last) a.last = t;
      if (t > cutoff) { a.total += 1; if (ERROR_STATES.has(get(e, 'status'))) a.err += 1; }
    }
  }

  const workflows = W.rows.map((w) => {
    const shared = or(get(w, 'shared'), []);
    const share = shared.find((s) => get(s, 'role') === 'workflow:owner') || shared[0] || {};
    const project = or(get(share, 'project'), {}); // the owning project, as the workflow listing embeds it
    const pid = or(get(share, 'projectId'), get(w, 'projectId'));
    const proj = pid ? byProject[pyStr(pid)] : null;
    const a = agg[pyStr(get(w, 'id'))] || {last: null, total: 0, err: 0};
    return {
      id: pyStr(get(w, 'id')), name: get(w, 'name'), active: get(w, 'active') === true,
      project_id: pid ? pyStr(pid) : null, project_name: proj ? proj.name : get(project, 'name'),
      project_type: proj ? proj.type : get(project, 'type'), owner_user_id: ownerOf(pid, project), version_id: get(w, 'versionId'), created_at: get(w, 'createdAt'),
      updated_at: get(w, 'updatedAt'),
      shared_with: shared.map((s) => ({project_id: pyStr(get(s, 'projectId')), role: get(s, 'role')})),
      nodes: or(get(w, 'nodes'), []), connections: or(get(w, 'connections'), {}),
      settings: or(get(w, 'settings'), {}), pin_data: or(get(w, 'pinData'), {}),
      exec_stats: {
        last_run_at: a.last ? pyIsoUtc(a.last) : null, window_days: windowDays, total_window: a.total,
        error_window: a.err, error_rate_pct: a.total ? pyRound(a.err / a.total * 100, 1) : null,
      },
    };
  });

  const usage = {};
  for (const w of workflows) for (const n of w.nodes) for (const c of Object.values(or(get(n, 'credentials'), {})))
    if (isObj(c) && truthy(c.id)) (usage[pyStr(c.id)] ||= new Set()).add(w.id);
  const wfById = Object.fromEntries(workflows.map((w) => [w.id, w]));
  const credentials = C.rows.map((c) => {
    const used = [...(usage[pyStr(get(c, 'id'))] || [])].sort();
    const usedWf = used.filter((i) => wfById[i]).map((i) => wfById[i]);
    const runs = usedWf.map((w) => w.exec_stats.last_run_at).filter(Boolean).sort();
    return {
      id: pyStr(get(c, 'id')), name: get(c, 'name'), type: get(c, 'type'),
      created_at: get(c, 'createdAt'), updated_at: get(c, 'updatedAt'),
      shared_with: or(get(c, 'shared'), []).map((s) => ({project_id: pyStr(get(s, 'projectId')), role: get(s, 'role')})),
      used_by_workflow_ids: used, used_by_active_workflow: usedWf.some((w) => w.active),
      last_execution_at: runs.length ? runs[runs.length - 1] : null,
    };
  });

  const full = (r) => (r.ok ? 'full' : 'none');
  const failed = [['projects', P], ['credentials', C], ['executions', E], ['variables', V], ['community-packages', K]]
    .filter(([, r]) => !r.ok).map(([endpoint, r]) => ({endpoint, status: r.status, reason: (r.error || '').slice(0, 200)}));
  let base = baseUrl.replace(/\/+$/, '');
  if (!/\/api\/v1$/.test(base)) base += '/api/v1';
  return {
    meta: {collected_at: nowIso(), source: base, mode: 'api', failed_endpoints: failed, edition, edition_source: editionSource},
    users, projects, workflows, credentials,
    variables: V.rows.map((v) => ({id: pyStr(get(v, 'id')), key: get(v, 'key'), value: get(v, 'value'), type: get(v, 'type')})),
    community_packages: K.rows.map((p) => ({package_name: or(get(p, 'packageName'), get(p, 'name')),
                                            installed_version: or(get(p, 'installedVersion'), get(p, 'version'))})),
    coverage: {users: 'full', workflows: 'full', projects: full(P), credentials: full(C),
               exec_stats: !E.ok ? 'none' : E.truncated ? 'partial' : 'full', variables: full(V), community_packages: full(K)},
  };
}

function resolveVersion(auditReport, image = null, override = null) {
  let raw = auditReport;
  if (isObj(raw) && 'data' in raw && !('Instance Risk Report' in raw)) raw = raw.data;
  const reports = Array.isArray(raw) ? raw : isObj(raw) ? Object.values(raw) : [];
  const isOutdated = (sec) => isObj(sec) && /outdated instance/i.test(sec.title || '');
  const instance = reports.find((r) => isObj(r) && (r.risk === 'instance' || (r.sections || []).some(isOutdated)));
  const outdated = ((instance || {}).sections || []).find(isOutdated) || null;
  const nxt = or(get(outdated, 'nextVersions'), or(get(outdated, 'next_versions'), []));
  const nextNames = nxt.map((x) => semver(isObj(x) ? or(x.name, or(x.version, x)) : x)).filter(Boolean);

  let imageTag = null;
  if (image) { const tail = image.split('/').pop(); if (tail.includes(':')) imageTag = tail.slice(tail.indexOf(':') + 1).split('@')[0]; }
  let installed = null, source = null;
  if (override && semver(override)) [installed, source] = [semver(override), 'auditor_override'];
  if (!installed && outdated) {
    const v = semver(or(outdated.currentVersionName, or(outdated.current_version_name, or(outdated.currentVersion, outdated.current_version))));
    if (v) [installed, source] = [v, 'audit:explicit_field'];
  }
  if (!installed && outdated) {
    const v = semver(['description', 'recommendation'].map((k) => (outdated[k] ? pyStr(outdated[k]) : '')).join(' '));
    if (v) [installed, source] = [v, 'audit:section_text'];
  }
  if (!installed && imageTag && semver(imageTag)) [installed, source] = [semver(imageTag), 'container_image_tag'];
  const latest = nextNames.length ? maxBy(nextNames, vkey) : outdated === null ? installed : null;
  return {installed, source, latest, container_image: image,
          image_pinned: !!(image && (image.includes('@sha256:') || (imageTag && semver(imageTag) && !FLOATING_TAGS.test(imageTag))))};
}

function cvss3(vector) { // CVSS v3.x base score from the vector string
  try {
    const p = {};
    for (const part of String(vector).split('/').slice(1)) {
      const kv = part.split(':'); if (kv.length !== 2) return null; p[kv[0]] = kv[1];
    }
    const pick = (m, k) => { if (!(p[k] in m)) throw new Error(k); return m[p[k]]; };
    if (p.S === undefined) return null;
    const changed = p.S === 'C';
    const AV = pick({N: 0.85, A: 0.62, L: 0.55, P: 0.2}, 'AV'), AC = pick({L: 0.77, H: 0.44}, 'AC');
    const PR = pick(changed ? {N: 0.85, L: 0.68, H: 0.50} : {N: 0.85, L: 0.62, H: 0.27}, 'PR'), UI = pick({N: 0.85, R: 0.62}, 'UI');
    const w = {H: 0.56, L: 0.22, N: 0.0};
    const iss = 1 - ((1 - pick(w, 'C')) * (1 - pick(w, 'I')) * (1 - pick(w, 'A')));
    const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
    if (impact <= 0) return 0.0;
    const expl = 8.22 * AV * AC * PR * UI;
    const raw = Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10);
    const i = Math.round(raw * 100000); // CVSS 3.1 Roundup
    return i % 10000 === 0 ? i / 100000.0 : (Math.floor(i / 10000) + 1) / 10.0;
  } catch (e) { return null; }
}

function versionEnvelope(v, installedDate, osvOk, vulns, auditReport) {
  const advisories = (vulns || []).map((x) => {
    let score = null, vector = null;
    for (const s of x.severity || []) {
      const t = (s.type || '').toUpperCase();
      if (t.includes('CVSS_V3')) { vector = s.score; score = cvss3(s.score); break; }
      if (t.includes('CVSS_V4') && !vector) vector = s.score;
    }
    const word = get(x.database_specific, 'severity');
    if (score === null && word && SEV_WORD[word.toUpperCase()] !== undefined) score = SEV_WORD[word.toUpperCase()];
    const fixed = sortBy([...new Set((x.affected || []).flatMap((a) => (a.ranges || []).flatMap((rg) =>
      (rg.events || []).filter((e) => e.fixed).map((e) => e.fixed))))], vkey);
    const aliases = x.aliases || [];
    return {id: x.id, aliases, cve: aliases.filter((a) => a.startsWith('CVE-')), summary: get(x, 'summary'),
            published: get(x, 'published'), cvss_score: score, cvss_vector: vector, cvss_band: cvssBand(score), fixed_versions: fixed};
  });
  const sorted = sortBy(advisories, (a) => [-(a.cvss_score === null ? -1 : a.cvss_score || -1)]);
  const scores = sorted.map((a) => a.cvss_score).filter((s) => s !== null);
  const maxCvss = scores.length ? Math.max(...scores) : null;
  const fixes = sorted.flatMap((a) => a.fixed_versions).filter(semver);
  return {
    meta: {collected_at: nowIso()},
    version: {installed: v.installed, installed_source: v.source, installed_release_date: installedDate,
              age_days: daysSince(installedDate), latest: v.latest, container_image: v.container_image, image_pinned: v.image_pinned},
    advisories: sorted,
    advisory_summary: {count: sorted.length, max_cvss: maxCvss, max_band: maxCvss === null ? null : cvssBand(maxCvss),
                       ids: sorted.map((a) => a.id), cves: sorted.flatMap((a) => a.cve),
                       min_safe_version: fixes.length ? maxBy(fixes, vkey) : null},
    audit_report: auditReport,
    coverage: {advisories: osvOk ? 'full' : 'none'},
  };
}

function readApp(app, label) {
  if (!isObj(app) || !('properties' in app)) return null;
  const props = app.properties;
  const containers = get(or(props.template, {}), 'containers', []) || [];
  const env = {}, inline = [];
  for (const c of containers) for (const e of c.env || []) {
    const via = truthy(e.secretRef);
    env[e.name] = {value: via ? null : get(e, 'value'), secret_ref: get(e, 'secretRef'), via_secret_ref: via, container: or(c.name, label)};
    if (!via && SECRETISH.test(e.name) && ![null, undefined, ''].includes(e.value)) inline.push(e.name);
  }
  return {name: get(app, 'name'), args: containers.flatMap((c) => c.args || []), command: containers.flatMap((c) => c.command || []),
          image: containers.map((c) => c.image).filter(Boolean), env, inline_secret_vars: inline,
          ingress: get(or(props.configuration, {}), 'ingress')};
}

function drift(main, worker) {
  if (!worker) return [];
  const rep = (e) => (!e ? null : e.via_secret_ref ? 'secretref:' + pyStr(e.secret_ref) : e.value);
  return DRIFT_SENSITIVE.filter((k) => rep(main.env[k]) !== rep(worker.env[k]))
    .map((k) => ({variable: k, main: rep(main.env[k]), worker: rep(worker.env[k])}));
}

function plainEnvelope(env, source, inline, exposure, azure = {}) {
  azure = {main: {args: [], command: [], image: [], env}, worker: null, worker_drift: [], ...azure};
  return {meta: {collected_at: nowIso(), source}, azure: {...azure, worker_present: azure.worker !== null},
          env, inline_secret_vars: inline, exposure, coverage: {env: source === 'none' ? 'none' : 'full'}};
}
const emptyPlatform = () => plainEnvelope({}, 'none', [], {status: 'unknown', reason: 'no platform configuration source was provided'});

function azureEnvelope(mainRaw, workerRaw, source) {
  const main = readApp(mainRaw, 'main');
  if (!main) throw new Error("Azure: the main container app definition has no 'properties' block");
  const worker = readApp(workerRaw, 'worker');
  const env = {};
  for (const [k, v] of Object.entries(main.env)) env[k] = {...v, scope: 'main'};
  if (worker) for (const [k, v] of Object.entries(worker.env)) if (!(k in env)) env[k] = {...v, scope: 'worker-only'};
  const ing = main.ingress;
  const restricted = !!(ing && truthy(ing.ipSecurityRestrictions));
  const certMode = get(ing, 'clientCertificateMode');
  const exposure = !ing ? {status: 'unknown', reason: 'the container app has no ingress block'} : {
    status: 'ok', source: 'arm', external: ing.external === true, allow_insecure: ing.allowInsecure === true,
    ip_restricted: restricted, client_cert_required: !!certMode && certMode !== 'ignore',
    internet_reachable: ing.external === true && !restricted, evidence: 'Azure ingress configuration'};
  const inline = [...new Set([...main.inline_secret_vars, ...(worker ? worker.inline_secret_vars : [])])].sort();
  return plainEnvelope(env, source, inline, exposure, {main, worker, worker_drift: drift(main, worker)});
}
const containerImage = (env) => ((get(get(env, 'azure'), 'main') || {}).image || [])[0] || null;

/** An ARM node's output: {skip} when the node has no credential selected (Azure not set up for this
 *  workflow), {app} for a container app, {error} otherwise. */
function armStatus(r) {
  const err = r && r.error !== undefined ? (typeof r.error === 'string' ? r.error : JSON.stringify(r.error)) : '';
  if (/does not have any credentials set|credentials not found/i.test(err)) return {skip: true};
  if (r && r.statusCode === 200 && isObj(r.body) && 'properties' in r.body) return {app: r.body};
  return {error: err || `HTTP ${r ? r.statusCode : 'no response'}`};
}

/** Probes from HTTP Request nodes (full response, never error, no redirect following). */
function probesFrom(siteUrl, r, vantage) {
  const site = siteUrl.replace(/\/+$/, '').replace(/\/api\/v1$/, '');
  const failed = (x) => !x || x.error !== undefined;
  const reason = (x) => (x && x.error !== undefined ? (typeof x.error === 'string' ? x.error : JSON.stringify(x.error)) : 'no response').slice(0, 150);
  const body = (x) => (typeof x.body === 'string' ? x.body : JSON.stringify(x.body ?? ''));
  const out = {};
  out.metrics = failed(r.metrics) ? {status: 'unknown', reason: reason(r.metrics)} :
    {status: 'ok', http_status: r.metrics.statusCode, unauthenticated_access: r.metrics.statusCode === 200 && body(r.metrics).slice(0, 4000).includes('# HELP')};
  out.swagger = failed(r.swagger) ? {status: 'unknown', reason: reason(r.swagger)} :
    {status: 'ok', http_status: r.swagger.statusCode, reachable: r.swagger.statusCode === 200 && body(r.swagger).slice(0, 20000).toLowerCase().includes('swagger')};
  out.api_root = failed(r.apiRoot) ? {status: 'unknown', reason: reason(r.apiRoot)} :
    {status: 'ok', http_status: r.apiRoot.statusCode, api_enabled: [200, 401, 403].includes(r.apiRoot.statusCode), unauthenticated_read: r.apiRoot.statusCode === 200};
  if (/^https:/i.test(site)) {
    if (failed(r.plain)) out.tls = {status: 'ok', plaintext_listener: false, redirects_to_https: null, detail: 'no plaintext listener answered'};
    else {
      const loc = get(r.plain.headers, 'location', '') || '';
      out.tls = {status: 'ok', plaintext_listener: true, http_status: r.plain.statusCode,
                 redirects_to_https: [301, 302, 307, 308].includes(r.plain.statusCode) && loc.startsWith('https:')};
    }
    if (!failed(r.root)) out.tls.hsts = Object.keys(r.root.headers || {}).some((k) => k.toLowerCase() === 'strict-transport-security');
  } else {
    out.tls = {status: 'ok', plaintext_listener: true, redirects_to_https: false, detail: 'the instance URL itself is plaintext http'};
  }
  out.vantage = vantage;
  return out;
}
