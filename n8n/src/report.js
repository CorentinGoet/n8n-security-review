// Report — port of n8naudit/report/builder.py, plus what the recurring run adds: the trend across
// previous runs, the history entry, the spreadsheet rows and the email. Without history, render()
// returns byte for byte what the Python builder returns (tests/test_n8n_parity.py checks it).
// REPORT_ASSETS (CSS, script, fonts, logo) is injected by n8n/build.py from the Python package.

const SEV_ORDER_R = ['critical', 'high', 'medium', 'low'];
const SEV = {critical: ['#FFE4E9', '#B0001F', '#FF2A49'], high: ['#FFEADB', '#9A3A00', '#E8622A'],
             medium: ['#FFF4D6', '#7A5600', '#FFCA4A'], low: ['#EEEDF5', '#565273', '#807C99']};
const [C_PASS, C_FAIL, C_NA, C_BAR] = ['#027835', '#FF2A49', '#807C99', '#5C32E2'];

// --------------------------------------------------------------------------- python formatting
const isObjR = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
function pyRepr(v) {
  if (typeof v === 'string') return v.includes("'") && !v.includes('"') ? `"${v}"` : `'${v.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
  if (Array.isArray(v)) return '[' + v.map(pyRepr).join(', ') + ']';
  if (isObjR(v)) return '{' + Object.entries(v).map(([k, x]) => `${pyRepr(k)}: ${pyRepr(x)}`).join(', ') + '}';
  return pyText(v);
}
function pyText(v) { // str(v)
  if (v === null || v === undefined) return 'None';
  if (v === true) return 'True';
  if (v === false) return 'False';
  if (typeof v === 'string') return v;
  if (Array.isArray(v) || isObjR(v)) return pyRepr(v);
  return String(v);
}
function pyFixed(x, n) { // f"{x:.nf}": correctly rounded from the exact binary value, ties to even (same as engine.js)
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
const pyFloat = (x) => (Number.isInteger(x) ? x.toFixed(1) : String(x)); // str() of a Python float
const pyG = (x) => String(Number(x.toPrecision(6)));                    // f"{x:g}" for review scores
const pyRoundInt = (x) => Number(pyFixed(x, 0));
const escHtml = (v) => (v === null || v === undefined ? '' : pyText(v)).replace(/&/g, '&amp;').replace(/</g, '&lt;')
  .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
const us = (k) => k.replace(/_/g, ' ');
const cap1 = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const sortByR = (arr, key) => [...arr].sort((x, y) => { // python tuple ordering, stable
  const a = key(x), b = key(y);
  for (let i = 0; i < a.length; i++) {
    const p = typeof a[i] === 'boolean' ? +a[i] : a[i], q = typeof b[i] === 'boolean' ? +b[i] : b[i];
    if (p < q) return -1;
    if (p > q) return 1;
  }
  return 0;
});

// --------------------------------------------------------------------------- charts
function donut(passing, failing, na, size = 150) {
  const total = passing + failing + na;
  if (!total) return '<p class="empty">No control could be scored.</p>';
  const r = size / 2 - 14, c = size / 2, circ = 2 * 3.141592653589793 * r;
  let off = 0.0;
  const arcs = [];
  for (const [n, col, label] of [[passing, C_PASS, 'Passing'], [na, C_NA, 'Not assessed'], [failing, C_FAIL, 'Failing']]) {
    if (!n) continue;
    const frac = n / total, ln = Math.max(circ * frac - 2, 0.5); // 2px surface gap between segments
    arcs.push(`<circle cx="${pyFloat(c)}" cy="${pyFloat(c)}" r="${pyFixed(r, 2)}" fill="none" stroke="${col}" stroke-width="14" `
      + `stroke-dasharray="${pyFixed(ln, 2)} ${pyFixed(circ - ln, 2)}" stroke-dashoffset="${pyFixed(-circ * off, 2)}" `
      + `transform="rotate(-90 ${pyFloat(c)} ${pyFloat(c)})"><title>${label}: ${n} of ${total}</title></circle>`);
    off += frac;
  }
  const pct = passing + failing ? pyRoundInt(passing / (passing + failing) * 100) : 0;
  return `<svg class="donut" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" `
    + `aria-label="${passing} of ${passing + failing} assessed controls passing">${arcs.join('')}`
    + `<text x="${pyFloat(c)}" y="${pyFloat(c - 1)}" text-anchor="middle" class="d-big">${pct}%</text>`
    + `<text x="${pyFloat(c)}" y="${pyFloat(c + 17)}" text-anchor="middle" class="d-small">controls pass</text></svg>`;
}

function hbars(rows, width = 560) {
  if (!rows.length) return '<p class="empty">No open finding.</p>';
  const mx = Math.max(...rows.map(([, v]) => v)) || 1, barH = 16, gap = 12;
  const labelW = Math.trunc(Math.min(Math.max(...rows.map(([l]) => [...l].length)) * 7.4 + 18, 300));
  const plot = width - labelW - 44, h = rows.length * (barH + gap);
  const out = [`<svg class="bars" viewBox="0 0 ${width} ${h}" width="100%" role="img" aria-label="Open findings by category">`];
  rows.forEach(([label, v], i) => {
    const y = i * (barH + gap), w = Math.max(plot * v / mx, 3);
    out.push(`<text x="${labelW - 12}" y="${y + barH - 3}" text-anchor="end" class="b-lab">${escHtml(label)}</text>`
      + `<path d="M${labelW},${y} h${pyFixed(w - 4, 1)} a4,4 0 0 1 4,4 v${barH - 8} a4,4 0 0 1 -4,4 h-${pyFixed(w - 4, 1)} z" `
      + `fill="${C_BAR}"><title>${escHtml(label)}: ${v}</title></path>`
      + `<text x="${pyFixed(labelW + w + 8, 1)}" y="${y + barH - 3}" class="b-val">${v}</text>`);
  });
  out.push('</svg>');
  return out.join('');
}

const minibar = (score) => (score === null || score === undefined ? '<span class="muted">n/a</span>'
  : `<span class="mini"><span class="mini-t"><span class="mini-f" style="width:${pyFixed(score, 0)}%"></span></span><span class="mini-v">${pyG(score)}</span></span>`);

// --------------------------------------------------------------------------- pieces
const sevPill = (sev) => { const [bg, fg] = SEV[sev] || SEV.low; return `<span class="pill" style="background:${bg};color:${fg}">${escHtml(sev)}</span>`; };
const sevTiles = (bySev) => '<div class="tiles">' + SEV_ORDER_R.map((s) =>
  `<div class="tile"><div class="tile-n">${bySev[s] ?? 0}</div><div class="tile-l"><span class="dot" style="background:${SEV[s][2]}"></span>${cap1(s)}</div></div>`).join('') + '</div>';

const blank = (v) => v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length);
function evidenceHtml(ev) {
  if (!ev || !Object.keys(ev).length) return '';
  const hidden = new Set(['tainted', 'taint_origin', 'reaches_dangerous_node']);
  const rows = [];
  for (const [k, v] of Object.entries(ev)) {
    if (hidden.has(k) || blank(v) || (isObjR(v) && !Object.keys(v).length)) continue;
    let val;
    if (Array.isArray(v) && v.every((x) => !(Array.isArray(x) || isObjR(x))))
      val = v.slice(0, 25).map((x) => `<code>${escHtml(x)}</code>`).join(' ') + (v.length > 25 ? ` <span class="muted">+${v.length - 25} more</span>` : '');
    else if (Array.isArray(v) && v.every(isObjR))
      val = v.slice(0, 20).map((x) => '<div class="evrow">' + Object.entries(x).filter(([, v2]) => !blank(v2))
        .map(([k2, v2]) => `<span class="muted">${escHtml(us(k2))}</span> ${escHtml(v2)}`).join(' · ') + '</div>').join('');
    else if (isObjR(v))
      val = Object.entries(v).filter(([, v2]) => !blank(v2)).map(([k2, v2]) => `<div class="evrow"><span class="muted">${escHtml(us(k2))}</span> ${escHtml(v2)}</div>`).join('');
    else if (typeof v === 'boolean') val = v ? 'yes' : 'no';
    else val = pyText(v).length < 90 ? `<code>${escHtml(v)}</code>` : escHtml(v);
    rows.push(`<tr><th>${escHtml(us(k))}</th><td>${val}</td></tr>`);
  }
  return rows.length ? `<table class="ev">${rows.join('')}</table>` : '';
}

function findingCard(f) {
  let loc = escHtml(f.scope_name);
  if (f.node_name) loc += ` <span class="sep">›</span> ${escHtml(f.node_name)} <span class="muted mono">${escHtml(f.node_type || '')}</span>`;
  const flags = [];
  if (f.tainted) flags.push('<span class="flag">Reachable from an untrusted trigger</span>');
  if (f.severity_escalated) flags.push(`<span class="flag">Raised from ${escHtml(f.severity_base)} by reachability or evidence</span>`);
  if (f.detection === 'llm' || (f.evidence || {}).reviewed_by === 'AI') flags.push(`<span class="flag">AI-assisted · ${escHtml(f.confidence)} confidence</span>`);
  else if (f.confirmed_by_ai) flags.push('<span class="flag">Confirmed by AI review</span>');
  if (f.informational) flags.push('<span class="flag">Informational — not scored</span>');
  if (f.warning_only) flags.push('<span class="flag">Inventory — not scored</span>');
  if (f.status === 'accepted') flags.push(`<span class="flag">Accepted risk until ${escHtml((f.exception || {}).expires_at)}</span>`);
  const doc = f.doc_url ? `<a href="${escHtml(f.doc_url)}" target="_blank" rel="noopener noreferrer">n8n documentation</a>` : '';
  return `<article class="finding" data-sev="${escHtml(f.severity)}">
  <header><div class="f-top">${sevPill(f.severity)}<span class="tag">${escHtml(f.category)}</span>
    <span class="muted mono">${escHtml(f.rule_id)}</span></div>
    <h4>${escHtml(f.title)}</h4><div class="loc">${loc}</div>
    ${flags.length ? '<div class="flags">' + flags.join('') + '</div>' : ''}</header>
  ${f.background ? '<p class="about">' + escHtml(f.background) + '</p>' : ''}
  <div class="f-body">
    <div class="f-sec"><div class="f-k">Current configuration</div>${evidenceHtml(f.evidence || {}) || '<p class="muted">See the control condition.</p>'}</div>
    <div class="f-sec"><div class="f-k">Impact</div><p>${escHtml(f.impact)}</p></div>
    <div class="f-sec"><div class="f-k">How to fix it</div><p>${escHtml(f.remediation)}</p><p class="ref">${doc}</p></div>
  </div>
</article>`;
}

const findingsBlock = (findings, empty) => (!findings.length ? `<p class="empty">${escHtml(empty)}</p>`
  : sortByR(findings, (f) => [!!(f.warning_only || f.informational), SEV_ORDER_R.indexOf(f.severity), f.title]).map(findingCard).join(''));

function scorePanel(label, s, openFindings) {
  const bySev = Object.fromEntries(SEV_ORDER_R.map((sv) => [sv, openFindings.filter((f) => f.severity === sv).length]));
  const cap = s.cap_reason ? `<div class="callout">Grade held at <strong>${escHtml(s.band_label)}</strong> because of ${escHtml(s.cap_reason)}. The score itself is shown unchanged.</div>` : '';
  const g = (k) => s[k] ?? 0;
  return `<div class="card score">
  <div class="score-main"><div class="eyebrow">${escHtml(label)}</div>
    <div class="hero">${s.score === null || s.score === undefined ? 'n/a' : pyG(s.score)}<span class="of">/100</span></div>
    <span class="grade grade-${escHtml(s.band || 'none')}">${escHtml(s.band_label)}</span></div>
  <div class="score-chart">${donut(g('pass'), g('fail'), g('not_assessed'))}
    <div class="legend"><span><i style="background:${C_PASS}"></i>${g('pass')} passing</span>
      <span><i style="background:${C_FAIL}"></i>${g('fail')} failing</span>
      <span><i style="background:${C_NA}"></i>${g('not_assessed')} not assessed</span></div></div>
  <div class="score-sev"><div class="eyebrow">Open findings by severity</div>${sevTiles(bySev)}
    <p class="note-sm">Inventory and informational items are listed but not counted here, as they are not scored.</p></div>
</div>${cap}`;
}

function wfRow(w) {
  const inactive = !w.active ? ' <span class="tag tag-sm">inactive</span>' : '';
  const bs = w.findings.by_severity;
  const sev = SEV_ORDER_R.filter((sv) => bs[sv]).map((sv) => `${sevPill(sv)}<span class="cnt">${bs[sv]}</span>`).join('') || '<span class="muted">—</span>';
  return `<tr><td><a href="#wf-${escHtml(w.workflow_id)}">${escHtml(w.workflow_name)}</a>${inactive}</td>`
    + `<td>${minibar(w.score)}</td><td>${escHtml(w.band_label)}</td><td>${sev}</td><td>${(w.untrusted_trigger_types || []).length ? 'yes' : 'no'}</td></tr>`;
}
const topList = (top) => (!top.length ? '<li class="muted">No open finding.</li>'
  : top.map((t) => `<li>${sevPill(t.severity)}<span>${escHtml(t.title)}</span><span class="muted">${escHtml(t.scope)}</span></li>`).join(''));
const paras = (text) => (text || '').split('\n\n').filter((p) => p.trim()).map((p) => `<p>${escHtml(p)}</p>`).join('');

// --------------------------------------------------------------------------- history (recurring run only)
/** This run as one history entry. */
function historyEntry(result) {
  const g = result.scores.global;
  return {run_at: result.meta.generated_at, instance_id: result.meta.instance_id, score: g.score, band_label: g.band_label,
          open_total: result.stats.open_total, open_by_severity: result.stats.open_by_severity, not_assessed: g.not_assessed,
          catalog_version: result.meta.catalog_version};
}
/** Previous runs of this instance plus this one, oldest first. */
const mergeHistory = (previous, result) => [...(previous || []).filter((h) => h && h.instance_id === result.meta.instance_id),
  historyEntry(result)].sort((a, b) => (a.run_at < b.run_at ? -1 : a.run_at > b.run_at ? 1 : 0));

const signed = (n) => (n > 0 ? `+${n}` : n < 0 ? `−${-n}` : '±0');
function trendBars(runs, width = 560) { // one series: open findings per run, direct labels, same hue as the category bars
  const n = runs.length, h = 150, top = 18, base = h - 22, slot = width / n, bw = Math.min(40, slot * 0.6);
  const mx = Math.max(...runs.map((r) => r.open_total)) || 1;
  const bars = runs.map((r, i) => {
    const bh = Math.max((base - top) * r.open_total / mx, 2), x = i * slot + (slot - bw) / 2;
    return `<rect x="${x.toFixed(1)}" y="${(base - bh).toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="3" fill="${C_BAR}">`
      + `<title>${escHtml(r.run_at.slice(0, 10))}: ${r.open_total} open</title></rect>`
      + `<text x="${(x + bw / 2).toFixed(1)}" y="${(base - bh - 5).toFixed(1)}" text-anchor="middle" class="b-val">${r.open_total}</text>`
      + `<text x="${(x + bw / 2).toFixed(1)}" y="${h - 6}" text-anchor="middle" class="b-lab">${escHtml(r.run_at.slice(5, 10))}</text>`;
  });
  return `<svg class="bars" viewBox="0 0 ${width} ${h}" width="100%" role="img" aria-label="Open findings per run">${bars.join('')}</svg>`;
}
function trendSection(runs, note = null) {
  if (note || !runs || runs.length < 2) return `<div class="card"><div class="eyebrow">Trend</div><h3 class="h3-sm">Evolution across runs</h3>
    <p class="empty">${escHtml(note || 'First recorded run: the trend starts with the next one.')}</p></div>`;
  const last = runs.slice(-12), cur = last[last.length - 1], prev = last[last.length - 2];
  const rows = [...last].reverse().map((r, i, a) => {
    const before = a[i + 1];
    return `<tr><td>${escHtml(r.run_at.slice(0, 10))}</td><td>${r.score === null ? 'n/a' : pyG(r.score)}</td><td>${escHtml(r.band_label)}</td>`
      + SEV_ORDER_R.map((sv) => `<td>${(r.open_by_severity || {})[sv] ?? 0}</td>`).join('')
      + `<td><strong>${r.open_total}</strong></td><td>${before ? signed(r.open_total - before.open_total) : '—'}</td></tr>`;
  }).join('');
  const d = cur.open_total - prev.open_total;
  return `<div class="card"><div class="eyebrow">Trend</div><h3 class="h3-sm">Evolution across runs</h3>
  <p class="small">${cur.open_total} open finding(s), ${signed(d)} since ${escHtml(prev.run_at.slice(0, 10))}. Score ${cur.score === null ? 'n/a' : pyG(cur.score)} (previously ${prev.score === null ? 'n/a' : pyG(prev.score)}).</p>
  ${trendBars(last)}
  <div class="tw"><table class="tbl"><thead><tr><th>Run</th><th>Score</th><th>Grade</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Open</th><th>Change</th></tr></thead><tbody>${rows}</tbody></table></div>
  <p class="note-sm">Open, scored findings only; accepted risks and inventory items are not counted.</p></div>`;
}

// --------------------------------------------------------------------------- page
function render(result, catalog, runs = null, historyNote = null) {
  const m = result.meta, s = result.scores, fnd = result.findings;
  const live = fnd.filter((f) => ['open', 'accepted'].includes(f.status ?? 'open'));
  const scoredOpen = live.filter((f) => (f.status ?? 'open') === 'open' && !f.warning_only && !f.informational);
  const plat = live.filter((f) => f.scope_type === 'platform');
  const byCat = (result.by_category || []).map((d) => [d.category, d.count]).slice(0, 10);
  const v = m.version || {}, adv = m.advisory_summary || {}, ai = m.ai, date = m.generated_at.slice(0, 10);
  const catTitles = Object.fromEntries(catalog.controls.map((c) => [c.rule_id, c.title]));

  const fonts = [400, 500, 600].map((w) => `@font-face{font-family:'Poppins';font-style:normal;font-weight:${w};font-display:swap;`
    + `src:url(data:font/woff2;base64,${REPORT_ASSETS.fonts[w]}) format('woff2')}`).join('');
  const logoWhite = REPORT_ASSETS.logo_white.replace('<svg', '<svg class="logo" role="img" aria-label="Wavestone"');
  const lineDark = '<svg class="lines" viewBox="0 0 1280 420" preserveAspectRatio="none" aria-hidden="true">'
    + '<path d="M0 150 C 0 150, 666 400, 1280 40" stroke="#04F06A" stroke-width="2.6" fill="none" stroke-linecap="round"/>'
    + '<path d="M417 400 C 417 400, 707 80, 1280 150" stroke="#FFFFFF" stroke-opacity=".9" stroke-width="2.6" fill="none" stroke-linecap="round"/></svg>';

  const aiLine = ai.enabled
    ? `Run on deployment <code>${escHtml(ai.deployment)}</code> — ${ai.stats.responded} of ${ai.stats.requested} node reviews completed, ${ai.stats.dropped_unknown_rule} out-of-scope answers discarded, ${ai.stats.injection_attempts} manipulation attempt(s) observed.`
    : `Not run — ${escHtml(ai.reason)}. AI-only controls are counted as not assessed.`;
  const failed = (m.failed_endpoints || []).map((e) => `<li><code>${escHtml(e.endpoint)}</code> — ${escHtml(e.status)} ${escHtml((e.reason || '').slice(0, 120))}</li>`).join('');
  const scopeRows = [
    ['n8n instance', `<code>${escHtml(m.n8n_source)}</code>`],
    ['Version', `${escHtml(v.installed || 'unknown')} <span class='muted'>(latest ${escHtml(v.latest || 'unknown')}`
      + `${v.age_days !== null && v.age_days !== undefined ? ', released ' + v.age_days + ' days ago' : ''})</span>`],
    ['Licence edition', `${escHtml(m.edition)} <span class='muted'>— ${escHtml(m.edition_source)}</span>`],
    ['Platform configuration', escHtml(m.platform_source)],
    ['Probe vantage point', escHtml(m.vantage)],
    ['Control points excluded', ((m.ignored || []).map((i) => `<code>${escHtml(i.rule_id)}</code> ${escHtml(i.title)}`).join('; ') || 'None')
      + ((m.ignored_unknown || []).length ? ` <span class='muted'>— not in the catalog, so nothing was excluded for: ${escHtml(m.ignored_unknown.join(', '))}</span>` : '')],
    ['AI-assisted review', aiLine],
    ['Redaction', `${m.redaction.values_redacted} secret value(s) replaced in this report`
      + (ai.enabled ? `; ${m.redaction.ai_values_redacted} value(s) — secrets, addresses and internal hosts — replaced before any content was sent to the AI service` : '')],
  ];
  const scopeTbl = scopeRows.map(([k, x]) => `<tr><th>${k}</th><td>${x}</td></tr>`).join('');
  const wfName = (id) => { const w = result.per_workflow.find((x) => x.workflow_id === id); return w ? w.workflow_name : id; };
  const naRows = (result.not_assessed || []).filter((n) => n.reason !== 'no node of an applicable type in this workflow').map((n) =>
    `<tr><td class='mono'>${escHtml(n.rule_id)}</td><td>${escHtml(catTitles[n.rule_id] ?? '')}</td>`
    + `<td>${n.scope_id === 'platform' ? 'Platform' : escHtml(wfName(n.scope_id))}</td><td class='muted'>${escHtml(n.reason)}</td></tr>`).join('');
  const advRows = (result.advisories || []).map((a) => `<tr><td>${sevPill(a.cvss_band in SEV ? a.cvss_band : 'low')}</td>`
    + `<td class='mono'>${escHtml(a.id)}</td><td>${escHtml(a.cve.join(', '))}</td>`
    + `<td>${escHtml(a.cvss_score === null ? null : pyFloat(a.cvss_score))}</td><td>${escHtml(a.summary)}</td>`
    + `<td>${escHtml(a.fixed_versions.join(', '))}</td></tr>`).join('');

  const wfRows = result.per_workflow.map(wfRow).join('');
  const wfSections = result.per_workflow.map((w) => {
    const wl = live.filter((f) => f.scope_id === w.workflow_id);
    const owner = (wl.find((f) => f.owner_email) || {}).owner_email || null;
    const trig = (w.untrusted_trigger_types || []).length
      ? `<div class="callout callout-info">Can be triggered by input from outside the instance (${escHtml([...new Set(w.untrusted_trigger_types.map((t) => t.split('.').pop()))].sort().join(', '))})`
        + `${w.reaches_dangerous_node ? ', and that input reaches a node able to run code, system commands, SQL or file operations' : ''}. Findings on reachable nodes are graded higher for that reason.</div>` : '';
    return `<section class="wf" id="wf-${escHtml(w.workflow_id)}">
  <div class="wf-head"><div><div class="eyebrow">Workflow</div><h3>${escHtml(w.workflow_name)}</h3>
    <div class="muted">Owner ${escHtml(owner || 'not attributed')} · project ${escHtml(w.project_name || '—')} · ${w.node_count} nodes · ${w.active ? 'active' : 'inactive'}</div></div>
    <div class="wf-score">${minibar(w.score)}<span class="grade grade-${escHtml(w.band || 'none')}">${escHtml(w.band_label)}</span></div></div>
  ${trig}${w.cap_reason ? '<div class="callout">Grade held at ' + escHtml(w.band_label) + ' because of ' + escHtml(w.cap_reason) + '.</div>' : ''}
  ${findingsBlock(wl, 'No finding for this workflow.')}
</section>`;
  });

  const gs = s.global.score;
  const chips = SEV_ORDER_R.map((sv) => `<button type="button" class="chip" data-sev="${sv}">${sv}</button>`).join('');
  const naCount = (naRows.match(/<tr>/g) || []).length;
  const body = `
<header class="cover">
  <div class="wrap cover-in">
    <div class="cover-top">${logoWhite}<span class="conf">Confidential</span></div>
    <div class="eyebrow on-dark">Cybersecurity · Configuration review</div>
    <h1>n8n security <span class="kw">review</span></h1>
    <p class="cover-sub">${escHtml(m.client)}</p>
    <dl class="cover-meta"><div><dt>Instance</dt><dd>${escHtml(m.instance_id)}</dd></div>
      <div><dt>Date</dt><dd>${escHtml(date)}</dd></div>
      <div><dt>Overall score</dt><dd>${gs === null ? 'n/a' : pyG(gs) + '/100'} · ${escHtml(s.global.band_label)}</dd></div></dl>
  </div>
  <div class="lines-band">${lineDark}</div>
</header>
<nav class="toc wrap"><a href="#summary">Summary</a><a href="#platform">Platform</a><a href="#workflows">Workflows</a><a href="#scope">Scope &amp; method</a></nav>
<main class="wrap">
<section id="summary">
  <div class="eyebrow">01</div><h2>Executive summary</h2>
  <div class="card prose">${paras(result.exec_summary.text)}
    <p class="note-sm">${result.exec_summary.source === 'ai' ? 'Written by the AI model from figures computed by the review — the model narrates, it does not count.' : 'Generated from the figures computed by the review.'}</p></div>
  ${scorePanel('Overall security score', s.global, scoredOpen)}${runs || historyNote ? '\n  ' + trendSection(runs, historyNote) : ''}
  <div class="grid2">
    <div class="card"><div class="eyebrow">Where the open findings are</div><h3 class="h3-sm">Open findings by category</h3>${hbars(byCat)}</div>
    <div class="card"><div class="eyebrow">Priorities</div><h3 class="h3-sm">Highest-severity findings</h3>
      <ol class="top">${topList(result.stats.top_findings)}</ol></div>
  </div>
</section>

<section id="platform">
  <div class="eyebrow">02</div><h2>Platform security</h2>
  <p class="lede">Instance configuration, identity and access, credentials, isolation of user code, logging, and the version in service.</p>
  ${scorePanel('Platform score', s.platform, scoredOpen.filter((f) => f.scope_type === 'platform'))}
  <div class="filters" data-for="platform">${chips}<button type="button" class="chip on" data-sev="all">all</button></div>
  <div class="flist" id="flist-platform">${findingsBlock(plat, 'No platform finding.')}</div>
</section>

<section id="workflows">
  <div class="eyebrow">03</div><h2>Workflow security</h2>
  <p class="lede">Each workflow is analysed as a graph: a node reachable from an untrusted trigger is graded higher than the same node behind a schedule.</p>
  ${scorePanel('Workflow score: control points passing in every workflow', s.workflows, scoredOpen.filter((f) => f.scope_type === 'workflow'))}
  <div class="card"><div class="eyebrow">Ranking</div><h3 class="h3-sm">Workflows, lowest score first</h3>
    <div class="tw"><table class="tbl"><thead><tr><th>Workflow</th><th>Score</th><th>Grade</th><th>Open findings</th><th>Untrusted trigger</th></tr></thead>
    <tbody>${wfRows || '<tr><td colspan="5" class="empty">No workflow.</td></tr>'}</tbody></table></div></div>
  ${wfSections.join('')}
</section>

<section id="scope">
  <div class="eyebrow">04</div><h2>Scope &amp; method</h2>
  <div class="card"><table class="kv">${scopeTbl}</table>
    ${failed ? '<p class="note-sm">Endpoints that could not be read: </p><ul class="small">' + failed + '</ul>' : ''}</div>
  ${advRows ? '<div class="card"><h3 class="h3-sm">Security advisories affecting the installed version</h3><div class="tw"><table class="tbl"><thead><tr><th>Severity</th><th>Advisory</th><th>CVE</th><th>CVSS</th><th>Summary</th><th>Fixed in</th></tr></thead><tbody>' + advRows + '</tbody></table></div>' + (adv.min_safe_version ? `<p class='note-sm'>The lowest release clearing every listed advisory is <strong>${escHtml(adv.min_safe_version)}</strong>.</p>` : '') + '</div>' : ''}
  <div class="card"><h3 class="h3-sm">How the score works</h3><div class="prose small">
    <p>The score is the share of control points that pass, weighted by the severity of what they detect (critical 10, high 5, medium 2, low 1). Each control point counts once, however many workflows it is checked on: it fails as soon as it has an open finding on the platform or on at least one workflow, and its weight then uses the worst effective severity found. The overall score applies this to every control point of the catalog; the platform and workflow scores to their own control points, and each workflow's score to that workflow alone.</p>
    <p>Controls that could not be assessed are excluded from both sides of the calculation: they neither help nor hurt the score, and they are not evidence of compliance. While a critical finding is open, the grade is capped at <em>Needs attention</em> whatever the arithmetic says.</p>
    <p>Severity is contextual in the workflows: node types able to run code, commands, SQL or file operations are graded higher when data from an untrusted trigger (webhook, form, chat, MCP, email, or an unrestricted sub-workflow call) can reach them.</p></div></div>
  ${naRows ? '<details class="card"><summary><h3 class="h3-sm">Control points not assessed (' + naCount + ')</h3></summary><div class="tw"><table class="tbl"><thead><tr><th>Control</th><th>Title</th><th>Scope</th><th>Reason</th></tr></thead><tbody>' + naRows + '</tbody></table></div></details>' : ''}
</section>
</main>
<footer class="foot"><div class="wrap foot-in">${logoWhite}
  <p>This document describes exploitable weaknesses in a production system. It is confidential and intended for the security team of ${escHtml(m.client)}.</p>
  <p class="mono">Generated ${escHtml(m.generated_at)} · control catalog ${escHtml(m.catalog_version)} · scoring policy ${escHtml(m.policy_version)}</p></div></footer>`;

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; script-src 'unsafe-inline'">
<title>n8n security review — ${escHtml(m.client)}</title>
<style>${fonts}${REPORT_ASSETS.css}</style></head><body>${body}<script>${REPORT_ASSETS.js}</script></body></html>`;
}

// --------------------------------------------------------------------------- spreadsheet and email
// Same layout as builder.workbook_sheets() in the CLI; tests/test_n8n_workflow.py compares the two files.
const FINDING_HEADER = ['Vulnerability title', 'Vulnerability type', 'Scope', 'Severity', 'Rule', 'Node', 'Vulnerability details',
  'Recommendation', 'Owner', 'Status', 'Comment'];
const FINDING_WIDTHS = [44, 26, 28, 11, 14, 24, 70, 70, 30, 13, 40];
const EV_HIDDEN = new Set(['tainted', 'taint_origin', 'reaches_dangerous_node']);
const isEmpty = (v) => v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length)
  || (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length);
const flat = (v) => (typeof v === 'boolean' ? (v ? 'yes' : 'no')
  : Array.isArray(v) ? v.slice(0, 20).map(flat).join('; ') + (v.length > 20 ? ` (+${v.length - 20} more)` : '')
  : v !== null && typeof v === 'object' ? Object.entries(v).filter(([, x]) => !isEmpty(x)).map(([k, x]) => `${k.replace(/_/g, ' ')} ${flat(x)}`).join(', ')
  : pyText(v));
/** What was found (the evidence, as text), then why it matters. */
function detailsText(f) {
  let ev = Object.entries(f.evidence || {}).filter(([k, v]) => !EV_HIDDEN.has(k) && !isEmpty(v))
    .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${flat(v)}`).join('\n');
  if ([...ev].length > 3000) ev = [...ev].slice(0, 3000).join('') + '…';
  return (ev ? `Found:\n${ev}\n\n` : '') + `Impact: ${f.impact}`;
}
const recommendationText = (f) => f.remediation + (f.doc_url ? `\n\nDocumentation: ${f.doc_url}` : '');
const OVERVIEW_HEADER = ['Scope', 'Critical', 'High', 'Medium', 'Low', 'Open findings', 'Not scored'];
const OVERVIEW_WIDTHS = [58, 11, 11, 11, 11, 15, 13];

function sheetName(name, used) { // a valid, unique Excel sheet name: no []:*?/\, at most 31 characters
  const base = [...(name || '').replace(/[[\]:*?/\\]/g, ' ').trim()].slice(0, 31).join('') || 'Workflow';
  let out = base;
  for (let n = 2; used.has(out.toLowerCase()); n++) out = `${[...base].slice(0, 31 - ` (${n})`.length).join('')} (${n})`;
  used.add(out.toLowerCase());
  return out;
}

/** The spreadsheet: an overview (open findings by severity, the platform then each workflow), the
 *  platform findings, then one sheet per workflow with findings. "Not scored" counts the rows the
 *  score leaves out: accepted risks, inventory items and low-confidence AI findings. */
function workbookSheets(result) {
  const live = result.findings.filter((f) => ['open', 'accepted'].includes(f.status ?? 'open'));
  const counts = (fs) => {
    const scored = fs.filter((f) => (f.status ?? 'open') === 'open' && !f.warning_only && !f.informational);
    return [...SEV_ORDER_R.map((sv) => scored.filter((f) => f.severity === sv).length), scored.length, fs.length - scored.length];
  };
  const rows = (fs) => sortByR(fs, (f) => [SEV_ORDER_R.indexOf(f.severity), f.title]).map((f) => [
    f.title, f.category, f.scope_type === 'platform' ? 'platform' : f.scope_name, f.severity, f.rule_id, f.node_name || '',
    detailsText(f), recommendationText(f), f.owner_email || '', f.status === 'accepted' ? 'Accepted' : 'To do', '']);
  const plat = live.filter((f) => f.scope_type === 'platform');
  const wfs = result.per_workflow.map((w) => [w, live.filter((f) => f.scope_type === 'workflow' && f.scope_id === w.workflow_id)]);
  const overview = [['Platform', ...counts(plat)], ...wfs.map(([w, fs]) => [w.workflow_name || '', ...counts(fs)])];
  overview.push(['Total', ...OVERVIEW_HEADER.slice(1).map((_, i) => overview.reduce((s, r) => s + r[i + 1], 0))]);
  const used = new Set(['overview', 'platform']);
  return [{name: 'Overview', header: OVERVIEW_HEADER, rows: overview, widths: OVERVIEW_WIDTHS},
          {name: 'Platform', header: FINDING_HEADER, rows: rows(plat), widths: FINDING_WIDTHS},
          ...wfs.filter(([, fs]) => fs.length).map(([w, fs]) => ({name: sheetName(w.workflow_name, used), header: FINDING_HEADER, rows: rows(fs), widths: FINDING_WIDTHS}))];
}

// --------------------------------------------------------------------------- xlsx writer
// ponytail: n8n's Convert to File writes one sheet only, and a Code node cannot load a library, so this
// writes the SpreadsheetML parts into an uncompressed ("stored") zip. Inline strings, one header style.
const xmlEsc = (v) => String(v).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const colName = (i) => (i >= 26 ? colName(Math.floor(i / 26) - 1) : '') + String.fromCharCode(65 + (i % 26));
const utf8 = (s) => { const b = unescape(encodeURIComponent(s)); const out = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i); return out; };
let CRC_TABLE = null;
function crc32(bytes) {
  if (!CRC_TABLE) CRC_TABLE = Array.from({length: 256}, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  let c = 0xFFFFFFFF;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function zipStored(files) { // [{name, data: Uint8Array}] -> Uint8Array
  const parts = [], central = [];
  let offset = 0;
  const le = (n, size) => Array.from({length: size}, (_, i) => (n >>> (8 * i)) & 0xFF);
  for (const f of files) {
    const name = utf8(f.name), crc = crc32(f.data), n = f.data.length;
    const common = [...le(20, 2), ...le(0x0800, 2), ...le(0, 2), ...le(0, 2), ...le(0x21, 2), ...le(crc, 4), ...le(n, 4), ...le(n, 4), ...le(name.length, 2), ...le(0, 2)];
    const local = Uint8Array.from([...le(0x04034b50, 4), ...common]);
    parts.push(local, name, f.data);
    central.push(Uint8Array.from([...le(0x02014b50, 4), ...le(20, 2), ...common, ...le(0, 2), ...le(0, 2), ...le(0, 2), ...le(0, 4), ...le(offset, 4)]), name);
    offset += local.length + name.length + n;
  }
  const size = central.reduce((s, c) => s + c.length, 0);
  const end = Uint8Array.from([...le(0x06054b50, 4), ...le(0, 4), ...le(files.length, 2), ...le(files.length, 2), ...le(size, 4), ...le(offset, 4), ...le(0, 2)]);
  const all = [...parts, ...central, end], out = new Uint8Array(all.reduce((s, p) => s + p.length, 0));
  let at = 0;
  for (const p of all) { out.set(p, at); at += p.length; }
  return out;
}
function base64(bytes) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let s = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
    s += A[n >> 18 & 63] + A[n >> 12 & 63] + (i + 1 < bytes.length ? A[n >> 6 & 63] : '=') + (i + 2 < bytes.length ? A[n & 63] : '=');
  }
  return s;
}

/** The workbook of workbookSheets(), base64-encoded, for a Convert to File "toBinary" node. */
function xlsxBase64(sheets) {
  const isFindings = (sh) => sh.header.join('\u0000') === FINDING_HEADER.join('\u0000'); // by content: sheets may be copies
  const cell = (v, r, c, style) => (v === '' || v === null ? '' : `<c r="${colName(c)}${r}"${style ? ` s="${style}"` : ''}${typeof v === 'number'
    ? `><v>${v}</v></c>` : ` t="inlineStr"><is><t xml:space="preserve">${xmlEsc(v)}</t></is></c>`}`); // no empty cells
  const sheetXml = (sh) => {
    const last = colName(sh.header.length - 1), n = Math.max(sh.rows.length + 1, 2);
    // style 1: header; 2: finding rows, wrapped and top-aligned for the long texts
    const body = isFindings(sh) ? 2 : 0, st = colName(FINDING_HEADER.indexOf('Status'));
    const rows = [sh.header, ...sh.rows].map((r, i) => `<row r="${i + 1}">${r.map((v, c) => cell(v, i + 1, c, i === 0 ? 1 : body)).join('')}</row>`).join('');
    const status = isFindings(sh) ? `<dataValidations count="1"><dataValidation type="list" allowBlank="1" sqref="${st}2:${st}${n + 200}"><formula1>"To do,In progress,Done,Accepted"</formula1></dataValidation></dataValidations>` : '';
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
      + '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
      + `<cols>${sh.widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('')}</cols>`
      + `<sheetData>${rows}</sheetData><autoFilter ref="A1:${last}${n}"/>${status}</worksheet>`;
  };
  const quoted = (name) => `'${name.replace(/'/g, "''")}'`;
  const files = [
    ['[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
      + '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
      + '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
      + sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('') + '</Types>'],
    ['_rels/.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
    ['xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
      + `<sheets>${sheets.map((sh, i) => `<sheet name="${xmlEsc(sh.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')}</sheets>`
      + `<definedNames>${sheets.map((sh, i) => `<definedName name="_xlnm._FilterDatabase" localSheetId="${i}" hidden="1">${xmlEsc(quoted(sh.name))}!$A$1:$${colName(sh.header.length - 1)}$${Math.max(sh.rows.length + 1, 2)}</definedName>`).join('')}</definedNames></workbook>`],
    ['xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('')
      + `<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
      + '<fonts count="2"><font><sz val="11"/><name val="Aptos"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Aptos"/></font></fonts>'
      + '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF250F6B"/></patternFill></fill></fills>'
      + '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
      + '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
      + '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
      + '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center"/></xf>'
      + '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>'
      + '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'],
    ...sheets.map((sh, i) => [`xl/worksheets/sheet${i + 1}.xml`, sheetXml(sh)]),
  ];
  return base64(zipStored(files.map(([name, xml]) => ({name, data: utf8(xml)}))));
}

function email(result, runs) {
  const m = result.meta, g = result.scores.global, sev = result.stats.open_by_severity;
  const prev = runs && runs.length > 1 ? runs[runs.length - 2] : null;
  const delta = (sv) => (prev ? ` <span style="color:#565273">(${signed(sev[sv] - ((prev.open_by_severity || {})[sv] || 0))})</span>` : '');
  const score = g.score === null ? 'n/a' : pyG(g.score) + '/100';
  const subject = `n8n security review — ${m.client} (${m.instance_id}) — ${score}, ${g.band_label}`;
  const top = result.stats.top_findings.map((t) => `<li><strong>${escHtml(t.severity)}</strong> — ${escHtml(t.title)} <span style="color:#565273">(${escHtml(t.scope)})</span></li>`).join('');
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;color:#0B0A14;max-width:640px">
<p>${runs ? 'Weekly n8n' : 'n8n'} security review of <strong>${escHtml(m.client)}</strong>, instance <strong>${escHtml(m.instance_id)}</strong>, run ${escHtml(m.generated_at.slice(0, 10))}.</p>
<p style="font-size:20px;margin:16px 0"><strong>${score}</strong> · ${escHtml(g.band_label)}${g.cap_reason ? ` <span style="color:#9A3A00">(held: ${escHtml(g.cap_reason)})</span>` : ''}</p>
<p>Open findings: ${result.stats.open_total}${prev ? ` <span style="color:#565273">(${signed(result.stats.open_total - prev.open_total)} since ${escHtml(prev.run_at.slice(0, 10))})</span>` : ''}</p>
<ul>${SEV_ORDER_R.map((sv) => `<li>${cap1(sv)}: ${sev[sv]}${delta(sv)}</li>`).join('')}</ul>
${top ? `<p>Highest-severity findings:</p><ol>${top}</ol>` : ''}
<p>The full report is attached (open it in a browser).${runs ? ' The findings spreadsheet and the run history are in the SharePoint review folder.' : ' The findings spreadsheet is attached too, as a working base for the teams fixing them.'}</p>
<p style="color:#565273;font-size:12px">Confidential — describes exploitable weaknesses in a production system. ${g.not_assessed} control point(s) could not be assessed and are not evidence of compliance.</p>
</div>`;
  return {subject, html};
}
