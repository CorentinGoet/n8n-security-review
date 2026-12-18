"""Report builder — a self-contained, Wavestone-branded HTML report, and an optional
two-sheet findings spreadsheet.

Self-contained on purpose: Poppins and the logotype are embedded, charts are inline SVG,
nothing loads from a network. A security report is forwarded, archived and reopened long
after the engagement; it has to render offline and it must not beacon anywhere when opened.

Chart colours were validated with the dataviz palette validator against white:
  * donut  green-700 / ws-red / ink-400 — separation and contrast pass; the grey deliberately
           reads as colourless because "not assessed" is an absence, not a state
  * bars   violet-400 — passes every check (Vibrant Blue sits just outside the lightness band,
           so it stays on titles)
  * severity is NOT a colour-encoded series: red->amber cannot clear the separation floor, so
           severity is carried by a text label on a tinted pill (every pill text >= 6:1)
"""
from __future__ import annotations

import base64
import html
import re
from pathlib import Path
from typing import Any

from ..analyzer.scoring import SEV_ORDER

ASSETS = Path(__file__).parent / "assets"
SEV = {  # tint background, text (all >= 6:1 on their tint), accent dot
    "critical": ("#FFE4E9", "#B0001F", "#FF2A49"),
    "high":     ("#FFEADB", "#9A3A00", "#E8622A"),
    "medium":   ("#FFF4D6", "#7A5600", "#FFCA4A"),
    "low":      ("#EEEDF5", "#565273", "#807C99"),
}
C_PASS, C_FAIL, C_NA, C_BAR = "#027835", "#FF2A49", "#807C99", "#5C32E2"


def esc(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _b64(p: Path) -> str:
    return base64.b64encode(p.read_bytes()).decode()


def _svg(name: str) -> str:
    s = (ASSETS / name).read_text(encoding="utf-8")
    s = re.sub(r"<\?xml[^>]*\?>", "", s)
    return re.sub(r'\sid="artwork"', "", s).strip()


# --------------------------------------------------------------------------- charts
def donut(passing: int, failing: int, na: int, size: int = 150) -> str:
    total = passing + failing + na
    if not total:
        return '<p class="empty">No control could be scored.</p>'
    r, c = size / 2 - 14, size / 2
    circ = 2 * 3.141592653589793 * r
    segs = [(passing, C_PASS, "Passing"), (na, C_NA, "Not assessed"), (failing, C_FAIL, "Failing")]
    off, arcs = 0.0, []
    for n, col, label in segs:
        if not n:
            continue
        frac = n / total
        ln = max(circ * frac - 2, 0.5)  # 2px surface gap between segments
        arcs.append(f'<circle cx="{c}" cy="{c}" r="{r:.2f}" fill="none" stroke="{col}" stroke-width="14" '
                    f'stroke-dasharray="{ln:.2f} {circ - ln:.2f}" stroke-dashoffset="{-circ * off:.2f}" '
                    f'transform="rotate(-90 {c} {c})"><title>{label}: {n} of {total}</title></circle>')
        off += frac
    pct = round(passing / (passing + failing) * 100) if passing + failing else 0
    return (f'<svg class="donut" viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" '
            f'aria-label="{passing} of {passing + failing} assessed controls passing">{"".join(arcs)}'
            f'<text x="{c}" y="{c - 1}" text-anchor="middle" class="d-big">{pct}%</text>'
            f'<text x="{c}" y="{c + 17}" text-anchor="middle" class="d-small">controls pass</text></svg>')


def hbars(rows: list[tuple[str, int]], width: int = 560) -> str:
    """Single-series horizontal bars with direct value labels. One hue — identity is the row label."""
    if not rows:
        return '<p class="empty">No open finding.</p>'
    mx = max(v for _, v in rows) or 1
    bar_h, gap = 16, 12
    label_w = int(min(max(len(l) for l, _ in rows) * 7.4 + 18, 300))
    plot = width - label_w - 44
    h = len(rows) * (bar_h + gap)
    out = [f'<svg class="bars" viewBox="0 0 {width} {h}" width="100%" role="img" '
           f'aria-label="Open findings by category">']
    for i, (label, v) in enumerate(rows):
        y = i * (bar_h + gap)
        w = max(plot * v / mx, 3)
        out.append(f'<text x="{label_w - 12}" y="{y + bar_h - 3}" text-anchor="end" class="b-lab">{esc(label)}</text>'
                   f'<path d="M{label_w},{y} h{w - 4:.1f} a4,4 0 0 1 4,4 v{bar_h - 8} a4,4 0 0 1 -4,4 h-{w - 4:.1f} z" '
                   f'fill="{C_BAR}"><title>{esc(label)}: {v}</title></path>'
                   f'<text x="{label_w + w + 8:.1f}" y="{y + bar_h - 3}" class="b-val">{v}</text>')
    out.append("</svg>")
    return "".join(out)


def minibar(score: float | None) -> str:
    if score is None:
        return '<span class="muted">n/a</span>'
    return (f'<span class="mini"><span class="mini-t"><span class="mini-f" style="width:{score:.0f}%"></span></span>'
            f'<span class="mini-v">{score:g}</span></span>')


# --------------------------------------------------------------------------- pieces
def sev_pill(sev: str) -> str:
    bg, fg, _ = SEV.get(sev, SEV["low"])
    return f'<span class="pill" style="background:{bg};color:{fg}">{esc(sev)}</span>'


def sev_tiles(by_sev: dict) -> str:
    return '<div class="tiles">' + "".join(
        f'<div class="tile"><div class="tile-n">{by_sev.get(s, 0)}</div>'
        f'<div class="tile-l"><span class="dot" style="background:{SEV[s][2]}"></span>{s.capitalize()}</div></div>'
        for s in SEV_ORDER) + "</div>"


def evidence_html(ev: dict) -> str:
    if not ev:
        return ""
    hidden = {"tainted", "taint_origin", "reaches_dangerous_node"}
    rows = []
    for k, v in ev.items():
        if k in hidden or v is None or v == "" or v == [] or v == {}:
            continue
        if isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v):
            val = " ".join(f"<code>{esc(x)}</code>" for x in v[:25]) + (f' <span class="muted">+{len(v) - 25} more</span>' if len(v) > 25 else "")
        elif isinstance(v, list) and all(isinstance(x, dict) for x in v):
            val = "".join('<div class="evrow">' + " · ".join(f'<span class="muted">{esc(k2.replace("_", " "))}</span> {esc(v2)}'
                                                          for k2, v2 in x.items() if v2 not in (None, "", [])) + "</div>" for x in v[:20])
        elif isinstance(v, dict):
            val = "".join(f'<div class="evrow"><span class="muted">{esc(k2.replace("_", " "))}</span> {esc(v2)}</div>'
                          for k2, v2 in v.items() if v2 not in (None, "", []))
        elif isinstance(v, bool):
            val = "yes" if v else "no"
        else:
            val = f"<code>{esc(v)}</code>" if len(str(v)) < 90 else esc(v)
        rows.append(f"<tr><th>{esc(k.replace('_', ' '))}</th><td>{val}</td></tr>")
    return f'<table class="ev">{"".join(rows)}</table>' if rows else ""


def finding_card(f: dict) -> str:
    loc = esc(f["scope_name"])
    if f.get("node_name"):
        loc += f' <span class="sep">›</span> {esc(f["node_name"])} <span class="muted mono">{esc(f.get("node_type") or "")}</span>'
    flags = []
    if f.get("tainted"):
        flags.append('<span class="flag">Reachable from an untrusted trigger</span>')
    if f.get("severity_escalated"):
        flags.append(f'<span class="flag">Raised from {esc(f["severity_base"])} by reachability or evidence</span>')
    if f.get("detection") == "llm" or (f.get("evidence") or {}).get("reviewed_by") == "AI":
        flags.append(f'<span class="flag">AI-assisted · {esc(f.get("confidence"))} confidence</span>')
    elif f.get("confirmed_by_ai"):
        flags.append('<span class="flag">Confirmed by AI review</span>')
    if f.get("informational"):
        flags.append('<span class="flag">Informational — not scored</span>')
    if f.get("warning_only"):
        flags.append('<span class="flag">Inventory — not scored</span>')
    if f.get("status") == "accepted":
        ex = f.get("exception") or {}
        flags.append(f'<span class="flag">Accepted risk until {esc(ex.get("expires_at"))}</span>')
    doc = f'<a href="{esc(f["doc_url"])}" target="_blank" rel="noopener noreferrer">n8n documentation</a>' if f.get("doc_url") else ""
    return f'''<article class="finding" data-sev="{esc(f['severity'])}">
  <header><div class="f-top">{sev_pill(f["severity"])}<span class="tag">{esc(f["category"])}</span>
    <span class="muted mono">{esc(f["rule_id"])}</span></div>
    <h4>{esc(f["title"])}</h4><div class="loc">{loc}</div>
    {('<div class="flags">' + "".join(flags) + "</div>") if flags else ""}</header>
  {('<p class="about">' + esc(f["background"]) + '</p>') if f.get("background") else ""}
  <div class="f-body">
    <div class="f-sec"><div class="f-k">Current configuration</div>{evidence_html(f.get("evidence") or {}) or '<p class="muted">See the control condition.</p>'}</div>
    <div class="f-sec"><div class="f-k">Impact</div><p>{esc(f["impact"])}</p></div>
    <div class="f-sec"><div class="f-k">How to fix it</div><p>{esc(f["remediation"])}</p><p class="ref">{doc}</p></div>
  </div>
</article>'''


def findings_block(findings: list[dict], empty: str) -> str:
    if not findings:
        return f'<p class="empty">{esc(empty)}</p>'
    order = sorted(findings, key=lambda f: (bool(f.get("warning_only") or f.get("informational")),
                                            SEV_ORDER.index(f["severity"]), f["title"]))
    return "".join(finding_card(f) for f in order)


def score_panel(label: str, s: dict, open_findings: list[dict]) -> str:
    by_sev = {sv: sum(1 for f in open_findings if f["severity"] == sv) for sv in SEV_ORDER}
    cap = ""
    if s.get("cap_reason"):
        cap = (f'<div class="callout">Grade held at <strong>{esc(s["band_label"])}</strong> because of '
               f'{esc(s["cap_reason"])}. The score itself is shown unchanged.</div>')
    return f'''<div class="card score">
  <div class="score-main"><div class="eyebrow">{esc(label)}</div>
    <div class="hero">{'n/a' if s.get('score') is None else f"{s['score']:g}"}<span class="of">/100</span></div>
    <span class="grade grade-{esc(s.get('band') or 'none')}">{esc(s.get('band_label'))}</span></div>
  <div class="score-chart">{donut(s.get('pass', 0), s.get('fail', 0), s.get('not_assessed', 0))}
    <div class="legend"><span><i style="background:{C_PASS}"></i>{s.get('pass', 0)} passing</span>
      <span><i style="background:{C_FAIL}"></i>{s.get('fail', 0)} failing</span>
      <span><i style="background:{C_NA}"></i>{s.get('not_assessed', 0)} not assessed</span></div></div>
  <div class="score-sev"><div class="eyebrow">Open findings by severity</div>{sev_tiles(by_sev)}
    <p class="note-sm">Inventory and informational items are listed but not counted here, as they are not scored.</p></div>
</div>{cap}'''


def _wf_row(w: dict) -> str:
    inactive = ' <span class="tag tag-sm">inactive</span>' if not w.get("active") else ""
    sev = "".join(f'{sev_pill(sv)}<span class="cnt">{w["findings"]["by_severity"][sv]}</span>'
                  for sv in SEV_ORDER if w["findings"]["by_severity"].get(sv)) or '<span class="muted">—</span>'
    return (f'<tr><td><a href="#wf-{esc(w["workflow_id"])}">{esc(w["workflow_name"])}</a>{inactive}</td>'
            f'<td>{minibar(w["score"])}</td><td>{esc(w["band_label"])}</td><td>{sev}</td>'
            f'<td>{"yes" if w["untrusted_trigger_types"] else "no"}</td></tr>')


def _top_list(top: list) -> str:
    if not top:
        return '<li class="muted">No open finding.</li>'
    return "".join(f'<li>{sev_pill(t["severity"])}<span>{esc(t["title"])}</span>'
                   f'<span class="muted">{esc(t["scope"])}</span></li>' for t in top)


def _paras(text: str) -> str:
    return "".join(f"<p>{esc(p)}</p>" for p in (text or "").split("\n\n") if p.strip())


# --------------------------------------------------------------------------- page
def render(result: dict, catalog: dict) -> str:
    m = result["meta"]
    s = result["scores"]
    fnd = result["findings"]
    live = [f for f in fnd if f.get("status", "open") in ("open", "accepted")]
    scored_open = [f for f in live if f.get("status", "open") == "open"
                   and not f.get("warning_only") and not f.get("informational")]
    plat = [f for f in live if f["scope_type"] == "platform"]
    by_cat = [(d["category"], d["count"]) for d in result.get("by_category", [])][:10]
    v = m.get("version") or {}
    adv = m.get("advisory_summary") or {}
    ai = m["ai"]
    date = m["generated_at"][:10]
    cat_titles = {c["rule_id"]: c["title"] for c in catalog["controls"]}

    # --- fonts & logos
    fonts = "".join(
        f"@font-face{{font-family:'Poppins';font-style:normal;font-weight:{w};font-display:swap;"
        f"src:url(data:font/woff2;base64,{_b64(ASSETS / 'fonts' / f'poppins-{w}.woff2')}) format('woff2')}}"
        for w in (400, 500, 600))
    logo_white = _svg("wavestone-logotype-white.svg").replace("<svg", '<svg class="logo" role="img" aria-label="Wavestone"', 1)
    line_dark = ('<svg class="lines" viewBox="0 0 1280 420" preserveAspectRatio="none" aria-hidden="true">'
                 '<path d="M0 150 C 0 150, 666 400, 1280 40" stroke="#04F06A" stroke-width="2.6" fill="none" stroke-linecap="round"/>'
                 '<path d="M417 400 C 417 400, 707 80, 1280 150" stroke="#FFFFFF" stroke-opacity=".9" stroke-width="2.6" fill="none" stroke-linecap="round"/></svg>')

    # --- scope & coverage
    ai_line = (f"Run on deployment <code>{esc(ai.get('deployment'))}</code> — {ai['stats']['responded']} of "
               f"{ai['stats']['requested']} node reviews completed, {ai['stats']['dropped_unknown_rule']} out-of-scope answers "
               f"discarded, {ai['stats']['injection_attempts']} manipulation attempt(s) observed."
               if ai["enabled"] else f"Not run — {esc(ai.get('reason'))}. AI-only controls are counted as not assessed.")
    failed = "".join(f"<li><code>{esc(e['endpoint'])}</code> — {esc(e['status'])} {esc((e.get('reason') or '')[:120])}</li>"
                     for e in m.get("failed_endpoints") or [])
    scope_rows = [
        ("n8n instance", f"<code>{esc(m.get('n8n_source'))}</code>"),
        ("Version", f"{esc(v.get('installed') or 'unknown')} "
                    f"<span class='muted'>(latest {esc(v.get('latest') or 'unknown')}"
                    f"{', released ' + str(v.get('age_days')) + ' days ago' if v.get('age_days') is not None else ''})</span>"),
        ("Licence edition", f"{esc(m.get('edition'))} <span class='muted'>— {esc(m.get('edition_source'))}</span>"),
        ("Platform configuration", esc(m.get("platform_source"))),
        ("Probe vantage point", esc(m.get("vantage"))),
        ("Control points excluded", ("; ".join(f"<code>{esc(i['rule_id'])}</code> {esc(i['title'])}" for i in m.get("ignored") or [])
                                     or "None") + (f" <span class='muted'>— not in the catalog, so nothing was excluded for: "
                                                   f"{esc(', '.join(m['ignored_unknown']))}</span>" if m.get("ignored_unknown") else "")),
        ("AI-assisted review", ai_line),
        ("Redaction", f"{m['redaction']['values_redacted']} secret value(s) replaced in this report"
                      + (f"; {m['redaction']['ai_values_redacted']} value(s) — secrets, addresses and internal hosts — "
                         "replaced before any content was sent to the AI service" if ai["enabled"] else "")),
    ]
    scope_tbl = "".join(f"<tr><th>{k}</th><td>{v_}</td></tr>" for k, v_ in scope_rows)

    na_rows = "".join(
        f"<tr><td class='mono'>{esc(n['rule_id'])}</td><td>{esc(cat_titles.get(n['rule_id'], ''))}</td>"
        f"<td>{'Platform' if n['scope_id'] == 'platform' else esc(next((w['workflow_name'] for w in result['per_workflow'] if w['workflow_id'] == n['scope_id']), n['scope_id']))}</td>"
        f"<td class='muted'>{esc(n['reason'])}</td></tr>"
        for n in result.get("not_assessed", []) if n["reason"] != "no node of an applicable type in this workflow")

    adv_rows = "".join(f"<tr><td>{sev_pill(a['cvss_band'] if a['cvss_band'] in SEV else 'low')}</td>"
                       f"<td class='mono'>{esc(a['id'])}</td><td>{esc(', '.join(a['cve']))}</td>"
                       f"<td>{esc(a['cvss_score'])}</td><td>{esc(a['summary'])}</td>"
                       f"<td>{esc(', '.join(a['fixed_versions']))}</td></tr>"
                       for a in (result.get("advisories") or []))

    # --- workflows
    wf_rows = "".join(_wf_row(w) for w in result["per_workflow"])
    wf_sections = []
    for w in result["per_workflow"]:
        wl = [f for f in live if f["scope_id"] == w["workflow_id"]]
        owner = next((f.get("owner_email") for f in wl if f.get("owner_email")), None)
        trig = ""
        if w["untrusted_trigger_types"]:
            trig = (f'<div class="callout callout-info">Can be triggered by input from outside the instance '
                    f'({esc(", ".join(sorted(set(t.split(".")[-1] for t in w["untrusted_trigger_types"]))))})'
                    f'{", and that input reaches a node able to run code, system commands, SQL or file operations" if w["reaches_dangerous_node"] else ""}. '
                    f'Findings on reachable nodes are graded higher for that reason.</div>')
        wf_sections.append(f'''<section class="wf" id="wf-{esc(w['workflow_id'])}">
  <div class="wf-head"><div><div class="eyebrow">Workflow</div><h3>{esc(w['workflow_name'])}</h3>
    <div class="muted">Owner {esc(owner or 'not attributed')} · project {esc(w.get('project_name') or '—')} · {w['node_count']} nodes · {'active' if w.get('active') else 'inactive'}</div></div>
    <div class="wf-score">{minibar(w['score'])}<span class="grade grade-{esc(w.get('band') or 'none')}">{esc(w['band_label'])}</span></div></div>
  {trig}{('<div class="callout">Grade held at ' + esc(w['band_label']) + ' because of ' + esc(w['cap_reason']) + '.</div>') if w.get('cap_reason') else ''}
  {findings_block(wl, 'No finding for this workflow.')}
</section>''')

    top_list = _top_list(result['stats']['top_findings'])
    summary_paras = _paras(result['exec_summary']['text'])
    body = f'''
<header class="cover">
  <div class="wrap cover-in">
    <div class="cover-top">{logo_white}<span class="conf">Confidential</span></div>
    <div class="eyebrow on-dark">Cybersecurity · Configuration review</div>
    <h1>n8n security <span class="kw">review</span></h1>
    <p class="cover-sub">{esc(m['client'])}</p>
    <dl class="cover-meta"><div><dt>Instance</dt><dd>{esc(m['instance_id'])}</dd></div>
      <div><dt>Date</dt><dd>{esc(date)}</dd></div>
      <div><dt>Overall score</dt><dd>{'n/a' if s['global']['score'] is None else f"{s['global']['score']:g}/100"} · {esc(s['global']['band_label'])}</dd></div></dl>
  </div>
  <div class="lines-band">{line_dark}</div>
</header>
<nav class="toc wrap"><a href="#summary">Summary</a><a href="#platform">Platform</a><a href="#workflows">Workflows</a><a href="#scope">Scope &amp; method</a></nav>
<main class="wrap">
<section id="summary">
  <div class="eyebrow">01</div><h2>Executive summary</h2>
  <div class="card prose">{summary_paras}
    <p class="note-sm">{'Written by the AI model from figures computed by the review — the model narrates, it does not count.' if result['exec_summary']['source'] == 'ai' else 'Generated from the figures computed by the review.'}</p></div>
  {score_panel('Overall security score', s['global'], scored_open)}
  <div class="grid2">
    <div class="card"><div class="eyebrow">Where the open findings are</div><h3 class="h3-sm">Open findings by category</h3>{hbars(by_cat)}</div>
    <div class="card"><div class="eyebrow">Priorities</div><h3 class="h3-sm">Highest-severity findings</h3>
      <ol class="top">{top_list}</ol></div>
  </div>
</section>

<section id="platform">
  <div class="eyebrow">02</div><h2>Platform security</h2>
  <p class="lede">Instance configuration, identity and access, credentials, isolation of user code, logging, and the version in service.</p>
  {score_panel('Platform score', s['platform'], [f for f in scored_open if f['scope_type'] == 'platform'])}
  <div class="filters" data-for="platform">{"".join(f'<button type="button" class="chip" data-sev="{sv}">{sv}</button>' for sv in SEV_ORDER)}<button type="button" class="chip on" data-sev="all">all</button></div>
  <div class="flist" id="flist-platform">{findings_block(plat, 'No platform finding.')}</div>
</section>

<section id="workflows">
  <div class="eyebrow">03</div><h2>Workflow security</h2>
  <p class="lede">Each workflow is analysed as a graph: a node reachable from an untrusted trigger is graded higher than the same node behind a schedule.</p>
  {score_panel('Workflow score: control points passing in every workflow', s['workflows'], [f for f in scored_open if f['scope_type'] == 'workflow'])}
  <div class="card"><div class="eyebrow">Ranking</div><h3 class="h3-sm">Workflows, lowest score first</h3>
    <div class="tw"><table class="tbl"><thead><tr><th>Workflow</th><th>Score</th><th>Grade</th><th>Open findings</th><th>Untrusted trigger</th></tr></thead>
    <tbody>{wf_rows or '<tr><td colspan="5" class="empty">No workflow.</td></tr>'}</tbody></table></div></div>
  {"".join(wf_sections)}
</section>

<section id="scope">
  <div class="eyebrow">04</div><h2>Scope &amp; method</h2>
  <div class="card"><table class="kv">{scope_tbl}</table>
    {('<p class="note-sm">Endpoints that could not be read: </p><ul class="small">' + failed + '</ul>') if failed else ''}</div>
  {('<div class="card"><h3 class="h3-sm">Security advisories affecting the installed version</h3><div class="tw"><table class="tbl"><thead><tr><th>Severity</th><th>Advisory</th><th>CVE</th><th>CVSS</th><th>Summary</th><th>Fixed in</th></tr></thead><tbody>' + adv_rows + '</tbody></table></div>' + (f"<p class='note-sm'>The lowest release clearing every listed advisory is <strong>{esc(adv.get('min_safe_version'))}</strong>.</p>" if adv.get('min_safe_version') else '') + '</div>') if adv_rows else ''}
  <div class="card"><h3 class="h3-sm">How the score works</h3><div class="prose small">
    <p>The score is the share of control points that pass, weighted by the severity of what they detect (critical 10, high 5, medium 2, low 1). Each control point counts once, however many workflows it is checked on: it fails as soon as it has an open finding on the platform or on at least one workflow, and its weight then uses the worst effective severity found. The overall score applies this to every control point of the catalog; the platform and workflow scores to their own control points, and each workflow's score to that workflow alone.</p>
    <p>Controls that could not be assessed are excluded from both sides of the calculation: they neither help nor hurt the score, and they are not evidence of compliance. While a critical finding is open, the grade is capped at <em>Needs attention</em> whatever the arithmetic says.</p>
    <p>Severity is contextual in the workflows: node types able to run code, commands, SQL or file operations are graded higher when data from an untrusted trigger (webhook, form, chat, MCP, email, or an unrestricted sub-workflow call) can reach them.</p></div></div>
  {('<details class="card"><summary><h3 class="h3-sm">Control points not assessed (' + str(na_rows.count('<tr>')) + ')</h3></summary><div class="tw"><table class="tbl"><thead><tr><th>Control</th><th>Title</th><th>Scope</th><th>Reason</th></tr></thead><tbody>' + na_rows + '</tbody></table></div></details>') if na_rows else ''}
</section>
</main>
<footer class="foot"><div class="wrap foot-in">{logo_white}
  <p>This document describes exploitable weaknesses in a production system. It is confidential and intended for the security team of {esc(m['client'])}.</p>
  <p class="mono">Generated {esc(m['generated_at'])} · control catalog {esc(m['catalog_version'])} · scoring policy {esc(m['policy_version'])}</p></div></footer>'''

    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; script-src 'unsafe-inline'">
<title>n8n security review — {esc(m['client'])}</title>
<style>{fonts}{CSS}</style></head><body>{body}<script>{JS}</script></body></html>'''


CSS = r"""
:root{color-scheme:light;--vb:#451DC7;--db:#250F6B;--eg:#04F06A;--ink:#0B0A14;--ink7:#2A2740;--ink5:#565273;--ink4:#807C99;
--ink3:#B7B4C9;--ink2:#DCDAE8;--ink1:#EEEDF5;--ink05:#F6F5FB;--v025:#EDE8FC;--r:18px;
--sh:0 2px 8px rgba(37,15,107,.08);--grad:linear-gradient(120deg,#250F6B 0%,#321A8E 45%,#451DC7 100%)}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:#fff;color:#000;font:400 15px/1.6 Poppins,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1120px;margin:0 auto;padding:0 clamp(16px,4vw,48px)}
a{color:var(--vb)}code{font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--ink05);padding:1px 5px;border-radius:4px;color:var(--ink7);overflow-wrap:anywhere}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}.muted{color:var(--ink5)}
.eyebrow{font:600 12px/1 Poppins,sans-serif;letter-spacing:.12em;text-transform:uppercase;color:var(--vb);margin-bottom:10px}
.cover{position:relative;overflow:hidden;background:var(--grad);color:#fff;padding:36px 0 0}
.lines-band{height:120px;margin-top:28px}.cover .lines{display:block;width:100%;height:100%}
.cover-in{position:relative}.cover-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:72px}
.logo{height:26px;width:auto}.conf{font:600 11px/1 Poppins;letter-spacing:.12em;text-transform:uppercase;border:1px solid rgba(255,255,255,.45);padding:7px 12px;border-radius:999px}
.eyebrow.on-dark{color:var(--eg)}
.cover h1{font:600 clamp(36px,6vw,64px)/1.04 Poppins;letter-spacing:-.02em;margin:0 0 14px;max-width:760px}.kw{color:var(--eg)}
.cover-sub{font:500 20px/1.3 Poppins;margin:0 0 40px;color:#fff;opacity:.92}
.cover-meta{display:flex;flex-wrap:wrap;gap:12px 40px;margin:0}.cover-meta dt{font:600 11px/1 Poppins;letter-spacing:.12em;text-transform:uppercase;opacity:.7;margin-bottom:6px}
.cover-meta dd{margin:0;font:500 16px/1.2 Poppins}
.toc{display:flex;flex-wrap:wrap;gap:6px 26px;padding-top:22px;padding-bottom:22px;border-bottom:1px solid var(--ink2)}
.toc a{font:600 13px/1 Poppins;color:var(--db);text-decoration:none;letter-spacing:.02em}.toc a:hover{color:var(--vb)}
section{padding:56px 0 8px}h2{font:600 clamp(26px,3.4vw,36px)/1.15 Poppins;color:var(--vb);letter-spacing:-.01em;margin:0 0 10px}
h3{font:600 22px/1.25 Poppins;color:var(--db);margin:0 0 6px}.h3-sm{font-size:17px;margin-bottom:14px}
.lede{color:var(--ink5);max-width:760px;margin:0 0 20px}
.card{background:#fff;border:1px solid var(--ink2);border-radius:var(--r);box-shadow:var(--sh);padding:24px;margin:18px 0}
.prose p{margin:0 0 12px;max-width:820px}.small{font-size:13.5px}.note-sm{font-size:12px;color:var(--ink5);margin:10px 0 0}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px}.grid2 .card{margin:0}
.score{display:grid;grid-template-columns:minmax(180px,1fr) auto minmax(260px,1.2fr);gap:28px;align-items:center}
@media(max-width:860px){.score{grid-template-columns:1fr}}
.hero{font:600 64px/1 Poppins;letter-spacing:-.03em;color:var(--db)}.hero .of{font-size:20px;color:var(--ink4);font-weight:500;margin-left:4px}
.grade{display:inline-block;margin-top:12px;font:600 12px/1 Poppins;letter-spacing:.08em;text-transform:uppercase;padding:7px 12px;border-radius:999px;background:var(--ink1);color:var(--ink7)}
.grade-good{background:#CAFEE0;color:#027835}.grade-acceptable{background:var(--v025);color:var(--vb)}
.grade-needs_attention{background:#FFEADB;color:#9A3A00}.grade-poor{background:#FFE4E9;color:#B0001F}
.score-chart{display:flex;flex-direction:column;align-items:center}.donut .d-big{font:600 24px Poppins;fill:var(--db)}.donut .d-small{font:500 10.5px Poppins;fill:var(--ink4)}
.legend{display:flex;flex-wrap:wrap;justify-content:center;gap:6px 14px;font-size:12px;color:var(--ink5);margin-top:10px}
.legend span{display:inline-flex;align-items:center;gap:6px}.legend i{width:9px;height:9px;border-radius:50%;display:inline-block}
.tiles{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.tile{background:var(--ink05);border:1px solid var(--ink1);border-radius:12px;padding:12px 14px}
.tile-n{font:600 26px/1.05 Poppins;color:var(--db)}.tile-l{display:flex;align-items:center;gap:7px;font-size:12.5px;color:var(--ink5);margin-top:4px}
.dot{width:8px;height:8px;border-radius:50%;flex:none}
.callout{border-left:3px solid #E8622A;background:#FFF7F1;padding:12px 16px;border-radius:0 10px 10px 0;margin:14px 0;font-size:14px}
.callout-info{border-left-color:var(--vb);background:var(--v025)}
.bars .b-lab{font:500 12.5px Poppins;fill:var(--ink7)}.bars .b-val{font:600 12.5px Poppins;fill:var(--db)}
.top{list-style:none;padding:0;margin:0}.top li{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;align-items:center;padding:10px 0;border-bottom:1px solid var(--ink1)}
.top li:last-child{border-bottom:none}.top li .muted{grid-column:2;font-size:12.5px}
.pill{display:inline-block;font:600 11px/1 Poppins;letter-spacing:.06em;text-transform:uppercase;padding:5px 10px;border-radius:999px;white-space:nowrap}
.tag{display:inline-block;font:600 11px/1 Poppins;letter-spacing:.04em;text-transform:uppercase;padding:5px 10px;border-radius:999px;background:var(--v025);color:var(--vb)}
.tag-sm{font-size:10px;padding:3px 8px;background:var(--ink1);color:var(--ink5)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:26px 0 6px}
.chip{font:600 11.5px/1 Poppins;letter-spacing:.06em;text-transform:uppercase;padding:8px 14px;border-radius:999px;border:1px solid var(--ink3);background:#fff;color:var(--ink7);cursor:pointer}
.chip.on{background:var(--db);color:#fff;border-color:var(--db)}.chip:focus-visible{outline:none;box-shadow:0 0 0 3px rgba(69,29,199,.35)}
.finding{border:1px solid var(--ink2);border-radius:14px;margin:14px 0;background:#fff;overflow:hidden;box-shadow:var(--sh)}
.finding header{padding:18px 22px 14px;border-bottom:1px solid var(--ink1)}
.f-top{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px}
.finding h4{font:600 17px/1.35 Poppins;color:var(--db);margin:0 0 4px}.loc{font-size:13.5px;color:var(--ink7)}.sep{color:var(--ink4);padding:0 2px}
.flags{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}.flag{font-size:11.5px;color:var(--vb);background:var(--v025);padding:3px 9px;border-radius:6px}
.about{margin:0;padding:14px 22px;font-size:14px;line-height:1.55;color:var(--ink7);background:var(--ink05);border-bottom:1px solid var(--ink1)}
.f-body{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0}
@media(max-width:860px){.f-body{grid-template-columns:1fr}}
.f-sec{padding:16px 22px;border-right:1px solid var(--ink1);min-width:0}.f-sec:last-child{border-right:none}
@media(max-width:860px){.f-sec{border-right:none;border-bottom:1px solid var(--ink1)}}
.f-k{font:600 11px/1 Poppins;letter-spacing:.1em;text-transform:uppercase;color:var(--vb);margin-bottom:10px}
.f-sec p{margin:0 0 8px;font-size:14px}.ref{font-size:13px}
.ev{border-collapse:collapse;width:100%;font-size:12.5px}.ev th{text-align:left;font-weight:500;color:var(--ink5);padding:3px 10px 3px 0;vertical-align:top;white-space:nowrap}
.ev td{padding:3px 0;overflow-wrap:anywhere}.ev td code{display:inline-block;margin:0 4px 4px 0}
.evrow{padding:2px 0;font-size:12.5px}.blk{display:block;white-space:pre-wrap;max-height:180px;overflow:auto;padding:6px 8px}
.tw{overflow-x:auto}.tbl{width:100%;border-collapse:collapse;font-size:13.5px;min-width:560px}
.tbl th{text-align:left;font:600 11px/1 Poppins;letter-spacing:.08em;text-transform:uppercase;color:var(--ink5);padding:10px;border-bottom:1px solid var(--ink3)}
.tbl td{padding:11px 10px;border-bottom:1px solid var(--ink1);vertical-align:middle}.tbl tr:last-child td{border-bottom:none}
.cnt{margin:0 10px 0 5px;font-weight:600;color:var(--db)}
.kv{width:100%;border-collapse:collapse;font-size:14px}.kv th{text-align:left;width:220px;font-weight:600;color:var(--db);padding:9px 16px 9px 0;vertical-align:top}
.kv td{padding:9px 0;border-bottom:1px solid var(--ink1)}
.mini{display:inline-flex;align-items:center;gap:8px}.mini-t{width:84px;height:8px;background:var(--ink1);border-radius:4px;overflow:hidden;display:inline-block}
.mini-f{display:block;height:100%;background:#5C32E2;border-radius:4px}.mini-v{font-weight:600;color:var(--db);font-size:13px;min-width:30px}
.wf{border-top:1px solid var(--ink2);padding-top:34px;margin-top:34px}
.wf-head{display:flex;flex-wrap:wrap;justify-content:space-between;gap:16px;align-items:flex-end;margin-bottom:8px}
.wf-score{display:flex;align-items:center;gap:12px}.wf-score .grade{margin-top:0}
.empty{color:var(--ink5);font-style:italic}
details.card summary{cursor:pointer;list-style:none}details.card summary h3{display:inline}
details.card summary::before{content:"+";font:600 18px Poppins;color:var(--vb);margin-right:10px}details[open].card summary::before{content:"−"}
.foot{background:var(--db);color:#fff;margin-top:72px;padding:40px 0}.foot-in p{font-size:12.5px;opacity:.85;margin:14px 0 0}.foot .logo{height:22px}
.hide{display:none!important}
@media print{.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}.toc,.filters{display:none}
.finding,.card{break-inside:avoid;box-shadow:none}section{padding-top:28px}.foot{-webkit-print-color-adjust:exact;print-color-adjust:exact}
details.card>*{display:block}}
"""

JS = r"""
document.querySelectorAll('.filters').forEach(function(bar){
  var list=document.getElementById('flist-'+bar.dataset.for);
  bar.addEventListener('click',function(e){
    var b=e.target.closest('.chip'); if(!b) return;
    bar.querySelectorAll('.chip').forEach(function(c){c.classList.toggle('on',c===b)});
    list.querySelectorAll('.finding').forEach(function(f){
      f.classList.toggle('hide', b.dataset.sev!=='all' && f.dataset.sev!==b.dataset.sev);});
  });
});
"""


# --------------------------------------------------------------------------- xlsx
FINDING_HEADER = ["Vulnerability title", "Vulnerability type", "Scope", "Severity", "Rule", "Node", "Vulnerability details",
                  "Recommendation", "Owner", "Status", "Comment"]
FINDING_WIDTHS = [44, 26, 28, 11, 14, 24, 70, 70, 30, 13, 40]
EV_HIDDEN = {"tainted", "taint_origin", "reaches_dangerous_node"}
OVERVIEW_HEADER = ["Scope", "Critical", "High", "Medium", "Low", "Open findings", "Not scored"]
OVERVIEW_WIDTHS = [58, 11, 11, 11, 11, 15, 13]


def sheet_name(name: str | None, used: set) -> str:
    """A valid, unique Excel sheet name: no []:*?/\\, at most 31 characters."""
    base = re.sub(r"[\[\]:*?/\\]", " ", name or "").strip()[:31] or "Workflow"
    out, n = base, 2
    while out.lower() in used:
        out = f"{base[:31 - len(f' ({n})')]} ({n})"
        n += 1
    used.add(out.lower())
    return out


def _empty(v: Any) -> bool:
    return v is None or v == "" or v == [] or v == {}


def _flat(v: Any) -> str:
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, dict):
        return ", ".join(f"{k.replace('_', ' ')} {_flat(x)}" for k, x in v.items() if not _empty(x))
    if isinstance(v, list):
        return "; ".join(_flat(x) for x in v[:20]) + (f" (+{len(v) - 20} more)" if len(v) > 20 else "")
    return "None" if v is None else str(v)


def details_text(f: dict) -> str:
    """What was found (the evidence, as text), then why it matters."""
    ev = "\n".join(f"{k.replace('_', ' ')}: {_flat(v)}" for k, v in (f.get("evidence") or {}).items()
                   if k not in EV_HIDDEN and not _empty(v))
    ev = ev if len(ev) <= 3000 else ev[:3000] + "…"
    return (f"Found:\n{ev}\n\n" if ev else "") + f"Impact: {f['impact']}"


def recommendation_text(f: dict) -> str:
    return f["remediation"] + (f"\n\nDocumentation: {f['doc_url']}" if f.get("doc_url") else "")


def workbook_sheets(result: dict) -> list[dict]:
    """The spreadsheet: an overview (open findings by severity, the platform then each workflow), the
    platform findings, then one sheet per workflow with findings. "Not scored" counts the rows the
    score leaves out: accepted risks, inventory items and low-confidence AI findings."""
    live = [f for f in result["findings"] if f.get("status", "open") in ("open", "accepted")]

    def counts(fs):
        scored = [f for f in fs if f.get("status", "open") == "open" and not f.get("warning_only") and not f.get("informational")]
        return [sum(f["severity"] == sv for f in scored) for sv in SEV_ORDER] + [len(scored), len(fs) - len(scored)]

    def rows(fs):
        return [[f["title"], f["category"], "platform" if f["scope_type"] == "platform" else f["scope_name"], f["severity"],
                 f["rule_id"], f.get("node_name") or "", details_text(f), recommendation_text(f), f.get("owner_email") or "",
                 "Accepted" if f.get("status") == "accepted" else "To do", ""]
                for f in sorted(fs, key=lambda f: (SEV_ORDER.index(f["severity"]), f["title"]))]

    plat = [f for f in live if f["scope_type"] == "platform"]
    wfs = [(w, [f for f in live if f["scope_type"] == "workflow" and f["scope_id"] == w["workflow_id"]])
           for w in result["per_workflow"]]
    overview = [["Platform", *counts(plat)]] + [[w["workflow_name"] or "", *counts(fs)] for w, fs in wfs]
    overview.append(["Total", *[sum(r[i] for r in overview) for i in range(1, len(OVERVIEW_HEADER))]])
    used = {"overview", "platform"}
    return ([{"name": "Overview", "header": OVERVIEW_HEADER, "rows": overview, "widths": OVERVIEW_WIDTHS},
             {"name": "Platform", "header": FINDING_HEADER, "rows": rows(plat), "widths": FINDING_WIDTHS}]
            + [{"name": sheet_name(w["workflow_name"], used), "header": FINDING_HEADER, "rows": rows(fs), "widths": FINDING_WIDTHS}
               for w, fs in wfs if fs])


def write_xlsx(result: dict, path: Path) -> bool:
    """findings.xlsx, as a working base for the teams fixing things (layout: workbook_sheets)."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
        from openpyxl.worksheet.datavalidation import DataValidation
    except ImportError:
        return False
    wb = Workbook()
    wb.remove(wb.active)
    head_fill, head_font = PatternFill("solid", fgColor="250F6B"), Font(name="Aptos", bold=True, color="FFFFFF")
    for sheet in workbook_sheets(result):
        ws = wb.create_sheet(sheet["name"])
        ws.append(sheet["header"])
        for c in ws[1]:
            c.fill, c.font = head_fill, head_font
            c.alignment = Alignment(vertical="center")
        for r in sheet["rows"]:
            ws.append(r)
            if sheet["header"] == FINDING_HEADER:  # long texts: wrapped, every cell top-aligned
                for c in ws[ws.max_row]:
                    c.alignment = Alignment(vertical="top", wrap_text=True)
        for i, w in enumerate(sheet["widths"], 1):
            ws.column_dimensions[get_column_letter(i)].width = w
        last = get_column_letter(len(sheet["header"]))
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = f"A1:{last}{max(ws.max_row, 2)}"
        if sheet["header"] == FINDING_HEADER:
            dv = DataValidation(type="list", formula1='"To do,In progress,Done,Accepted"', allow_blank=True)
            ws.add_data_validation(dv)
            col = get_column_letter(FINDING_HEADER.index("Status") + 1)
            dv.add(f"{col}2:{col}{max(ws.max_row, 2) + 200}")
    wb.save(path)
    return True
