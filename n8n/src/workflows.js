// Workflow controls — port of n8naudit/analyzer/workflows.py (graph, taint, deterministic rules, AI queue).

const UNTRUSTED_TRIGGERS = new Set(['n8n-nodes-base.webhook', 'n8n-nodes-base.formTrigger', 'n8n-nodes-base.emailReadImap',
  '@n8n/n8n-nodes-langchain.chatTrigger', '@n8n/n8n-nodes-langchain.mcpTrigger']);
const DANGEROUS_NODES = new Set(['n8n-nodes-base.code', 'n8n-nodes-base.function', 'n8n-nodes-base.functionItem',
  'n8n-nodes-base.executeCommand', 'n8n-nodes-base.ssh', 'n8n-nodes-base.readWriteFile', 'n8n-nodes-base.ftp',
  'n8n-nodes-base.postgres', 'n8n-nodes-base.mySql', 'n8n-nodes-base.microsoftSql']);
const DB_NODES = ['n8n-nodes-base.postgres', 'n8n-nodes-base.mySql', 'n8n-nodes-base.microsoftSql', 'n8n-nodes-base.snowflake',
  'n8n-nodes-base.questDb', 'n8n-nodes-base.crateDb', 'n8n-nodes-base.timescaleDb', 'n8n-nodes-base.mongoDb'];
const FS_NODES = ['n8n-nodes-base.readWriteFile', 'n8n-nodes-base.localFileTrigger', 'n8n-nodes-base.ftp', 'n8n-nodes-base.s3', 'n8n-nodes-base.awsS3'];
const CMD_NODES = ['n8n-nodes-base.executeCommand', 'n8n-nodes-base.ssh'];
const CODE_NODES = ['n8n-nodes-base.code', 'n8n-nodes-base.function', 'n8n-nodes-base.functionItem'];
const AGENT_NODES = ['@n8n/n8n-nodes-langchain.agent', '@n8n/n8n-nodes-langchain.chainLlm'];
const BENIGN = new Set(['n8n-nodes-base.set', 'n8n-nodes-base.if', 'n8n-nodes-base.switch', 'n8n-nodes-base.merge',
  'n8n-nodes-base.noOp', 'n8n-nodes-base.stickyNote', 'n8n-nodes-base.dateTime', 'n8n-nodes-base.splitInBatches',
  'n8n-nodes-base.filter', 'n8n-nodes-base.sort', 'n8n-nodes-base.limit', 'n8n-nodes-base.aggregate', 'n8n-nodes-base.itemLists',
  'n8n-nodes-base.removeDuplicates', 'n8n-nodes-base.splitOut', 'n8n-nodes-base.summarize', 'n8n-nodes-base.renameKeys',
  'n8n-nodes-base.manualTrigger', 'n8n-nodes-base.scheduleTrigger', 'n8n-nodes-base.stopAndError', 'n8n-nodes-base.wait',
  'n8n-nodes-base.executeWorkflowTrigger']);
const CODE_BODY_KEYS = new Set(['jsCode', 'pythonCode', 'functionCode']);
const FAMILY = {};
for (const [list, fam] of [[CODE_NODES, 'code'], [DB_NODES, 'db'], [CMD_NODES, 'cmd'], [FS_NODES, 'fs'], [AGENT_NODES, 'agent']])
  for (const t of list) FAMILY[t] = fam;
FAMILY['n8n-nodes-base.httpRequest'] = 'http';
FAMILY['n8n-nodes-base.stickyNote'] = 'sticky';
const FAMILY_PROMPT = {code: 'code_review', db: 'sql_review', cmd: 'command_review', fs: 'filesystem_review',
  http: 'http_review', agent: 'agent_review', sticky: 'secret_detection'};
// Built from pieces so this node's own code does not trip the rules it implements.
const ENV_REF = new RegExp('\\$' + 'env\\b');
const CODE_ENV = new RegExp('process' + '\\.env|os\\.environ|import\\s+os\\b');
const CODE_TLS = new RegExp('rejectUnauthorized\\s*:\\s*false|NODE_TLS_' + 'REJECT_UNAUTHORIZED');
const SYS_PATH = /(^|["'\s=])(\/etc\/|\/root\/|\/proc\/|\/var\/run\/|\/usr\/|~\/\.n8n|\/home\/node\/\.n8n)/;

const isTrigger = (t) => /trigger$/i.test(t || '') || t === 'n8n-nodes-base.webhook';
const uniqSorted = (a) => [...new Set(a)].sort();

function buildGraphs(workflows) {
  return workflows.map((w) => {
    const nodes = or(w.nodes, []);
    const byName = Object.fromEntries(nodes.map((n) => [n.name, n]));
    const fwd = {}, tools = {};
    // n8n keys connections by node NAME. 'main' is data flow; 'ai_tool' attaches a tool to an agent (tool -> agent).
    for (const [src, byType] of Object.entries(or(w.connections, {})))
      for (const [ctype, outputs] of Object.entries(or(byType, {})))
        for (const arr of outputs || []) for (const c of arr || []) {
          if (ctype === 'main') (fwd[src] ||= []).push(c.node);
          else if (ctype === 'ai_tool') (tools[c.node] ||= []).push(src);
        }
    const callerOpen = get(or(w.settings, {}), 'callerPolicy') !== 'workflowsFromAList';
    const untrusted = nodes.filter((n) => UNTRUSTED_TRIGGERS.has(n.type) || (n.type === 'n8n-nodes-base.executeWorkflowTrigger' && callerOpen));
    const tainted = new Set(), depth = {}, origin = {};
    const stack = untrusted.map((n) => [n.name, 0]);
    for (const n of untrusted) origin[n.name] = [n.type];
    while (stack.length) {
      const [name, d] = stack.pop();
      if (tainted.has(name)) continue;
      tainted.add(name); depth[name] = d;
      for (const nxt of fwd[name] || []) {
        origin[nxt] = uniqSorted([...(origin[nxt] || []), ...(origin[name] || [])]);
        if (!tainted.has(nxt)) stack.push([nxt, d + 1]);
      }
    }
    for (const [agent, tnames] of Object.entries(tools)) if (tainted.has(agent)) for (const tn of tnames) {
      tainted.add(tn);
      origin[tn] = uniqSorted([...(origin[tn] || []), ...(origin[agent] || [])]);
      depth[tn] = (depth[agent] ?? 0) + 1;
    }
    const reaches = nodes.some((n) => tainted.has(n.name) && DANGEROUS_NODES.has(n.type));
    const enriched = nodes.map((n) => ({
      id: get(n, 'id'), name: get(n, 'name'), type: n.type || '', disabled: n.disabled === true,
      parameters: or(n.parameters, {}), credentials: or(n.credentials, {}), tainted: tainted.has(n.name),
      taint_origin: origin[n.name] || [], taint_depth: depth[n.name] ?? null, is_trigger: isTrigger(n.type),
      is_benign: BENIGN.has(n.type), is_first_party: /^(n8n-nodes-base\.|@n8n\/)/.test(n.type || ''),
      family: FAMILY[n.type] || 'other',
      agent_tools: (tools[n.name] || []).map((t) => ({name: t, type: get(byName[t], 'type')})),
    }));
    const pick = {};
    for (const k of ['id', 'name', 'active', 'project_name', 'project_type', 'owner_user_id', 'exec_stats']) pick[k] = get(w, k);
    return {...pick, settings: or(w.settings, {}), pin_data: or(w.pin_data, {}), caller_policy_open: callerOpen,
            nodes: enriched, node_count: enriched.length, tainted_count: enriched.filter((n) => n.tainted).length,
            untrusted_trigger_types: untrusted.map((n) => n.type), reaches_dangerous_node: reaches};
  });
}

function evaluateWorkflows(graphs, catalog, policy, facts, coverage) {
  const controls = Object.fromEntries(catalog.controls.filter((c) => c.scope === 'workflow').map((c) => [c.rule_id, c]));
  const T = (n) => policy.thresholds[n].value;
  const raw = [], queue = [];
  const raise = (w, n, rid, ev, confidence = 'high') => {
    if (!(rid in controls)) throw new Error(`workflow rule raised unknown rule_id ${rid}`);
    raw.push({rule_id: rid, workflow: w, node: n, evidence: ev, confidence, detection: controls[rid].detection});
  };
  for (const w of graphs) {
    const st = or(w.exec_stats, {});
    if (w.nodes.some((n) => n.type === 'n8n-nodes-base.executeWorkflowTrigger') && w.caller_policy_open)
      raise(w, null, 'WF-EXP-007', {caller_policy: w.settings.callerPolicy || '(unset)'});
    if ((st.total_window || 0) >= T('workflow_health_min_runs') && (st.error_rate_pct || 0) > T('workflow_error_rate_pct'))
      raise(w, null, 'WF-HEALTH-001', {error_rate_pct: get(st, 'error_rate_pct'), total: get(st, 'total_window'), errors: get(st, 'error_window'),
                                       window_days: get(st, 'window_days'), threshold_pct: T('workflow_error_rate_pct')});
    if (w.active && coverage.exec_stats !== 'none') {
      const last = get(st, 'last_run_at'), days = daysSince(last);
      if (days === null || days > T('workflow_abandonment_days'))
        raise(w, null, 'WF-HEALTH-002', {last_run_at: last, days_since_last_run: days, threshold_days: T('workflow_abandonment_days')});
    }
    if (w.active && !truthy(w.settings.errorWorkflow)) raise(w, null, 'WF-CFG-005', {error_workflow: null});
    for (const [path, v, key] of walk(w.pin_data)) { const hit = scanSecret(v, key); if (hit) raise(w, null, 'WF-CFG-003', {path, match: hit}); }

    for (const n of w.nodes) {
      const p = n.parameters, t = n.type, fam = n.family;
      const ctx = {tainted: n.tainted, taint_origin: n.taint_origin, reaches_dangerous_node: w.reaches_dangerous_node};
      const auth = p.authentication || 'none';
      if (t === 'n8n-nodes-base.webhook') {
        if (auth === 'none') raise(w, n, 'WF-EXP-001', {...ctx, authentication: 'none', path: get(p, 'path'), http_method: p.httpMethod || 'GET'});
        else if (['basicAuth', 'headerAuth'].includes(auth) && (facts.allow_insecure === true || facts.protocol === 'http'))
          raise(w, n, 'WF-EXP-002', {authentication: auth, ...facts});
        if (get(or(p.options, {}), 'allowedOrigins') === '*') raise(w, n, 'WF-EXP-003', {allowed_origins: '*'});
      }
      if (t === 'n8n-nodes-base.formTrigger' && auth === 'none') raise(w, n, 'WF-EXP-004', {...ctx, authentication: 'none'});
      if (t === '@n8n/n8n-nodes-langchain.chatTrigger' && p.public === true && auth === 'none')
        raise(w, n, 'WF-EXP-005', {...ctx, public: true, authentication: 'none'});
      if (t === '@n8n/n8n-nodes-langchain.mcpTrigger' && auth === 'none') raise(w, n, 'WF-EXP-006', {...ctx, authentication: 'none'});

      if (fam === 'code' && !n.disabled) raise(w, n, 'WF-NODE-001', {...ctx, language: p.language || 'javaScript'});
      if (fam === 'cmd' && !n.disabled) raise(w, n, 'WF-NODE-002', {...ctx});
      if (fam === 'fs' && !n.disabled) raise(w, n, 'WF-NODE-003', {...ctx});
      if (!n.is_first_party) raise(w, n, 'WF-NODE-004', {package: t.split('.')[0]});
      if (n.disabled && ['code', 'cmd', 'fs'].includes(fam)) raise(w, n, 'WF-NODE-005', {family: fam, has_credentials: truthy(n.credentials)});

      if (fam === 'code') {
        const code = pyStr(p.jsCode || p.pythonCode || p.functionCode || '');
        const hit = SECRET_PATTERNS.find(([src]) => new RegExp(src).test(code));
        if (hit) raise(w, n, 'WF-CODE-004', {match: hit[1]});
        if (CODE_ENV.test(code)) raise(w, n, 'WF-CODE-005', {...ctx, detail: 'code references the process environment'});
        if (CODE_TLS.test(code)) raise(w, n, 'WF-CODE-006', {detail: 'TLS verification disabled in code'});
      }
      if (fam === 'db') {
        const op = p.operation || '', q = pyStr(p.query || '');
        if (op === 'executeQuery' && q) {
          if (exprOnInput(q)) raise(w, n, 'WF-SQL-001', {...ctx, operation: op, detail: 'workflow input is interpolated into the statement rather than passed as a query parameter'});
          const simple = /^\s*(insert\s+into|update|delete\s+from|select\s[\s\S]*?\sfrom)\s+[`"[]?\w+[`"\]]?[\s\S]*$/i.test(q)
            && !/\bjoin\b|\bunion\b|\bwith\b|;\s*\S/i.test(q);
          if (simple) raise(w, n, 'WF-SQL-003', {operation: op, statement_shape: q.trim().split(/\s+/)[0].toUpperCase()});
        }
      }
      if (fam === 'fs') for (const [path, v] of walk(p)) if (SYS_PATH.test(v)) raise(w, n, 'WF-FS-001', {path, value_hint: v.slice(0, 120)});
      if (fam === 'http') {
        if (get(or(p.options, {}), 'allowUnauthorizedCerts') === true) raise(w, n, 'WF-HTTP-001', {ignore_ssl_issues: true});
        const url = pyStr(p.url || '');
        if (/^=?http:\/\//i.test(url) && !/^=?http:\/\/(localhost|127\.|\[::1\])/i.test(url)) raise(w, n, 'WF-HTTP-002', {url: url.slice(0, 200)});
        for (const bag of ['headerParameters', 'queryParameters', 'bodyParameters'])
          for (const prm of or(get(or(p[bag], {}), 'parameters'), [])) {
            const hit = scanSecret(get(prm, 'value'), get(prm, 'name'));
            if (hit) raise(w, n, 'WF-HTTP-004', {location: bag, parameter: get(prm, 'name'), match: hit});
          }
      }
      if (fam === 'agent') {
        const bad = n.agent_tools.filter((x) => /toolCode|toolWorkflow|executeCommand|ssh|readWriteFile/i.test(x.type || ''));
        if (bad.length && n.tainted) raise(w, n, 'WF-AGENT-001', {...ctx, tools: bad, trigger_types: w.untrusted_trigger_types});
        const opn = n.agent_tools.filter((x) => /toolHttpRequest|toolPostgres|toolMySql/i.test(x.type || ''));
        if (opn.length) raise(w, n, 'WF-AGENT-002', {...ctx, tools: opn});
      }
      if (fam !== 'sticky') {
        for (const [path, v, key] of walk(p)) {
          if (ENV_REF.test(v)) raise(w, n, 'WF-CFG-004', {parameter_path: path, expression: v.slice(0, 160)});
          if (fam === 'code' && CODE_BODY_KEYS.has(path.split('.')[0])) continue; // covered by WF-CODE-004
          const hit = scanSecret(v, key);
          if (hit && !(fam === 'http' && path.includes('Parameters'))) raise(w, n, 'WF-CFG-001', {parameter_path: path, match: hit});
        }
      } else {
        const content = pyStr(p.content || '');
        const hit = scanSecret(content, 'sticky');
        if (hit || credentialDocumentation(content)) raise(w, n, 'WF-CFG-002', {match: hit || 'credential_documentation'});
      }

      let prompt = FAMILY_PROMPT[fam] || null;
      if (prompt === null && !n.is_benign && !n.is_trigger) prompt = 'generic_config_review';
      if (prompt && !n.disabled) {
        const allowed = Object.values(controls).filter((c) => [prompt, '*'].includes(c.llm_prompt_family));
        if (allowed.length) queue.push({
          workflow_id: w.id, workflow_name: w.name, node_id: n.id, node_name: n.name, node_type: t, prompt_family: prompt,
          allowed_rule_ids: allowed.map((c) => c.rule_id), tainted: n.tainted, taint_origin: n.taint_origin, taint_depth: n.taint_depth,
          upstream_trigger_types: w.untrusted_trigger_types, reaches_dangerous_node: w.reaches_dangerous_node,
          parameters: p, agent_tools: n.agent_tools,
        });
      }
    }
  }
  return [raw, queue];
}

function effectiveSeverity(control, ev, ladder, facts) {
  let i = ladder.indexOf(control.severity);
  for (const [k, v] of Object.entries(or(control.severity_modifiers, {}))) {
    const on = k === 'tainted' ? ev.tainted === true : k === 'reaches_dangerous_node' ? ev.reaches_dangerous_node === true
      : k === 'ssrf_protection_enabled' ? facts.ssrf_protection_enabled === true : false;
    if (on) i += parseInt(v, 10);
  }
  return ladder[Math.max(0, Math.min(ladder.length - 1, i))];
}

function makeFinding(c, instanceId, wfId, wfName, nodeId, nodeName, nodeType, sev, rest) {
  return {finding_id: [instanceId, 'workflow', pyStr(wfId), pyStr(nodeId), c.rule_id].join('|'),
          rule_id: c.rule_id, title: c.title, category: c.category, severity_base: c.severity, severity: sev,
          severity_escalated: sev !== c.severity, warning_only: !!c.warning_only, scope_type: 'workflow', scope_id: wfId,
          scope_name: wfName, node_id: nodeId, node_name: nodeName, node_type: nodeType, detection: c.detection,
          background: get(c, 'background'), impact: c.impact, remediation: c.remediation, doc_url: c.doc_url, owasp: get(c, 'owasp'), ...rest};
}

function toFindings(raw, catalog, policy, facts, users, instanceId) {
  const byId = Object.fromEntries(catalog.controls.map((c) => [c.rule_id, c]));
  const out = new Map();
  for (const r of raw) {
    const c = byId[r.rule_id], w = r.workflow, n = r.node || {}, ev = r.evidence;
    const f = makeFinding(c, instanceId, w.id, w.name, 'id' in n ? n.id : '', get(n, 'name'), get(n, 'type'),
      effectiveSeverity(c, ev, policy.severity.ladder, facts),
      {confidence: r.confidence, tainted: get(ev, 'tainted'), evidence: ev, project_name: get(w, 'project_name'),
       owner_email: get(users[w.owner_user_id], 'email')});
    if (!out.has(f.finding_id)) out.set(f.finding_id, f); // one finding per control per node, however many paths matched
  }
  return [...out.values()];
}

function controlResults(graphs, findings, catalog, aiEnabled, aiFailedNodes) {
  const controls = catalog.controls.filter((c) => c.scope === 'workflow');
  const hits = {};
  for (const f of findings) if (!f.informational) (hits[f.scope_id] ||= new Set()).add(f.rule_id);
  const out = [];
  for (const w of graphs) {
    const wh = hits[w.id] || new Set();
    for (const c of controls) {
      let status = 'pass', reason = null;
      if (truthy(c.node_types) && !w.nodes.some((n) => c.node_types.includes(n.type))) [status, reason] = ['not_applicable', 'no node of an applicable type in this workflow'];
      else if (wh.has(c.rule_id)) status = 'fail';
      else if (c.detection === 'llm' && !aiEnabled) [status, reason] = ['not_assessed', 'AI review disabled for this run'];
      else if (c.detection === 'llm' && w.id in aiFailedNodes) [status, reason] = ['not_assessed', 'AI review did not complete for every node in this workflow'];
      out.push({rule_id: c.rule_id, category: c.category, severity: c.severity, warning_only: !!c.warning_only, status,
                evidence: reason ? {reason} : {}, scope_type: 'workflow', scope_id: w.id});
    }
  }
  return out;
}
