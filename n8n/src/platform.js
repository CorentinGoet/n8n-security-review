// Platform controls — port of n8naudit/analyzer/platform.py. Rule text and evidence keys match it exactly.

function buildContext(n8n, platform, version, probes, catalog, policy, editionOverride = null, vantage = 'unspecified', admLabel = '') {
  const controls = catalog.controls.filter((c) => c.scope === 'platform');
  const env = or(platform.env, {});
  const meta = or(n8n.meta, {});
  const edition = editionOverride || or(meta.edition, 'unknown');
  const editionSource = editionOverride ? 'set by the auditor' : get(meta, 'edition_source', 'not determined');
  let exposure = {...or(platform.exposure, {status: 'unknown'})};
  if (exposure.status === 'unknown' && vantage === 'internet') {
    const apiRoot = or(probes.api_root, {});
    if (apiRoot.status === 'ok' && apiRoot.http_status !== null && apiRoot.http_status !== undefined)
      exposure = {status: 'ok', source: 'probe', external: true, allow_insecure: null, ip_restricted: false,
                  client_cert_required: false, internet_reachable: true,
                  evidence: "the instance answered probes sent from an internet vantage point; an allow-list that includes the auditor's address cannot be ruled out"};
  }
  const execMode = env.EXECUTIONS_MODE;
  const queueMode = !!(truthy(execMode) && !execMode.via_secret_ref && pyStr(execMode.value).toLowerCase() === 'queue');
  const users = or(n8n.users, []);
  const owners = users.filter((u) => u.role === 'global:owner' && !u.disabled);
  const contradictions = [];
  if (pyStr(get(or(env.N8N_PUBLIC_API_DISABLED, {}), 'value')).toLowerCase() === 'true' && get(or(probes.api_root, {}), 'api_enabled'))
    contradictions.push({control_hint: 'PLT-NET-001', detail: 'N8N_PUBLIC_API_DISABLED is true but the API answered as enabled'});
  const drifted = get(or(platform.azure, {}), 'worker_drift');
  if (truthy(drifted))
    contradictions.push({control_hint: 'PLT-ISO-012', detail: `${drifted.length} isolation-sensitive variable(s) differ between main and worker`});
  return {
    controls, raw_env: env, env_available: get(or(platform.coverage, {}), 'env') === 'full', edition, edition_source: editionSource,
    queue_mode: queueMode, coverage: {...or(n8n.coverage, {}), ...or(platform.coverage, {}), ...or(version.coverage, {})},
    users, owners,
    // who answers for platform findings: the instance owner, then every active admin
    platform_contacts: [...owners, ...users.filter((u) => u.role === 'global:admin' && !u.disabled && !u.is_pending)]
      .map((u) => u.email).filter(Boolean).join(', ') || null,
    workflows: or(n8n.workflows, []), credentials: or(n8n.credentials, []), variables: or(n8n.variables, []),
    community_packages: or(n8n.community_packages, []), azure: or(platform.azure, {}), exposure, probes: probes || {},
    inline_secret_vars: or(platform.inline_secret_vars, []), platform_source: get(or(platform.meta, {}), 'source', 'none'),
    contradictions, version: or(version.version, {}), advisory_summary: or(version.advisory_summary, {}),
    thresholds: policy.thresholds, vantage, adm_label: admLabel,
  };
}

function evaluatePlatform(C) {
  const raw = C.raw_env;
  const PASS = (ev = {}) => ({status: 'pass', evidence: ev});
  const FAIL = (ev = {}) => ({status: 'fail', evidence: ev});
  const NA = (reason) => ({status: 'not_assessed', evidence: {reason}});
  const T = (name) => C.thresholds[name].value;
  const E = (...names) => { const n = names.find((x) => x in raw); return n === undefined ? null : {name: n, ...raw[n]}; };
  const B = (e, dflt) => {
    if (!truthy(e)) return {v: dflt, explicit: false, name: null};
    if (e.via_secret_ref) return {v: dflt, explicit: false, name: e.name, unreadable: true};
    const s = pyStr(e.value).trim().toLowerCase();
    if (['true', '1'].includes(s)) return {v: true, explicit: true, name: e.name};
    if (['false', '0'].includes(s)) return {v: false, explicit: true, name: e.name};
    return {v: dflt, explicit: false, name: e.name};
  };
  const N = (e) => {
    if (!truthy(e) || e.via_secret_ref) return null;
    const s = pyStr(e.value).replace(/[^0-9.]/g, '');
    return s && /^(\d+\.?\d*|\.\d+)$/.test(s) ? Number(s) : null;
  };
  const S = (e) => (!truthy(e) || e.via_secret_ref || e.value === null || e.value === undefined ? null : pyStr(e.value));
  const enterpriseGate = () => (C.edition === 'community' ? NA('Enterprise feature; the instance is not licensed for it')
    : C.edition !== 'enterprise' ? NA('licence edition could not be determined; pass --edition to assess Enterprise controls') : null);
  const probes = C.probes, ex = C.exposure;
  const R = {}, envOnly = new Set();
  const rule = (rid, fn, needsEnv = true) => { R[rid] = fn; if (needsEnv) envOnly.add(rid); };
  const exposureUnknown = 'exposure unknown: no ingress configuration, and probes were not run from an internet vantage point (--vantage internet)';

  // version
  rule('PLT-VER-001', () => {
    const v = C.version;
    if (get(v, 'age_days') === null) return NA('release date of the installed version could not be determined');
    if (v.age_days > T('patch_lag_days'))
      return FAIL({installed: get(v, 'installed'), age_days: v.age_days, latest: get(v, 'latest'), threshold_days: T('patch_lag_days'), image_pinned: get(v, 'image_pinned')});
    return PASS({installed: get(v, 'installed'), age_days: v.age_days});
  }, false);
  rule('PLT-VER-002', () => {
    if (C.coverage.advisories !== 'full') return NA('advisory source did not answer, or the installed version is unknown');
    const s = C.advisory_summary;
    if (truthy(s.count)) return FAIL({count: s.count, max_cvss: get(s, 'max_cvss'), max_band: get(s, 'max_band'), advisory_ids: get(s, 'ids'), cves: get(s, 'cves'), min_safe_version: get(s, 'min_safe_version')});
    return PASS({installed: get(C.version, 'installed'), count: 0});
  }, false);
  rule('PLT-VER-003', () => NA(notInApi('licence details are')), false);
  rule('PLT-VER-004', () => { const b = B(E('N8N_VERSION_NOTIFICATIONS_ENABLED'), true); return b.explicit && b.v === false ? FAIL({variable: b.name, value: 'false'}) : PASS(); });
  rule('PLT-VER-005', () => {
    const b = B(E('N8N_DIAGNOSTICS_ENABLED'), true);
    return b.v === true ? FAIL({variable: b.name || 'N8N_DIAGNOSTICS_ENABLED', explicit: b.explicit, detail: b.explicit ? 'set to true' : 'unset; enabled by default'}) : PASS();
  });

  // network
  const apiEnabledDeclared = () => !B(E('N8N_PUBLIC_API_DISABLED'), false).v;
  rule('PLT-NET-001', () => {
    const probe = or(probes.api_root, {});
    let enabled;
    if (C.env_available) enabled = apiEnabledDeclared();
    else if (probe.status === 'ok') enabled = !!probe.api_enabled;
    else return NA(NO_ENV + ', and the API probe did not answer');
    if (!enabled) return PASS({detail: 'public API disabled', probe_status: get(probe, 'http_status')});
    if (ex.status === 'unknown') return NA(exposureUnknown);
    if (ex.internet_reachable)
      return FAIL({api_enabled: true, exposure_source: get(ex, 'source'), ingress_external: get(ex, 'external'),
                   ip_restrictions: ex.ip_restricted ? 'present' : 'none', probe_http_status: get(probe, 'http_status'), note: get(ex, 'evidence')});
    return PASS({api_enabled: true, mitigation: ex.ip_restricted ? 'ingress IP restrictions' : 'ingress not external'});
  }, false);
  rule('PLT-NET-002', () => {
    const probe = or(probes.swagger, {});
    if (probe.status === 'ok' && probe.reachable)
      return FAIL({probe_reachable: true, http_status: get(probe, 'http_status'), verified_by: 'probe from the auditor workstation'});
    if (!C.env_available) return probe.status === 'ok' ? PASS({probe_reachable: false, verified_by: 'probe'}) : NA(NO_ENV);
    if (!apiEnabledDeclared()) return PASS({detail: 'public API disabled'});
    const b = B(E('N8N_PUBLIC_API_SWAGGERUI_DISABLED'), false);
    return b.v === true ? PASS() : FAIL({variable: b.name || 'N8N_PUBLIC_API_SWAGGERUI_DISABLED', probe_reachable: get(probe, 'reachable')});
  }, false);
  rule('PLT-NET-003', () => {
    if (ex.status === 'unknown') return NA(exposureUnknown);
    if (ex.internet_reachable && !ex.client_cert_required) return FAIL({exposure_source: get(ex, 'source'), ip_restriction_count: 0, note: get(ex, 'evidence')});
    return PASS({ip_restricted: get(ex, 'ip_restricted'), client_cert_required: get(ex, 'client_cert_required')});
  }, false);
  rule('PLT-NET-004', () => {
    const tls = or(probes.tls, {});
    const proto = S(E('N8N_PROTOCOL'));
    if (ex.allow_insecure === true) return FAIL({allow_insecure: true, protocol: proto});
    if (tls.plaintext_listener && tls.redirects_to_https === false)
      return FAIL({plaintext_listener: true, redirects_to_https: false, http_status: get(tls, 'http_status'), verified_by: 'probe from the auditor workstation'});
    if (!C.env_available && tls.status !== 'ok') return NA(NO_ENV + ', and the TLS probe did not answer');
    return PASS({protocol: proto, redirects_to_https: get(tls, 'redirects_to_https'), hsts: get(tls, 'hsts')});
  }, false);
  rule('PLT-NET-005', () => {
    const b = B(E('N8N_SECURE_COOKIE'), true);
    const ev = {variable: b.name || 'N8N_SECURE_COOKIE', assurance: 'declared configuration only — an unauthenticated probe receives no session cookie'};
    return b.explicit && b.v === false ? FAIL({...ev, value: 'false'}) : PASS(ev);
  });
  rule('PLT-NET-006', () => { const v = (S(E('N8N_SAMESITE_COOKIE')) || 'lax').toLowerCase(); return v === 'none' ? FAIL({same_site: v, assurance: 'declared configuration only'}) : PASS({same_site: v}); });
  rule('PLT-NET-007', () => {
    const p = or(probes.metrics, {});
    if (p.status === 'ok' && p.unauthenticated_access)
      return FAIL({metrics_enabled: true, http_status: get(p, 'http_status'), unauthenticated: true, verified_by: 'probe from the auditor workstation'});
    if (!C.env_available) return p.status === 'ok' ? PASS({verified_by: 'probe', http_status: get(p, 'http_status')}) : NA(NO_ENV);
    const b = B(E('N8N_METRICS'), false);
    if (!b.v) return PASS({metrics_enabled: false});
    if (p.status !== 'ok') return NA('metrics are enabled but the endpoint probe did not answer');
    return PASS({metrics_enabled: true, http_status: get(p, 'http_status')});
  }, false);
  rule('PLT-NET-008', () => {
    if (ex.status === 'unknown') return NA('exposure unknown');
    if (!ex.external) return PASS({detail: 'not internet-facing'});
    const n = N(E('N8N_PROXY_HOPS'));
    if (n === null || n < 1) return FAIL({proxy_hops: n, detail: 'behind a reverse proxy but hop count unset or zero; X-Forwarded-For is attacker-controlled'});
    return PASS({proxy_hops: n});
  });
  rule('PLT-NET-009', () => {
    const sub = E('N8N_TUNNEL_SUBDOMAIN');
    const main = or(C.azure.main, {});
    const args = [...(main.args || []), ...(main.command || [])].map(pyStr);
    const flag = args.some((a) => a.includes('--tunnel'));
    return truthy(sub) || flag ? FAIL({tunnel_subdomain: truthy(sub), tunnel_flag: flag, args}) : PASS();
  });
  rule('PLT-NET-010', () => {
    const b = B(E('N8N_SSRF_PROTECTION_ENABLED'), false);
    if (b.v !== true) return FAIL({enabled: false, detail: 'SSRF protection is off by default; workflows can reach internal services and the cloud metadata endpoint'});
    const ranges = S(E('N8N_SSRF_BLOCKED_IP_RANGES')) || '';
    if (/default/i.test(ranges) || ranges === '') return PASS({enabled: true, blocked_ranges: ranges || 'default'});
    return FAIL({enabled: true, blocked_ranges: ranges, detail: 'enabled but the built-in default ranges were replaced rather than extended'});
  });
  rule('PLT-NET-011', () => { const b = B(E('N8N_SKIP_AUTH_ON_OAUTH_CALLBACK'), false); return b.v === true ? FAIL({variable: b.name, value: 'true'}) : PASS(); });
  rule('PLT-NET-012', () => {
    const n = N(E('N8N_PAYLOAD_SIZE_MAX'));
    if (n === null) return PASS({detail: 'unset; n8n default applies'});
    return n > T('payload_size_max_mib') ? FAIL({payload_size_max_mib: n, threshold: T('payload_size_max_mib')}) : PASS({payload_size_max_mib: n});
  });

  // database
  const dbType = () => (S(E('DB_TYPE')) || 'sqlite').toLowerCase();
  rule('PLT-DB-001', () => (dbType().startsWith('postgres') ? PASS({db_type: dbType()}) : FAIL({db_type: dbType(), detail: 'the credential store is a single file inside the container'})));
  rule('PLT-DB-002', () => {
    if (!dbType().startsWith('postgres')) return PASS({detail: 'not applicable to this database type'});
    const ev = {assurance: 'client-side setting only; server-side enforcement is not visible to this review'};
    return B(E('DB_POSTGRESDB_SSL_ENABLED'), false).v === true ? PASS({...ev, ssl_enabled: true}) : FAIL({...ev, ssl_enabled: false});
  });
  rule('PLT-DB-003', () => { const b = B(E('DB_POSTGRESDB_SSL_REJECT_UNAUTHORIZED'), true); return b.explicit && b.v === false ? FAIL({reject_unauthorized: false}) : PASS(); });
  rule('PLT-DB-004', () => (B(E('EXECUTIONS_DATA_PRUNE'), true).v === false ? FAIL({pruning: false}) : PASS({pruning: true})));
  rule('PLT-DB-005', () => {
    const n = N(E('EXECUTIONS_DATA_MAX_AGE'));
    if (n === null) return PASS({detail: 'unset; n8n default applies'});
    const lim = T('execution_retention_max_hours');
    return n > lim ? FAIL({max_age_hours: n, max_age_days: pyRound(n / 24), threshold_hours: lim}) : PASS({max_age_hours: n});
  });
  rule('PLT-DB-006', () => {
    // redaction settings are not exposed by the public API, so they cannot offset "all"
    const v = (S(E('EXECUTIONS_DATA_SAVE_ON_SUCCESS')) || 'all').toLowerCase();
    return v === 'all' ? FAIL({save_on_success: v, redaction_enabled: false}) : PASS({save_on_success: v, redaction_enabled: false});
  });
  rule('PLT-DB-007', () => enterpriseGate() || NA(notInApi('redaction settings are')), false);
  rule('PLT-DB-008', () => {
    if (!C.queue_mode) return NA('instance is not running in queue mode');
    const e = E('QUEUE_BULL_REDIS_PASSWORD');
    return truthy(e) ? PASS({password_configured: true, via_secret_ref: e.via_secret_ref}) : FAIL({password_configured: false});
  });
  rule('PLT-DB-009', () => {
    if (!C.queue_mode) return NA('instance is not running in queue mode');
    const ev = {assurance: 'client-side setting only'};
    return B(E('QUEUE_BULL_REDIS_TLS'), false).v === true ? PASS({...ev, tls: true}) : FAIL({...ev, tls: false});
  });

  // IAM
  const ssoOn = () => B(E('N8N_SSO_SAML_ENABLED'), false).v || B(E('N8N_SSO_OIDC_ENABLED'), false).v;
  rule('PLT-IAM-001', () => enterpriseGate() || (ssoOn() ? PASS({sso_enabled: true}) : FAIL({sso_enabled: false, user_count: C.users.length})));
  rule('PLT-IAM-002', () => enterpriseGate() || NA(notInApi('local password state is')), false);
  rule('PLT-IAM-003', () => {
    const g = enterpriseGate(); if (g) return g;
    const managed = B(E('N8N_SECURITY_POLICY_MANAGED_BY_ENV'), false).v;
    if (B(E('N8N_SECURITY_POLICY_ENFORCE_MFA'), false).v === true) return PASS({enforced: true, managed_by_env: managed});
    return FAIL({enforced: false, managed_by_env: managed, note: 'judged from environment variables; enforcement set in the UI is not visible to the public API'});
  });
  rule('PLT-IAM-004', () => {
    const known = C.users.filter((u) => get(u, 'mfa_enabled') !== null);
    if (!known.length) return NA("MFA enrolment state is not exposed by this n8n version's API");
    const bad = known.filter((u) => u.mfa_enabled !== true && !u.disabled && !u.is_pending);
    const priv = bad.filter((u) => ['global:owner', 'global:admin'].includes(u.role));
    return bad.length ? FAIL({count: bad.length, privileged_count: priv.length, affected_users: bad.map((u) => u.email), privileged_users: priv.map((u) => u.email)})
      : PASS({enrolled: known.length});
  }, false);
  rule('PLT-IAM-005', () => {
    const priv = C.users.filter((u) => ['global:owner', 'global:admin'].includes(u.role) && !u.disabled);
    const bad = priv.filter((u) => !u.is_adm_account);
    if (bad.length) return FAIL({count: bad.length, affected_users: bad.map((u) => ({email: u.email, role: u.role})), convention: C.adm_label});
    return PASS({privileged_accounts: priv.length, all_conform: true});
  }, false);
  rule('PLT-IAM-006', () => { const o = C.owners; return o.length > 1 ? FAIL({count: o.length, affected_users: o.map((u) => u.email)}) : PASS({count: o.length}); }, false);
  rule('PLT-IAM-007', () => NA(notInApi('last sign-in time is')), false);
  rule('PLT-IAM-008', () => {
    const lim = T('pending_invitation_days');
    const bad = C.users.filter((u) => u.is_pending && (daysSince(get(u, 'created_at')) || 0) > lim);
    return bad.length ? FAIL({count: bad.length, threshold_days: lim, affected_users: bad.map((u) => ({email: u.email, days_pending: daysSince(get(u, 'created_at'))}))})
      : PASS({threshold_days: lim});
  }, false);
  rule('PLT-IAM-009', () => NA(notInApi('the API key inventory is')), false);
  rule('PLT-IAM-011', () => { const b = B(E('N8N_USER_MANAGEMENT_DISABLED'), false); return b.v === true ? FAIL({variable: b.name, value: 'true', detail: 'the editor is unauthenticated'}) : PASS(); });
  rule('PLT-IAM-012', () => {
    const lim = T('asset_share_max_principals');
    const wf = C.workflows.filter((w) => or(w.shared_with, []).length > lim).map((w) => w.name);
    const cr = C.credentials.filter((c) => or(c.shared_with, []).length > lim).map((c) => c.name);
    return wf.length || cr.length ? FAIL({threshold: lim, workflows: wf, credentials: cr}) : PASS({threshold: lim});
  }, false);
  rule('PLT-IAM-013', () => enterpriseGate() || NA(notInApi('email verification settings are')), false);

  // credentials
  rule('PLT-CRED-001', () => {
    const e = E('N8N_ENCRYPTION_KEY', 'N8N_ENCRYPTION_KEY_FILE');
    return truthy(e) ? PASS({variable: e.name, via_secret_ref: e.via_secret_ref})
      : FAIL({detail: 'no encryption key variable is set; n8n generates one and persists it inside the container'});
  });
  rule('PLT-CRED-002', () => {
    const v = C.inline_secret_vars;
    return v.length ? FAIL({count: v.length, variables: v, source: C.platform_source, detail: 'plaintext values are readable by anyone who can read the deployment configuration'})
      : PASS({detail: 'all secret-named variables arrive as secret references'});
  });
  rule('PLT-CRED-003', () => (B(E('N8N_ENCRYPTION_KEY_ROTATION_ENABLED'), false).v === true ? PASS({rotation_enabled: true}) : FAIL({rotation_enabled: false})));
  const credGate = () => (C.coverage.credentials === 'full' ? null : NA('the credential inventory could not be listed'));
  const creds = (list) => list.map((c) => ({name: c.name, type: c.type}));
  rule('PLT-CRED-004', () => {
    const g = credGate(); if (g) return g;
    const bad = C.credentials.filter((c) => !truthy(c.used_by_workflow_ids));
    return bad.length ? FAIL({count: bad.length, credentials: creds(bad)}) : PASS({total: C.credentials.length});
  }, false);
  rule('PLT-CRED-005', () => {
    const g = credGate(); if (g) return g;
    const bad = C.credentials.filter((c) => truthy(c.used_by_workflow_ids) && !c.used_by_active_workflow);
    return bad.length ? FAIL({count: bad.length, credentials: creds(bad)}) : PASS();
  }, false);
  rule('PLT-CRED-006', () => {
    const g = credGate(); if (g) return g;
    if (C.coverage.exec_stats === 'none') return NA('execution history not collected');
    const lim = T('credential_stale_days');
    const bad = C.credentials.filter((c) => truthy(c.used_by_workflow_ids) && (get(c, 'last_execution_at') === null || (daysSince(c.last_execution_at) || 0) > lim));
    return bad.length ? FAIL({count: bad.length, threshold_days: lim, credentials: bad.map((c) => ({name: c.name, days: daysSince(get(c, 'last_execution_at'))}))})
      : PASS({threshold_days: lim});
  }, false);
  rule('PLT-CRED-007', () => {
    const g = credGate(); if (g) return g;
    const lw = T('credential_max_workflows'), lp = T('credential_max_projects');
    const nProj = (c) => new Set(or(c.shared_with, []).map((s) => s.project_id)).size;
    const bad = C.credentials.filter((c) => or(c.used_by_workflow_ids, []).length > lw || nProj(c) > lp);
    return bad.length ? FAIL({thresholds: {workflows: lw, projects: lp}, credentials: bad.map((c) => ({name: c.name, workflows: or(c.used_by_workflow_ids, []).length, projects: nProj(c)}))})
      : PASS({thresholds: {workflows: lw, projects: lp}});
  }, false);
  rule('PLT-CRED-008', () => enterpriseGate() || NA(notInApi('external secrets settings are')), false);
  rule('PLT-CRED-009', () => {
    if (C.coverage.variables !== 'full') return NA('instance variables could not be listed (licensed feature, or missing scope)');
    const hits = [];
    for (const v of C.variables) {
      const val = v.value === null || v.value === undefined ? '' : pyStr(v.value);
      const m = scanSecret(val) || (/^[A-Za-z0-9+/]{40,}={0,2}$/.test(val) ? 'long_base64' : null);
      if (m) hits.push({key: get(v, 'key'), match: m});
      else if (/(KEY|PASSWORD|SECRET|TOKEN|CREDENTIAL|PASSWD)/i.test(pyStr(get(v, 'key'))) && val.length >= 12) hits.push({key: get(v, 'key'), match: 'secret_named_with_value'});
    }
    return hits.length ? FAIL({count: hits.length, variables: hits, detail: 'variables are not encrypted and are readable by every workflow editor'}) : PASS({checked: C.variables.length});
  }, false);

  // isolation
  rule('PLT-ISO-001', () => { const b = B(E('N8N_RUNNERS_ENABLED'), true); return b.explicit && b.v === false ? FAIL({runners_enabled: false}) : PASS({runners_enabled: true}); });
  rule('PLT-ISO-002', () => { const m = (S(E('N8N_RUNNERS_MODE')) || 'internal').toLowerCase(); return m === 'external' ? PASS({mode: m}) : FAIL({mode: m}); });
  rule('PLT-ISO-003', () => {
    const b = B(E('N8N_BLOCK_ENV_ACCESS_IN_NODE'), true);
    const d = or(raw.N8N_BLOCK_ENV_ACCESS_IN_NODE, {});
    const declared = 'value' in d ? d.value : 'unset (blocked by default in 2.x)';
    return b.v === false ? FAIL({verified_by: 'configuration', blocked: false, declared})
      : PASS({verified_by: 'configuration', blocked: true, declared, note: 'not verified from inside a Code node; this review has no in-instance probe'});
  });
  rule('PLT-ISO-004', () => {
    const ext = S(E('NODE_FUNCTION_ALLOW_EXTERNAL')) || '', bi = S(E('NODE_FUNCTION_ALLOW_BUILTIN')) || '';
    const allv = `${ext},${bi}`;
    const wildcard = /(^|,)\s*\*\s*($|,)/.test(allv);
    const hits = ['child_process', 'fs', 'net', 'http', 'https', 'dns', 'vm', 'cluster', 'worker_threads'].filter((m) => new RegExp(`(^|,)\\s*${m}\\s*($|,)`).test(allv));
    return wildcard || hits.length ? FAIL({wildcard, dangerous_modules: hits, allow_external: ext, allow_builtin: bi})
      : PASS({allow_external: ext || '(empty)', allow_builtin: bi || '(empty)'});
  });
  rule('PLT-ISO-005', () => {
    const v = S(E('N8N_RESTRICT_FILE_ACCESS_TO'));
    if (!v) return FAIL({restricted_to: null, detail: 'file-reading nodes can access any path the container user can read'});
    const bad = v.split(/[;:,]/).map((p) => p.trim()).filter((p) => ['/', '/etc', '/root', '/proc', '/var', '/usr', '/home'].includes(p));
    return bad.length ? FAIL({restricted_to: v, system_paths: bad}) : PASS({restricted_to: v});
  });
  rule('PLT-ISO-006', () => (B(E('N8N_BLOCK_FILE_ACCESS_TO_N8N_FILES'), true).v === false ? FAIL({blocked: false}) : PASS({blocked: true})));
  rule('PLT-ISO-007', () => {
    const exv = S(E('NODES_EXCLUDE')) || '';
    return /executeCommand/i.test(exv) ? PASS({nodes_exclude: exv}) : FAIL({nodes_exclude: exv || '(empty)', detail: 'the Execute Command node is available to every workflow author'});
  });
  rule('PLT-ISO-008', () => {
    if (B(E('N8N_COMMUNITY_PACKAGES_ENABLED'), true).v !== true) return PASS({enabled: false});
    const pk = C.community_packages;
    return FAIL({enabled: true, installed_count: pk.length, packages: pk.map((p) => {
      if (!('package_name' in p) || !('installed_version' in p)) throw new Error("'package_name'");
      return `${pyStr(p.package_name)}@${pyStr(p.installed_version)}`;
    })});
  });
  rule('PLT-ISO-009', () => (B(E('N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE'), false).v === true ? FAIL({allow_tool_usage: true}) : PASS()));
  rule('PLT-ISO-010', () => {
    if (B(E('N8N_NATIVE_PYTHON_RUNNER_ENABLED', 'N8N_PYTHON_ENABLED'), false).v !== true) return PASS({python_enabled: false});
    const used = C.workflows.some((w) => (w.nodes || []).some((n) => n.type === 'n8n-nodes-base.code' && get(or(n.parameters, {}), 'language') === 'python'));
    return used ? PASS({python_enabled: true, in_use: true}) : FAIL({python_enabled: true, in_use: false});
  });
  rule('PLT-ISO-011', () => (B(E('N8N_TEMPLATES_ENABLED'), true).v === true ? FAIL({templates_enabled: true}) : PASS({templates_enabled: false})));
  rule('PLT-ISO-012', () => {
    if (!C.queue_mode) return NA('instance is not running in queue mode, so there is no worker to compare against');
    if (!C.azure.worker_present) return NA('the worker configuration was not provided, so drift cannot be assessed');
    const d = or(C.azure.worker_drift, []);
    return d.length ? FAIL({count: d.length, drift: d, detail: 'the worker executes the same workflows with different isolation settings'}) : PASS({worker_present: true, drift: 0});
  });

  // logging
  rule('PLT-LOG-001', () => { const l = (S(E('N8N_LOG_LEVEL')) || 'info').toLowerCase(); return ['error', 'silent'].includes(l) ? FAIL({log_level: l}) : PASS({log_level: l}); });
  rule('PLT-LOG-002', () => {
    const out = (S(E('N8N_LOG_OUTPUT')) || 'console').toLowerCase();
    const ev = {log_output: out, assurance: 'n8n-side setting only; log forwarding at the hosting layer is not visible to this review'};
    return out === 'console' ? FAIL(ev) : PASS(ev);
  });
  rule('PLT-LOG-003', () => enterpriseGate() || NA(notInApi('log streaming configuration is')), false);
  rule('PLT-LOG-004', () => enterpriseGate() || NA(notInApi('log streaming configuration is')), false);
  rule('PLT-LOG-005', () => {
    const g = enterpriseGate(); if (g) return g;
    if (B(E('N8N_WORKFLOW_HISTORY_ENABLED'), true).v === false) return FAIL({enabled: false});
    const h = N(E('N8N_WORKFLOW_HISTORY_PRUNE_TIME')), lim = T('workflow_history_min_days');
    if (h === null) return PASS({enabled: true, prune_time: 'unset (unlimited on Enterprise)'});
    return h / 24 < lim ? FAIL({enabled: true, retention_days: pyRound(h / 24), threshold_days: lim}) : PASS({enabled: true, retention_days: pyRound(h / 24)});
  });

  const missing = C.controls.map((c) => c.rule_id).filter((i) => !(i in R));
  if (missing.length) throw new Error('platform controls without a rule: ' + missing.join(', ') + ' — every catalog control must be implemented or it would silently vanish from the score');
  return C.controls.map((c) => {
    let r;
    if (envOnly.has(c.rule_id) && !C.env_available) r = NA(NO_ENV);
    else { try { r = R[c.rule_id](); } catch (e) { r = NA(`rule error: ${e.message}`); } }
    return {rule_id: c.rule_id, category: c.category, severity: c.severity, warning_only: !!c.warning_only,
            severity_source: get(c, 'severity_source'), status: r.status, evidence: r.evidence, scope_type: 'platform', scope_id: 'platform'};
  });
}

function emitPlatform(C, results, catalog, policy, instanceId) {
  const byId = Object.fromEntries(catalog.controls.map((c) => [c.rule_id, c]));
  const ladder = policy.severity.ladder;
  const cm = or(policy.severity.cvss_mapping, {critical: 9, high: 7, medium: 4, low: 0});
  return results.filter((r) => r.status === 'fail').map((r) => {
    const c = byId[r.rule_id];
    let sev = c.severity;
    if (c.severity_source === 'cvss_max' && get(r.evidence, 'max_cvss') !== null) {
      const s = r.evidence.max_cvss;
      const band = s >= cm.critical ? 'critical' : s >= cm.high ? 'high' : s >= cm.medium ? 'medium' : 'low';
      if (ladder.indexOf(band) > ladder.indexOf(sev)) sev = band; // the catalog severity is the floor, never the ceiling
    }
    for (const [k, v] of Object.entries(or(c.severity_modifiers, {})))
      if (k === 'packages_installed' && (get(r.evidence, 'installed_count') || 0) > 0)
        sev = ladder[Math.max(0, Math.min(ladder.length - 1, ladder.indexOf(sev) + parseInt(v, 10)))];
    const f = {
      finding_id: [instanceId, 'platform', 'platform', '', r.rule_id].join('|'), rule_id: r.rule_id, title: c.title,
      category: c.category, severity_base: c.severity, severity: sev, severity_escalated: sev !== c.severity,
      warning_only: !!c.warning_only, scope_type: 'platform', scope_id: 'platform', scope_name: 'Platform',
      node_id: '', node_name: null, node_type: null, detection: c.detection, confidence: 'high', evidence: r.evidence,
      background: get(c, 'background'), impact: c.impact, remediation: c.remediation, doc_url: c.doc_url, owasp: get(c, 'owasp'), owner_email: C.platform_contacts,
    };
    for (const cd of C.contradictions)
      if (cd.control_hint === r.rule_id) f.evidence = {...f.evidence, contradiction: cd.detail, declared_vs_effective: true};
    return f;
  });
}
