#!/usr/bin/env python3
"""Build the importable n8n workflows: n8n/n8n-security-review.json (weekly, full) and
n8n/n8n-security-review-mvp.json (manual run: the instance's own data and the version checks).

The analysis runs in Code nodes whose source is n8n/src/*.js. The control catalog, the scoring
policy, the fonts, the logo and the report stylesheet are embedded from the Python package, so the
two editions share one copy of each. Re-run after changing any of them:  python n8n/build.py
"""
from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from n8naudit.common import load_catalog, load_policy  # noqa: E402
from n8naudit.report import builder  # noqa: E402

SRC = HERE / "src"
OUT = HERE / "n8n-security-review.json"
OUT_MVP = HERE / "n8n-security-review-mvp.json"
EXEC_PAGES = 20  # the CLI's --max-execution-pages default


def engine_source() -> str:
    return "\n".join((SRC / f).read_text(encoding="utf-8") for f in ("engine.js", "platform.js", "workflows.js", "pipeline.js"))


def report_source() -> str:
    assets = {"css": builder.CSS, "js": builder.JS, "logo_white": builder._svg("wavestone-logotype-white.svg"),
              "fonts": {w: builder._b64(builder.ASSETS / "fonts" / f"poppins-{w}.woff2") for w in (400, 500, 600)}}
    return f"const REPORT_ASSETS = {json.dumps(assets)};\n" + (SRC / "report.js").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- Code node entry points
CFG = "$('Config').first().json"
ONE = "const one = (name) => $(name).first().json;\nconst cfg = one('Config');\n"

def resolve_entry(with_arm: bool) -> str:
    """Installed version: Config.n8nVersion, else the /audit report, else (Azure only) the image tag."""
    image = ("const arm = armStatus(one('ARM main app'));\n"
             "const image = arm.app ? containerImage({azure: {main: readApp(arm.app, 'main')}}) : null;\n"
             if with_arm else "const image = null;\n")
    return ONE + """const audit = one('Security audit');
const report = audit.error === undefined && audit.statusCode < 400 ? audit.body : null;
""" + image + """return [{json: {...resolveVersion(report, image, cfg.n8nVersion || null), auditReport: report}}];
"""


# The version envelope from the Resolve version, GitHub release date and OSV advisories nodes.
VERSION = """const ok = (r) => r && r.error === undefined && r.statusCode === 200 && isObj(r.body);
const v = one('Resolve version'), gh = one('GitHub release date'), osv = one('OSV advisories');
const installedDate = v.installed && ok(gh) ? (gh.body.published_at || null) : null;
const osvOk = !!v.installed && ok(osv);
const version = versionEnvelope(v, installedDate, osvOk, osvOk ? (osv.body.vulns || []) : [], v.auditReport);
"""

TEAM_PROJECTS = """const ids = $('List projects').all().flatMap((i) => (i.json.body && i.json.body.data) || [])
  .filter((p) => p.type === 'team').map((p) => p.id);
return (ids.length ? ids : [null]).map((id) => ({json: {id}}));
"""

# The instance's own data: API listings and unauthenticated probes. Needs `catalog` and `policy`.
COLLECT = """const th = policy.thresholds;
const win = th.workflow_health_window_days.value, abandon = th.workflow_abandonment_days.value;
const horizon = Date.now() - Math.max(win, abandon) * 86400000;
const olderThanHorizon = (page) => { const s = page.map((e) => parseTs(e.startedAt)).filter((t) => t !== null); return s.length > 0 && Math.min(...s) < horizon; };
const pages = (name) => $(name).all().map((i) => i.json);
// one member listing per team project, in the order of the Team projects items
const teamMembers = () => { const ids = $('Team projects').all().map((i) => i.json.id), got = pages('List project members');
  return Object.fromEntries(ids.map((id, i) => [id, listResult(got[i] ? [got[i]] : [])]).filter(([id]) => id)); };
const n8n = collectInventory({
  users: listResult(pages('List users')), workflows: listResult(pages('List workflows')),
  projects: listResult(pages('List projects')), credentials: listResult(pages('List credentials')),
  variables: listResult(pages('List variables')), packages: listResult(pages('List community packages')),
  members: teamMembers(),
  executions: listResult(pages('List executions'), %(pages)d, olderThanHorizon),
}, cfg.instanceUrl, win, abandon);
const probes = probesFrom(cfg.instanceUrl, {metrics: one('Probe /metrics'), swagger: one('Probe Swagger UI'),
  apiRoot: one('Probe API'), plain: one('Probe plain HTTP'), root: one('Probe HTTPS root')}, cfg.vantage || 'internal');
""" % {"pages": EXEC_PAGES}

ANALYZE = ONE + "const {catalog, policy} = one('Catalog & policy');\n" + COLLECT + VERSION + """
// Azure is skipped when it is not set up: no subscription in Config, or no credential on the ARM nodes.
// Set up but unreadable (e.g. no Reader role) stops the run: 42 controls would silently go unassessed.
let platform = emptyPlatform();
const main = armStatus(one('ARM main app')), worker = armStatus(one('ARM worker app'));
if (cfg.azure && cfg.azure.subscriptionId && !main.skip) {
  if (main.error) throw new Error(`Azure: could not read container app '${cfg.azure.mainApp}' (${main.error}). The Azure credential needs Reader on the container app.`);
  platform = azureEnvelope(main.app, cfg.azure.workerApp ? worker.app || null : null, 'ARM (live, n8n credential)');
}

const s1 = stage1(n8n, platform, version, probes, catalog, policy, {
  instanceId: cfg.instanceId, admPattern: cfg.admPattern || null, edition: cfg.edition === 'auto' ? null : cfg.edition,
  vantage: cfg.vantage || 'internal', internalDomains: cfg.internalDomains || [], aiRequested: !!cfg.ai.enabled,
  aiConfigured: !!cfg.ai.deployment, deployment: cfg.ai.deployment});
const {queue, ...state} = s1;
return [{json: {state, queue: queue.map((q) => ({...q, system: q.system + REVIEW_FORMAT})), n8nMeta: n8n.meta, version,
                aiEnabled: s1.ai.enabled && queue.length > 0}}];
"""

# MVP: the instance's own data and the version checks (no Azure, no AI, no history), in one node.
MVP_REPORT = ONE + "const catalog = CATALOG, policy = POLICY;\n" + COLLECT + VERSION + """
const o = {instanceId: cfg.instanceId, clientName: cfg.clientName, admPattern: cfg.admPattern || null,
           edition: cfg.edition === 'auto' ? null : cfg.edition, vantage: cfg.vantage || 'internal',
           internalDomains: [], aiRequested: false, aiConfigured: false, exceptions: [], ignore: cfg.ignoreControls};
const result = stage2(stage1(n8n, emptyPlatform(), version, probes, catalog, policy, o), [], n8n, version, catalog, policy, o);
result.meta.ai.reason = 'not part of this workflow';
result.exec_summary.text = templateSummary(result.exec_summary.facts);
result.exec_summary.source = 'template';
const base = `n8n-security-review-${cfg.instanceId}-${result.meta.generated_at.slice(0, 10)}`;
return [{json: {html: render(result, catalog), fileName: `${base}.html`, xlsxName: `${base}-findings.xlsx`,
                xlsx: xlsxBase64(workbookSheets(result)), email: email(result, null), score: result.scores.global.score}}];
"""

SCORE = ONE + """const {catalog, policy} = one('Catalog & policy');
const a = one('Analyze');
const responses = $('AI review').isExecuted ? $('AI review').all().map((i) => i.json) : [];
const ex = one('Read exceptions');
const exceptions = ex.text !== undefined ? JSON.parse(ex.text) : []; // a malformed file stops the run rather than dropping accepted risks
const result = stage2({...a.state, queue: a.queue}, responses, {meta: a.n8nMeta}, a.version, catalog, policy,
  {instanceId: cfg.instanceId, clientName: cfg.clientName, exceptions, vantage: cfg.vantage || 'internal', ignore: cfg.ignoreControls});
return [{json: {result, templateSummary: templateSummary(result.exec_summary.facts),
                summary: summaryPrompt(result.exec_summary.facts), aiEnabled: result.meta.ai.enabled}}];
"""

RENDER = ONE + """const {catalog} = one('Catalog & policy');
const sc = one('Score'), result = sc.result;
let text = null;
if ($('AI summary').isExecuted) {
  const r = one('AI summary');
  text = (r.error === undefined && String(r.text || '').trim()) || null;
}
result.exec_summary.text = text || sc.templateSummary;
result.exec_summary.source = text ? 'ai' : 'template';

// History: every previous entry is written back, whatever the instance; only a readable file is rewritten.
const h = one('Read history');
let previous = null;
if (h.text !== undefined) { previous = JSON.parse(h.text || '[]'); if (!Array.isArray(previous)) throw new Error('history.json must hold a JSON array'); }
const runs = mergeHistory(previous || [], result);
const date = result.meta.generated_at.slice(0, 10), base = `n8n-security-review-${cfg.instanceId}-${date}`;
return [{json: {
  html: render(result, catalog, previous === null ? null : runs, previous === null ? 'The run history could not be read from SharePoint, so this run was not recorded. Create history.json (containing []) in the review folder.' : null),
  fileName: `${base}.html`, xlsxName: `${base}-findings.xlsx`,
  historyOk: previous !== null, historyJson: JSON.stringify([...(previous || []), historyEntry(result)], null, 1),
  xlsx: xlsxBase64(workbookSheets(result)), email: email(result, runs), score: result.scores.global.score,
}}];
"""


# --------------------------------------------------------------------------- nodes
nodes: list[dict] = []
edges: list[tuple[str, str, int]] = []
ai_edges: list[tuple[str, str]] = []  # sub-node (model) -> root node (chain)


def node(name, type_, version, params, pos, **extra):
    nodes.append({"parameters": params, "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "n8n-security-review/" + name)),
                  "name": name, "type": type_, "typeVersion": version, "position": list(pos), **extra})
    return name


def chain(*names):
    for a, b in zip(names, names[1:]):
        edges.append((a, b, 0))


def embed(obj) -> str:
    """JSON as a JS literal. The catalog describes the constructs our own rules detect ($env,
    process.env, NODE_TLS_...); \\u escapes keep the same data without the node matching them."""
    s = json.dumps(obj).replace("$", "\\u0024")
    for word, escaped in (("process.env", "process\\u002eenv"), ("os.environ", "os\\u002eenviron"),
                          ("NODE_TLS_REJECT", "NODE_TLS_\\u0052EJECT"), ("rejectUnauthorized", "reject\\u0055nauthorized")):
        s = s.replace(word, escaped)
    return re.sub(r"import(\s+)os\b", r"import\\u0020os", s)


def code(name, js, pos):
    return node(name, "n8n-nodes-base.code", 2, {"jsCode": js}, pos)


def http(name, pos, url, *, method="GET", auth=None, query=None, body=None, paginate=0, stop="", text=False,
         full=True, redirects=True, timeout=30000, tolerant=True, **extra):
    # Instances under review sit behind the company's internal CA. ponytail: TLS verification is off on every
    # HTTP Request node; trusting the CA instead (NODE_EXTRA_CA_CERTS on the n8n container) lets this go.
    options: dict = {"timeout": timeout, "allowUnauthorizedCerts": True}
    if full:
        options["response"] = {"response": {"fullResponse": True, "neverError": True, **({"responseFormat": "text"} if text else {})}}
    if not redirects:
        options["redirect"] = {"redirect": {"followRedirects": False}}
    if paginate:
        options["pagination"] = {"pagination": {
            "paginationMode": "updateAParameterInEachRequest",
            "parameters": {"parameters": [{"type": "qs", "name": "cursor", "value": "={{ $response.body.nextCursor }}"}]},
            "paginationCompleteWhen": "other",
            "completeExpression": "={{ !$response.body.nextCursor" + stop + " }}",
            "limitPagesFetched": True, "maxRequests": paginate}}
    p: dict = {"method": method, "url": url, "options": options}
    if auth:
        p.update(auth)
    if query:
        p.update(sendQuery=True, queryParameters={"parameters": [{"name": k, "value": v} for k, v in query.items()]})
    if body:
        p.update(sendBody=True, specifyBody="json", jsonBody=body)
    settings = {"executeOnce": True, "alwaysOutputData": True, **({"onError": "continueRegularOutput"} if tolerant else {})}
    return node(name, "n8n-nodes-base.httpRequest", 4.2, p, pos, **{**settings, **extra})


def if_true(name, expr, pos):
    return node(name, "n8n-nodes-base.if", 2.2, {"conditions": {
        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose", "version": 2},
        "conditions": [{"id": str(uuid.uuid5(uuid.NAMESPACE_URL, name)), "leftValue": expr, "rightValue": "",
                        "operator": {"type": "boolean", "operation": "true", "singleValue": True}}],
        "combinator": "and"}, "options": {}}, pos)


def llm(name, pos, system, user, temperature, max_tokens, json_mode):
    """A Basic LLM Chain with its Azure OpenAI Chat Model (the deployment comes from Config, the
    endpoint and API version from the credential). A failed call becomes an error item."""
    node(name, "@n8n/n8n-nodes-langchain.chainLlm", 1.7, {
        "promptType": "define", "text": user, "hasOutputParser": False,
        "messages": {"messageValues": [{"type": "SystemMessagePromptTemplate", "message": system}]}}, pos,
        onError="continueRegularOutput", alwaysOutputData=True, retryOnFail=True, maxTries=3, waitBetweenTries=2000)
    options = {"temperature": temperature, "maxTokens": max_tokens, "timeout": 90000,
               **({"responseFormat": "json_object"} if json_mode else {})}
    model = node(f"Azure OpenAI ({name})", "@n8n/n8n-nodes-langchain.lmChatAzureOpenAi", 1,
                 {"model": "={{ " + CFG + ".ai.deployment }}", "options": options}, (pos[0], pos[1] + 200))
    ai_edges.append((model, name))
    return name


def sharepoint(name, pos, operation, **params):
    rl = {"__rl": True, "mode": "list", "value": ""}
    p = {"resource": "file", "operation": operation, "site": rl, "folder": rl, **params, "requestOptions": {}}
    return node(name, "n8n-nodes-base.microsoftSharePoint", 1, p, pos,
                **({"onError": "continueRegularOutput", "alwaysOutputData": True, "executeOnce": True} if operation == "download" else {}))


def config_node(config, pos):
    return node("Config", "n8n-nodes-base.set", 3.4, {"mode": "raw", "jsonOutput": json.dumps(config, indent=2), "options": {}}, pos)


def instance_api(x, th) -> list:
    """The n8n public API calls, on the instance under review."""
    n8n_api = {"authentication": "predefinedCredentialType", "nodeCredentialType": "n8nApi"}
    api = "={{ " + CFG + ".instanceUrl.replace(/\\/+$/, '') }}/api/v1"
    horizon_days = max(th["workflow_health_window_days"]["value"], th["workflow_abandonment_days"]["value"])
    return [
        http("List users", (next(x), 0), api + "/users", auth=n8n_api, query={"limit": "250", "includeRole": "true"}, paginate=50, tolerant=False),
        http("List workflows", (next(x), 0), api + "/workflows", auth=n8n_api, query={"limit": "250", "excludePinnedData": "false"}, paginate=50, tolerant=False),
        http("List projects", (next(x), 0), api + "/projects", auth=n8n_api, query={"limit": "250"}, paginate=50),
        # Team projects list their members on their own endpoint: one call per team project. With none,
        # one item with no id keeps the chain going; its call fails and is ignored.
        code("Team projects", TEAM_PROJECTS, (next(x), 0)),
        http("List project members", (next(x), 0), api + "/projects/{{ $json.id }}/users", auth=n8n_api,
             query={"limit": "250"}, executeOnce=False),
        http("List credentials", (next(x), 0), api + "/credentials", auth=n8n_api, query={"limit": "250"}, paginate=50),
        http("List variables", (next(x), 0), api + "/variables", auth=n8n_api, query={"limit": "250"}, paginate=50),
        http("List community packages", (next(x), 0), api + "/community-packages", auth=n8n_api, query={"limit": "250"}, paginate=50),
        # newest first; stop once a page reaches past the abandonment window
        http("List executions", (next(x), 0), api + "/executions", auth=n8n_api, query={"limit": "250", "includeData": "false"},
             paginate=EXEC_PAGES, stop=f" || ($response.body.data || []).some(e => new Date(e.startedAt).getTime() < Date.now() - {horizon_days} * 86400000)"),
        http("Security audit", (next(x), 0), api + "/audit", method="POST", auth=n8n_api, timeout=90000,
             body=json.dumps({"additionalOptions": {"categories": ["instance", "credentials", "database", "nodes", "filesystem"],
                                                    "daysAbandonedWorkflow": th["workflow_abandonment_days"]["value"]}})),
    ]


def instance_probes(x) -> list:
    """Unauthenticated requests to the instance's own URL."""
    site = "={{ " + CFG + ".instanceUrl.replace(/\\/+$/, '') }}"
    return [
        http("Probe /metrics", (next(x), 0), site + "/metrics", text=True, redirects=False, timeout=15000),
        http("Probe Swagger UI", (next(x), 0), site + "/api/v1/docs/", text=True, redirects=False, timeout=15000),
        http("Probe API", (next(x), 0), site + "/api/v1/workflows", text=True, redirects=False, timeout=15000),
        http("Probe plain HTTP", (next(x), 0), "={{ " + CFG + ".instanceUrl.replace(/\\/+$/, '').replace(/^https:/i, 'http:') }}/",
             text=True, redirects=False, timeout=15000),
        http("Probe HTTPS root", (next(x), 0), site + "/", text=True, redirects=False, timeout=15000),
    ]


def report_file(pos, binary="data"):
    # Version 1 on purpose: from 1.1, "toBinary" ignores dataIsBase64 and always decodes base64, which
    # turned the HTML into a 14-byte file. Version 1 writes the string as UTF-8 with our MIME type.
    return node("Report file", "n8n-nodes-base.convertToFile", 1, {"operation": "toBinary", "sourceProperty": "html",
                "binaryPropertyName": binary,
                "options": {"dataIsBase64": False, "fileName": "={{ $json.fileName }}", "mimeType": "text/html"}}, pos)


def findings_spreadsheet(pos, binary="data"):
    """findings.xlsx: the Code node builds the whole workbook (several sheets, which Convert to File
    cannot), as base64 in `xlsx`; "toBinary" decodes it into the file."""
    return node("Findings spreadsheet", "n8n-nodes-base.convertToFile", 1.1, {"operation": "toBinary", "sourceProperty": "xlsx",
                "binaryPropertyName": binary, "options": {"fileName": "={{ $json.xlsxName }}",
                "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}}, pos)


def email_report(source, pos, files=("data",)):
    """Outlook email to Config.recipients, with `files` (binary properties) attached; subject and body from `source`."""
    return node("Email report", "n8n-nodes-base.microsoftOutlook", 2, {
        "resource": "message", "operation": "send", "toRecipients": "={{ " + CFG + ".recipients }}",
        "subject": "={{ $('" + source + "').first().json.email.subject }}", "bodyContent": "={{ $('" + source + "').first().json.email.html }}",
        "additionalFields": {"bodyContentType": "html",
                             "attachments": {"attachments": [{"binaryPropertyName": f} for f in files]}}}, pos)


def workflow(name) -> dict:
    connections: dict = {}
    for a, b, out, *into in edges:  # into: the target's input, for nodes with several (Merge)
        outs = connections.setdefault(a, {"main": []})["main"]
        while len(outs) <= out:
            outs.append([])
        outs[out].append({"node": b, "type": "main", "index": into[0] if into else 0})
    for model, root in ai_edges:
        connections[model] = {"ai_languageModel": [[{"node": root, "type": "ai_languageModel", "index": 0}]]}
    return {
        "name": name, "nodes": list(nodes), "connections": connections,
        # Execution data would hold every workflow definition and variable of the instance, secrets included.
        "settings": {"executionOrder": "v1", "saveDataSuccessExecution": "none", "saveDataErrorExecution": "none",
                     "saveManualExecutions": False, "saveExecutionProgress": False, "callerPolicy": "workflowsFromSameOwner"},
        "pinData": {}, "active": False, "meta": {"templateCredsSetupCompleted": False},
    }


def reset():
    nodes.clear()
    edges.clear()
    ai_edges.clear()


def version_checks(x, with_arm: bool) -> list:
    """The installed version, its release date (GitHub) and the advisories that affect it (OSV)."""
    installed = "$('Resolve version').first().json.installed"
    return [
        code("Resolve version", engine_source() + "\n" + resolve_entry(with_arm), (next(x), 0)),
        http("GitHub release date", (next(x), 0), "=https://api.github.com/repos/n8n-io/n8n/releases/tags/n8n@{{ " + installed + " }}"),
        http("OSV advisories", (next(x), 0), "https://api.osv.dev/v1/query", method="POST",
             body="={{ JSON.stringify({version: " + installed + ", package: {name: 'n8n', ecosystem: 'npm'}}) }}"),
    ]


def build_mvp() -> dict:
    """Manual run, the instance's own data and the version checks, report emailed. No Azure, AI or history."""
    reset()
    catalog, policy = load_catalog(), load_policy()
    x = iter(range(0, 10**6, 220))
    chain(node("Run the review", "n8n-nodes-base.manualTrigger", 1, {}, (next(x), 0)),
          config_node(MVP_CONFIG, (next(x), 0)),
          *instance_api(x, policy["thresholds"]),
          *instance_probes(x),
          *version_checks(x, with_arm=False),
          code("Build report", engine_source() + "\n" + report_source() + "\n"
               + f"const CATALOG = {embed(catalog)}, POLICY = {embed(policy)};\n" + MVP_REPORT, (next(x), 0)))
    # Two files, one email: the Outlook node attaches only the files of its input item, so Merge puts
    # the report (binary "report") and the spreadsheet (binary "findings") on one item.
    rx = next(x)
    chain("Build report", report_file((rx, -120), binary="report"))
    xlsx = findings_spreadsheet((rx, 120), binary="findings")
    chain("Build report", xlsx)
    node("Both files", "n8n-nodes-base.merge", 3.2, {"mode": "combine", "combineBy": "combineByPosition", "options": {}}, (rx + 440, 0))
    edges.extend([("Report file", "Both files", 0, 0), (xlsx, "Both files", 0, 1)])
    chain("Both files", email_report("Build report", (rx + 660, 0), files=("report", "findings")))
    return workflow("n8n security review (MVP)")


def build() -> dict:
    reset()
    catalog, policy = load_catalog(), load_policy()
    engine, report = engine_source(), report_source()
    th = policy["thresholds"]
    arm = {"authentication": "genericCredentialType", "genericAuthType": "oAuth2Api"}
    arm_url = ("=https://management.azure.com/subscriptions/{{ " + CFG + ".azure.subscriptionId }}/resourceGroups/{{ "
               + CFG + ".azure.resourceGroup }}/providers/Microsoft.App/containerApps/")

    x = iter(range(0, 10**6, 220))
    collect = [
        node("Every Monday 06:00", "n8n-nodes-base.scheduleTrigger", 1.2,
             {"rule": {"interval": [{"field": "weeks", "weeksInterval": 1, "triggerAtDay": [1], "triggerAtHour": 6}]}}, (next(x), 0)),
        config_node(CONFIG, (next(x), 0)),
        code("Catalog & policy", f"return [{{json: {{catalog: {embed(catalog)}, policy: {embed(policy)}}}}}];", (next(x), 0)),
        *instance_api(x, th),
        http("ARM main app", (next(x), 0), arm_url + "{{ " + CFG + ".azure.mainApp }}", auth=arm,
             query={"api-version": "={{ " + CFG + ".azure.apiVersion }}"}),
        http("ARM worker app", (next(x), 0), arm_url + "{{ " + CFG + ".azure.workerApp || '-' }}", auth=arm,
             query={"api-version": "={{ " + CFG + ".azure.apiVersion }}"}),
        *instance_probes(x),
        sharepoint("Download history", (next(x), 0), "download"),
        node("Read history", "n8n-nodes-base.extractFromFile", 1.1, {"operation": "text", "destinationKey": "text", "options": {}},
             (next(x), 0), onError="continueRegularOutput", alwaysOutputData=True),
        sharepoint("Download exceptions", (next(x), 0), "download"),
        node("Read exceptions", "n8n-nodes-base.extractFromFile", 1.1, {"operation": "text", "destinationKey": "text", "options": {}},
             (next(x), 0), onError="continueRegularOutput", alwaysOutputData=True),
        *version_checks(x, with_arm=True),
        code("Analyze", engine + "\n" + ANALYZE, (next(x), 0)),
    ]
    chain(*collect)
    ax = next(x)
    if_true("AI review enabled?", "={{ $json.aiEnabled }}", (ax, 0))
    node("One item per node", "n8n-nodes-base.splitOut", 1, {"fieldToSplitOut": "queue", "options": {}}, (ax + 220, -160))
    llm("AI review", (ax + 440, -160), "={{ $json.system }}", "={{ $json.user }}", 0, 1200, json_mode=True)  # one call per queued node
    code("Score", engine + "\n" + SCORE, (ax + 660, 0))
    if_true("AI summary enabled?", "={{ $json.aiEnabled }}", (ax + 880, 0))
    llm("AI summary", (ax + 1100, -160), "={{ $json.summary.system }}", "={{ $json.summary.user }}", 0.2, 600, json_mode=False)
    rx = ax + 1320
    code("Render", report + "\n" + RENDER, (rx, 0))
    chain("Analyze", "AI review enabled?")
    edges.extend([("AI review enabled?", "One item per node", 0), ("AI review enabled?", "Score", 1)])
    chain("One item per node", "AI review", "Score", "AI summary enabled?")
    edges.extend([("AI summary enabled?", "AI summary", 0), ("AI summary enabled?", "Render", 1)])
    chain("AI summary", "Render")

    # outputs: the report (SharePoint + email), the findings spreadsheet, the history
    report_file((rx + 220, -200))
    sharepoint("Upload report", (rx + 440, -300), "upload", fileName="={{ $('Render').first().json.fileName }}", fileContents="data")
    email_report("Render", (rx + 440, -120))
    findings_spreadsheet((rx + 220, 40))
    sharepoint("Upload findings", (rx + 660, 40), "upload", fileName="={{ $('Render').first().json.xlsxName }}", fileContents="data")
    if_true("History readable?", "={{ $json.historyOk }}", (rx + 220, 220))
    node("History file", "n8n-nodes-base.convertToFile", 1.1, {"operation": "toText", "sourceProperty": "historyJson",
         "options": {"fileName": "history.json"}}, (rx + 440, 200))
    sharepoint("Upload history", (rx + 660, 200), "upload", fileName="history.json", fileContents="data")
    chain("Render", "Report file", "Upload report")
    chain("Report file", "Email report")
    chain("Render", "Findings spreadsheet", "Upload findings")
    chain("Render", "History readable?", "History file", "Upload history")
    return workflow("n8n security review (weekly)")


CONFIG = {
    "clientName": "Client SA", "instanceId": "prod", "instanceUrl": "https://n8n.client.example",
    "recipients": "secops@client.example",
    "azure": {"subscriptionId": "", "resourceGroup": "", "mainApp": "", "workerApp": "", "apiVersion": "2024-03-01"},
    "ai": {"enabled": True, "deployment": ""},
    "internalDomains": [], "edition": "auto", "admPattern": "", "n8nVersion": "", "ignoreControls": [], "vantage": "internal",
}


MVP_CONFIG = {"clientName": "Client SA", "instanceId": "prod", "instanceUrl": "https://n8n.client.example",
              "recipients": "secops@client.example", "edition": "auto", "admPattern": "", "n8nVersion": "",
              "ignoreControls": []}


if __name__ == "__main__":
    for out, make in ((OUT, build), (OUT_MVP, build_mvp)):
        out.write_text(json.dumps(make(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {out.relative_to(HERE.parent)} ({out.stat().st_size // 1024} KB, {len(nodes)} nodes)")
