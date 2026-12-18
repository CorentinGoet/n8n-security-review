# n8n security configuration review — one-shot edition

A command-line tool that reviews an n8n instance's security configuration and produces a
Wavestone-branded HTML report and a findings spreadsheet. It runs the same controls as the
recurring n8n-hosted audit (catalog 1.3.0, 111 controls), without the history features:
no run-to-run diff, no trend line, no SharePoint state.

For the recurring review, the same analysis also ships as an n8n workflow that runs weekly on
the instance it audits, keeps the run history in SharePoint and emails the report: see
[Weekly n8n workflow](#weekly-n8n-workflow).

```
collect ──► analyze ──► report
  n8n API        deterministic rules      report.html   (self-contained, offline)
  Azure / file   + optional AI review     findings.xlsx (overview + a sheet per scope)
  probes         + scoring                results.json
```

## Install

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt        # requests; openpyxl and azure-identity are optional
```

Python 3.9 or later. No other runtime dependency; the report embeds its own fonts and charts.

## Quick start

The n8n API key is read from `N8N_API_KEY` or prompted for. It is never accepted as an
argument, so it stays out of shell history and process listings.

**Azure Container Apps, live** (needs `az login`, a service principal, or `AZURE_ACCESS_TOKEN`):
```bash
export N8N_API_KEY=...
python n8n_audit.py run --url https://n8n.client.com --client "Client SA" --instance-id prod \
  --azure-subscription <sub-id> --azure-resource-group rg-n8n \
  --azure-app ca-n8n-main --azure-worker-app ca-n8n-worker \
  --internal-domains client.local,client.fr
```

**Azure, without access** — ask the client to run
`az containerapp show -g <rg> -n <app> -o json > main.json` (and the same for the worker):
```bash
python n8n_audit.py run --url https://n8n.client.com --client "Client SA" \
  --azure-export main.json --azure-export-worker worker.json
```

**Not hosted on Azure** — any of `.env`, `printenv` output, `docker exec <c> env`,
a JSON object, or `docker inspect <container>`:
```bash
python n8n_audit.py run --url https://n8n.client.com --client "Client SA" --env-file n8n.env
```

**Without AI**: add `--no-ai`, or simply leave the Azure OpenAI variables unset.

Stages can also run separately — collect at the client site, analyse and report later:
```bash
python n8n_audit.py collect --url ... --client "Client SA"      # writes reviews/<client>-<id>-<date>/collected/
python n8n_audit.py analyze --dir reviews/client-sa-prod-20260925-1400
python n8n_audit.py report  --dir reviews/client-sa-prod-20260925-1400
```

## Access required

| Source | What it needs | If absent |
|---|---|---|
| n8n public API | API key of the **instance owner or an admin**; scopes to list users, workflows, projects, credentials, executions, variables, community packages, and **audit** | users/workflows are mandatory; the rest degrade coverage |
| Platform configuration | Azure **Reader** on the container app(s), *or* an `az containerapp show` export, *or* an env file | 42 environment-dependent controls are *not assessed* |
| Version & advisories | outbound HTTPS to `api.github.com` and `api.osv.dev` | patch-lag and advisory controls are *not assessed* |
| AI review (optional) | Azure OpenAI deployment supporting structured outputs | AI-only controls are *not assessed*; summary uses a template |

Azure secret **values** are never requested (`listSecrets` is out of scope on purpose). The
review only checks whether each secret arrives as a secret reference, which Reader shows.

### Azure OpenAI

```bash
export AZURE_OPENAI_ENDPOINT=https://<resource>.openai.azure.com
export AZURE_OPENAI_DEPLOYMENT=<deployment>
export AZURE_OPENAI_API_KEY=...          # or omit to use Entra ID via azure-identity
export AZURE_OPENAI_API_VERSION=2024-10-21
```

## Options worth knowing

| Option | Purpose |
|---|---|
| `--vantage internet` | Say the workstation is outside the client network. Probes then stand in for ingress configuration when there is no Azure data. |
| `--internal-domains a,b` | Extra domains to redact before anything is sent to the AI service. |
| `--edition community\|enterprise` | Set the licence edition when auto-detection is inconclusive (the public API does not expose it). |
| `--n8n-version X.Y.Z` | Installed version, if `/audit` cannot report it (read it from the editor's *About* dialog). |
| `--adm-pattern REGEX` | Client-specific naming of dedicated admin accounts. The default is uppercase `ADM` anywhere in the username, or an `adm-` prefix. |
| `--ignore IDS` | Control points to leave out, e.g. `PLT-IAM-003,PLT-IAM-004` when MFA is enforced by an external identity provider that n8n cannot see. They are neither failures nor passes, and the report lists them under *Scope & method*. |
| `--exceptions file.json` | Accepted risks: `[{"match": {"rule_id": "...", "scope_id": "..."}, "reason": "...", "approved_by": "...", "expires_at": "2026-12-31"}]` |
| `--ca-bundle path` | Instances behind a private CA. TLS verification is never disabled. |
| `--no-probes` | Skip the unauthenticated HTTP probes (`/metrics`, swagger, API root, HTTP→HTTPS). |
| `--catalog / --policy` | Alternative control catalog or scoring policy (thresholds, weights, bands). |

## Output

```
reviews/<client>-<instance>-<date>/        (owner-only permissions)
  report.html      the deliverable — self-contained, opens offline, loads nothing remote
  findings.xlsx    Overview (open findings by severity: the platform, then each workflow),
                   Platform, then one sheet per workflow with findings: what was found,
                   the recommendation, the owner, a status drop-down and a comment column
  results.json     everything the report shows, machine-readable
  review.log
  collected/       raw collection — contains FULL WORKFLOW DEFINITIONS, which may hold live
                   secrets. Handle and delete per the engagement's data-handling terms.
```

## How it judges

- **Control points, not findings, are scored.** Each control point is weighted by severity
  (critical 10, high 5, medium 2, low 1); the score is the weighted share of *assessed*
  control points that pass. A control point counts once however many workflows it is checked
  on: it fails as soon as it fails on the platform or on one workflow, at the worst severity
  found. The overall score covers every control point of the catalog this way; each
  workflow's own score covers that workflow alone.
- **Owners.** Platform findings name the instance owner and every admin. Workflow findings
  name the owner of the workflow's personal project, or the admin of its team project.
- **Each finding explains its control.** The report opens every finding with how the
  setting works and why it is checked (`background` in the catalog), then the current
  configuration, the impact and the fix.
- **Grade cap.** While any critical finding is open, the grade cannot exceed
  *Needs attention*. The number is shown unchanged, with the reason.
- **Not assessed ≠ passed.** A control whose data could not be collected is excluded from
  the score and listed with its reason. A control that does not apply (a SQL control on a
  workflow with no database node) is *not applicable* and is not counted at all.
- **Reachability.** Each workflow is analysed as a graph. Code, command, SQL and file nodes
  reachable from an untrusted trigger (webhook, form, chat, MCP, email, or an unrestricted
  sub-workflow call) are graded higher than the same nodes behind a schedule.
- **AI review, bounded.** Content is redacted and re-scanned before sending; nothing is
  sent if the re-scan finds a secret. The model can only return rule IDs offered for that
  node type, can add findings but never remove a deterministic one, and a node it failed
  to review leaves its AI-only controls *not assessed*. Content attempting to manipulate
  the reviewer is reported as `WF-CFG-008`, even when the model complied with it.

### Known limits of the public API

These controls are always *not assessed* through the API, whatever the access level:
licence details, execution-data redaction, email verification, external secrets, log
streaming and its event selection, local passwords alongside SSO, last sign-in dates,
and the API key inventory. The report lists them under *Scope & method*.

## Weekly n8n workflow

`n8n/n8n-security-review.json` is an importable workflow that runs the same controls, scoring and
report on a schedule, on the instance it audits. It adds the history: each run is appended to
`history.json` in a SharePoint folder, the report gains an *Evolution across runs* section (open
findings per run, score, change since the previous run), and the report is emailed.

```
Monday 06:00 ─► collect (n8n API, Azure ARM, probes, SharePoint history) ─► analyze ─► AI review ─► score
             ─► report ─┬─► SharePoint: report-<date>.html, <date>-findings.xlsx, history.json
                        └─► Outlook: email with the report attached
```

The analysis runs in Code nodes built from `n8n/src/*.js`, a port of the Python analyzer.
`tests/test_n8n_workflow.py` holds the two editions to the same result on identical input: same
envelopes, findings, scores and AI prompts, and a byte-identical report.

**MVP.** `n8n/n8n-security-review-mvp.json` is the smallest useful version: a manual trigger, the
n8n API calls and the probes against the instance's own URL, the version checks (*Resolve
version*, *GitHub release date*, *OSV advisories*), one *Build report* node, and an email to
`recipients` with two attachments: the HTML report and the findings spreadsheet (the CLI's
`findings.xlsx`, sheet for sheet). No Azure, no AI, no SharePoint history. It needs two credentials, *n8n API* on the
*List …* and *Security audit* nodes and *Microsoft Outlook OAuth2* on *Email report*, and the
**Config** node filled in (client name, instance id, public URL, recipients). The
environment-dependent and AI-only controls are reported as not assessed.

**The installed version.** n8n only reports its version in the `/audit` *Outdated instance*
section, which it adds when it can reach `api.n8n.io` and the instance is behind. On an internal
network, set `n8nVersion` in **Config** (*Help → About n8n*); it takes priority, and must be
updated after each upgrade. The version checks also need the instance to reach `api.github.com` and
`api.osv.dev`; without them, the two version controls stay not assessed.

**Leaving control points out.** List their IDs in `ignoreControls` in **Config** (both workflows),
as a list or a string: `"ignoreControls": ["PLT-IAM-003", "PLT-IAM-004"]` for a client whose
identity provider enforces MFA. They leave the findings, the spreadsheet and the score, and the
report names them under *Scope & method*, with any ID that is not in the catalog (a typo excludes
nothing). The IDs are the grey codes on each finding, e.g. `PLT-IAM-004`.

**Set up**

1. Import `n8n/n8n-security-review.json` (*Workflows → Import from file*).
2. Fill in the **Config** node: client name, instance id and public URL, recipients, the Azure
   container apps, the Azure OpenAI deployment name, internal domains to redact.
3. Create the credentials and select them in the nodes:

   | Credential | Nodes | Needs |
   |---|---|---|
   | n8n API | *List …*, *Security audit* | API key of the owner or an admin, with the audit scope |
   | OAuth2 API, grant type *Client Credentials*, token URL `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`, scope `https://management.azure.com/.default` | *ARM main app*, *ARM worker app* | a service principal with **Reader** on the container apps |
   | Azure OpenAI (API key or Entra ID), which holds the endpoint and API version | *Azure OpenAI (AI review)*, *Azure OpenAI (AI summary)* | a chat deployment supporting JSON mode |
   | Microsoft SharePoint OAuth2 | *Download …*, *Upload …* | read/write on the review folder |
   | Microsoft Outlook OAuth2 | *Email report* | send mail |

4. In SharePoint, create the review folder and upload a `history.json` containing `[]` (and, for
   accepted risks, an `exceptions.json` in the format of `--exceptions`). Select the site, the
   folder and the file in *Download history* and *Download exceptions*, and the site and folder in
   the three *Upload* nodes.
5. Not on Azure: leave the ARM credential empty (or `azure.subscriptionId` empty). The Azure part is
   then skipped and the 42 environment-dependent controls are reported as not assessed. Once a
   credential is set, an Azure error (a missing Reader role, a wrong app name) stops the run
   instead of silently dropping those controls. No AI: set `ai.enabled` to false.
6. Activate the workflow.

Worth knowing:

- **Execution data is not saved.** It would hold every workflow definition and variable of the
  instance, secrets included. To debug a failed run, enable saving in the workflow settings for that
  run only.
- A history file that cannot be read is never overwritten: the report says so and the run is not
  recorded, so a transient SharePoint error cannot erase the history.
- The AI review runs on n8n's Basic LLM Chain and Azure OpenAI Chat Model nodes, in JSON mode.
  Unlike the CLI's strict schema, JSON mode does not stop the model from naming a rule it was not
  offered; such answers are discarded and counted, as in the CLI, and a failed or malformed answer
  leaves that node's AI-only controls not assessed.
- **TLS certificate checks are off** on every HTTP Request node of both workflows, because the
  instances under review use certificates from the company's internal CA. Anyone able to intercept
  that traffic could capture the n8n API key, and the review reports its own workflow under
  `WF-HTTP-001`. The better setting: trust the CA with `NODE_EXTRA_CA_CERTS` on the n8n container,
  then turn *Ignore SSL Issues* off again in the HTTP Request nodes (or in `n8n/build.py`).
- Probes run from inside the instance's network (`vantage: internal`); exposure is judged from the
  Azure ingress configuration.
- After changing `n8n/src/*.js`, the catalog, the policy or the report styles, rebuild the file:
  `python n8n/build.py` (a test fails while it is stale).

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Unit tests cover each rule family, taint analysis, redaction, scoring and grade caps, exceptions,
the collectors (CVSS, version resolution, env files, Azure exports, API paging, probes) and the
report. `tests/test_e2e.py` runs the CLI end to end against local mock services (n8n, Azure
OpenAI, GitHub, OSV) with a deliberately vulnerable workflow: with AI, without AI, and as separate
collect / analyze / report stages. The mock model behaves adversarially — it hallucinates rule
IDs and obeys a prompt injection — so the checks prove the tool enforces its own guarantees rather
than trusting the model, and every request sent to it is inspected for secrets and internal hosts.

## Relationship to the n8n-hosted audit

The rule logic is a port of the SEC-04/05/06/07 workflows. A parity run on identical input
gives the same result on all 64 platform controls. On workflows, three bugs found in the
workflow version are fixed here:

1. A secret inside a Code node was reported twice (`WF-CODE-004` and `WF-CFG-001`).
2. `WF-HTTP-002` missed plaintext URLs written as n8n expressions (`=http://...`).
3. Sticky notes never reached the AI review, so a prompt-injection note went unseen.

The first two are worth backporting to SEC-05.
