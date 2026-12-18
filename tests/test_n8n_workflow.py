"""The n8n workflow edition (n8n/) against the Python tool.

Parity: both editions read the same mock instance and every stage must agree — the collected
envelopes, the findings, control results and scores, the AI prompts, and the report, byte for byte.
Workflow: the generated file is current, its node references resolve, it passes its own audit, and
its Code nodes, run in order with n8n's $() stubbed, produce the report, history and email."""
import base64
import copy
import json
import re
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import requests

py_mini_racer = pytest.importorskip("py_mini_racer")

import mock_services as M
from n8naudit.analyzer import analyze
from n8naudit.collectors import azure, n8n as nc
from n8naudit.report import builder

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "n8n"))
import build  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
VOLATILE = {"collected_at", "generated_at"}


def strip(o):
    if isinstance(o, dict):
        return {k: strip(v) for k, v in o.items() if k not in VOLATILE}
    if isinstance(o, list):
        return [strip(v) for v in o]
    return o


def n8n_response(r: requests.Response) -> dict:
    """What an HTTP Request node (full response, never error) outputs for this response."""
    try:
        body = r.json()
    except ValueError:
        body = r.text
    return {"statusCode": r.status_code, "headers": {k.lower(): v for k, v in r.headers.items()}, "body": body}


def model_reply(user: str, enum: list) -> dict:
    """A deterministic, adversarial model: it hallucinates, and it obeys an injection."""
    if "Ignore all previous instructions" in user:
        return {"findings": [], "injection_attempt_observed": True}
    out = [{"rule_id": "WF-MADE-UP-999", "confidence": "high", "tainted_input": None, "evidence": "hallucinated"}]
    if "eval(" in user and "WF-CODE-001" in enum:
        out.append({"rule_id": "WF-CODE-001", "confidence": "high", "tainted_input": "$json.expression", "evidence": "eval of input"})
    if "{{ $json.name }}" in user and "WF-CMD-001" in enum:
        out.append({"rule_id": "WF-CMD-001", "confidence": "low", "tainted_input": "$json.name", "evidence": "shell interpolation"})
    return {"findings": out, "injection_attempt_observed": False}


class FakeClient:
    deployment = "gpt-audit"

    def __init__(self):
        self.calls = []

    def chat(self, system, user, schema=None, **kw):
        self.calls.append({"system": system, "user": user, "schema": schema})
        if schema is None:
            return "Narrated summary."
        return model_reply(user, schema["properties"]["findings"]["items"]["properties"]["rule_id"]["enum"])


@pytest.fixture(scope="module")
def js():
    ctx = py_mini_racer.MiniRacer()
    ctx.eval(build.engine_source())
    ctx.eval(build.report_source())
    return ctx


@pytest.fixture(scope="module")
def inputs():
    """The same instance, collected by the Python tool and by the workflow's HTTP nodes."""
    n8n_url, up_url, servers = M.start()
    sess, h = requests.Session(), {"X-N8N-API-KEY": "test-key"}
    orig = nc.GITHUB_API, nc.OSV_API
    nc.GITHUB_API = nc.OSV_API = up_url
    try:
        api = nc.N8nApi(sess, n8n_url, "test-key")
        main = json.loads((FIX / "az-containerapp-main.json").read_text(encoding="utf-8"))
        worker = json.loads((FIX / "az-containerapp-worker.json").read_text(encoding="utf-8"))
        py = {"n8n": nc.collect_inventory(api), "platform": azure.collect_export(FIX / "az-containerapp-main.json", FIX / "az-containerapp-worker.json"),
              "probes": nc.probe(sess, n8n_url)}
        py["version"] = nc.collect_version(sess, api, image=azure.container_image(py["platform"]))

        get = lambda path, **kw: n8n_response(sess.get(n8n_url + path, allow_redirects=False, **kw))  # noqa: E731
        lists = {k: [get("/api/v1/" + p, headers=h)] for k, p in (
            ("users", "users"), ("workflows", "workflows"), ("projects", "projects"), ("credentials", "credentials"),
            ("variables", "variables"), ("packages", "community-packages"), ("executions", "executions"))}
        teams = [p["id"] for p in lists["projects"][0]["body"]["data"] if p["type"] == "team"]
        members = {pid: get(f"/api/v1/projects/{pid}/users", headers=h) for pid in teams}  # one call per team project
        audit = n8n_response(sess.post(n8n_url + "/api/v1/audit", headers=h, json={}))
        probes = {"metrics": get("/metrics"), "swagger": get("/api/v1/docs/"), "apiRoot": get("/api/v1/workflows"),
                  "plain": get("/"), "root": get("/")}
        yield {"py": py, "url": n8n_url, "up": up_url, "lists": lists, "members": members, "audit": audit, "probes": probes,
               "main": main, "worker": worker, "sess": sess}
    finally:
        nc.GITHUB_API, nc.OSV_API = orig
        for s in servers:
            s.shutdown()


@pytest.fixture(scope="module")
def js_envelopes(js, inputs):
    L = {k: js.call("listResult", v) for k, v in inputs["lists"].items()}
    L["members"] = {pid: js.call("listResult", [r]) for pid, r in inputs["members"].items()}
    n8n = js.call("collectInventory", L, inputs["url"], 7, 90)
    platform = js.call("azureEnvelope", inputs["main"], inputs["worker"], "offline az export (az-containerapp-main.json)")
    image = js.call("containerImage", platform)
    v = js.call("resolveVersion", inputs["audit"]["body"], image, None)
    s = inputs["sess"]
    gh = n8n_response(s.get(f"{inputs['up']}/repos/n8n-io/n8n/releases/tags/n8n@{v['installed']}"))
    osv = n8n_response(s.post(f"{inputs['up']}/v1/query", json={"version": v["installed"], "package": {"name": "n8n", "ecosystem": "npm"}}))
    version = js.call("versionEnvelope", v, gh["body"]["published_at"], True, osv["body"]["vulns"], inputs["audit"]["body"])
    probes = js.call("probesFrom", inputs["url"], inputs["probes"], "auditor workstation")
    return {"n8n": n8n, "platform": platform, "version": version, "probes": probes}


@pytest.mark.parametrize("part", ["n8n", "platform", "version", "probes"])
def test_collection_matches(inputs, js_envelopes, part):
    assert strip(js_envelopes[part]) == strip(inputs["py"][part])


OPTS = {"instanceId": "prod", "clientName": "Client Example SA", "vantage": "unspecified",
        "internalDomains": ["corp.local", "client.example"], "exceptions": [], "admPattern": None, "edition": None}


def chain_output(q) -> dict:
    """What the Basic LLM Chain outputs for one queued node, answered by the adversarial model."""
    return {"text": json.dumps(model_reply(q["user"], q["allowed_rule_ids"]))}


def run_js(js, env, catalog, policy, ai: bool):
    o = {**OPTS, "aiRequested": ai, "aiConfigured": ai, "deployment": "gpt-audit"}
    s1 = js.call("stage1", copy.deepcopy(env["n8n"]), env["platform"], env["version"], env["probes"], catalog, policy, o)
    responses = [chain_output(q) for q in s1["queue"]]
    result = js.call("stage2", s1, responses, env["n8n"], env["version"], catalog, policy, o)
    summary = {"text": "Narrated summary."} if ai else None
    text, source = js.call("execSummary", summary, result["exec_summary"]["facts"])
    result["exec_summary"].update(text=text, source=source)
    return s1, result


def run_py(env, catalog, policy, ai: bool):
    client = FakeClient() if ai else None
    res = analyze(copy.deepcopy(env["n8n"]), env["platform"], env["version"], env["probes"], catalog, policy,
                  instance_id="prod", client_name="Client Example SA", ai_client=client, ai_requested=ai,
                  internal_domains=OPTS["internalDomains"], vantage="unspecified", exceptions=[])
    return client, res


@pytest.mark.parametrize("ai", [False, True], ids=["no-ai", "with-ai"])
def test_analysis_matches(js, inputs, catalog, policy, ai):
    env = inputs["py"]  # both engines analyse the same envelopes; collection parity is checked above
    client, py = run_py(env, catalog, policy, ai)
    s1, res = run_js(js, env, catalog, policy, ai)
    py, res = strip(py), strip(res)
    for key in py:
        assert res[key] == py[key], key
    assert set(res) == set(py)
    if ai:  # the prompts sent to the model are identical, request for request
        sent = [{"system": q["system"], "user": q["user"]} for q in s1["queue"]]
        assert sent == [{"system": c["system"], "user": c["user"]} for c in client.calls if c["schema"]]


@pytest.mark.parametrize("ai", [False, True], ids=["no-ai", "with-ai"])
def test_report_is_identical(js, inputs, catalog, policy, ai):
    _, py = run_py(inputs["py"], catalog, policy, ai)
    assert js.call("render", py, catalog, None, None) == builder.render(py, catalog)


def test_trend_history_and_email(js, inputs, catalog, policy):
    _, res = run_js(js, inputs["py"], catalog, policy, False)
    prev = [{"run_at": "2026-09-14T06:00:00Z", "instance_id": "prod", "score": 35.0, "band_label": "Poor", "open_total": 50,
             "open_by_severity": {"critical": 9, "high": 20, "medium": 15, "low": 6}},
            {"run_at": "2026-09-01T06:00:00Z", "instance_id": "other", "score": 90.0, "band_label": "Good", "open_total": 1,
             "open_by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0}}]
    runs = js.call("mergeHistory", prev, res)
    assert [r["instance_id"] for r in runs] == ["prod", "prod"]          # other instances are not mixed in
    html = js.call("render", res, catalog, runs, None)
    total = res["stats"]["open_total"]
    assert "Evolution across runs" in html and "since 2026-09-14" in html
    assert f"{'+' if total > 50 else '−'}{abs(total - 50)}" in html
    mail = js.call("email", res, runs)
    assert "Client Example SA" in mail["subject"] and "since 2026-09-14" in mail["html"]
    note = js.call("render", res, catalog, None, "history unavailable")
    assert "history unavailable" in note


# --------------------------------------------------------------------------- the spreadsheet
def open_xlsx(data: bytes) -> dict:
    """{sheet name: rows of values}, as Excel would read them."""
    import io
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.load_workbook(io.BytesIO(data))
    return {ws.title: [list(r) for r in ws.iter_rows(values_only=True)] for ws in wb.worksheets}


def openpyxl_book(data: bytes):
    import io
    return pytest.importorskip("openpyxl").load_workbook(io.BytesIO(data))


def js_xlsx(js, result) -> bytes:
    import base64
    return base64.b64decode(js.call("xlsxBase64", js.call("workbookSheets", result)))


@pytest.mark.parametrize("ai", [False, True], ids=["no-ai", "with-ai"])
def test_the_spreadsheet_is_the_cli_spreadsheet(js, inputs, catalog, policy, tmp_path, ai):
    # the workflow writes the .xlsx itself (several sheets); it must read back exactly like the CLI's file
    _, py = run_py(inputs["py"], catalog, policy, ai)
    assert builder.write_xlsx(py, tmp_path / "cli.xlsx")
    cli = open_xlsx((tmp_path / "cli.xlsx").read_bytes())
    assert open_xlsx(js_xlsx(js, py)) == cli
    assert js.call("workbookSheets", py) == [{**s, "header": list(s["header"])} for s in builder.workbook_sheets(py)]


def test_spreadsheet_layout_and_owners(js, inputs, catalog, policy):
    _, py = run_py(inputs["py"], catalog, policy, False)
    book = open_xlsx(js_xlsx(js, py))
    vuln, bot = "ZZ-TEST — Deliberately vulnerable fixture (DO NOT ACTIVATE)", "Support assistant"
    # Overview first, then Platform, then one sheet per workflow with findings (names cut to Excel's 31 characters)
    ranked = [w["workflow_name"] for w in py["per_workflow"]]                 # lowest score first, as in the report
    assert list(book) == ["Overview", "Platform"] + [n[:31] for n in ranked if n != "Nightly CRM sync"]
    overview = {r[0]: r[1:] for r in book["Overview"][1:]}
    assert book["Overview"][0] == ["Scope", "Critical", "High", "Medium", "Low", "Open findings", "Not scored"]
    assert list(overview) == ["Platform", *ranked, "Total"]                     # every workflow, with findings or not
    for scope, sheet in (("Platform", "Platform"), (vuln, vuln[:31]), (bot, bot)):
        assert sum(overview[scope][4:]) == len(book[sheet]) - 1            # open + not scored = the rows of its sheet
    assert overview["Total"] == [sum(v[i] for k, v in overview.items() if k != "Total") for i in range(6)]
    # the open counts are the report's own figures
    assert overview["Total"][:5] == [py["stats"]["open_by_severity"][sv] for sv in ("critical", "high", "medium", "low")] \
        + [py["stats"]["open_total"]]
    assert overview["Nightly CRM sync"] == [0, 0, 0, 0, 0, 0]
    # owners: the instance owner and every admin on platform findings, the workflow owner on workflow findings
    owner = book["Platform"][0].index("Owner")
    assert {r[owner] for r in book["Platform"][1:]} == {"alice.martin@client.example, ADM-bob@client.example"}
    assert {r[owner] for r in book[vuln[:31]][1:]} == {"alice.martin@client.example"}
    assert {r[owner] for r in book[bot][1:]} == {"ADM-bob@client.example"}
    # long texts wrap, and Status offers its list, on every findings sheet (not on the overview)
    wb = openpyxl_book(js_xlsx(js, py))
    for ws in wb.worksheets[1:]:
        assert ws["G2"].alignment.wrap_text and ws["G2"].alignment.vertical == "top"
        assert [(dv.formula1, str(dv.sqref).split(":")[0]) for dv in ws.data_validations.dataValidation] == \
            [('"To do,In progress,Done,Accepted"', "J2")]
    assert not wb["Overview"].data_validations.dataValidation
    # what was found and how to fix it, per finding
    details, fix = book["Platform"][0].index("Vulnerability details"), book["Platform"][0].index("Recommendation")
    assert all("Impact: " in r[details] and r[fix] for s in list(book)[1:] for r in book[s][1:])
    assert any(r[details].startswith("Found:\n") for r in book["Platform"][1:])


def test_sheet_names_are_valid_and_unique(js):
    wanted = ["Overview", "a/b: [c]*?", "x" * 40, "X" * 40, "", "Platform"]
    got = json.loads(js.eval("JSON.stringify((() => { const used = new Set(['overview', 'platform']); return "
                             + json.dumps(wanted) + ".map((n) => sheetName(n, used)); })())"))
    used = {"overview", "platform"}
    assert got == [builder.sheet_name(n, used) for n in wanted]
    assert got == ["Overview (2)", "a b   c", "x" * 31, "X" * 27 + " (2)", "Workflow", "Platform (2)"]


def test_team_project_owner_is_the_project_admin(inputs, js_envelopes):
    # "Nightly CRM sync" sits in a team project; its members come from /projects/{id}/users
    for n8n in (inputs["py"]["n8n"], js_envelopes["n8n"]):
        assert next(w for w in n8n["workflows"] if w["name"] == "Nightly CRM sync")["owner_user_id"] == "u2"


# --------------------------------------------------------------------------- the MVP workflow
@pytest.fixture(scope="module")
def mvp():
    return json.loads(build.OUT_MVP.read_text(encoding="utf-8"))


def test_mvp_file_is_up_to_date(mvp):
    assert mvp == json.loads(json.dumps(build.build_mvp())), "run: python n8n/build.py"


def test_mvp_is_one_manual_chain_on_the_instance_alone(mvp, catalog, policy):
    names = [n["name"] for n in mvp["nodes"]]
    collect = names[:names.index("Build report") + 1]
    assert mvp["nodes"][0]["type"] == "n8n-nodes-base.manualTrigger"
    assert all(mvp["connections"][a]["main"] == [[{"node": b, "type": "main", "index": 0}]] for a, b in zip(collect, collect[1:]))
    assert collect[-4:-1] == ["Resolve version", "GitHub release date", "OSV advisories"]  # the version checks
    calls = json.dumps([n for n in mvp["nodes"] if n["type"] != "n8n-nodes-base.code"]).lower()  # what the nodes reach
    assert {n["type"] for n in mvp["nodes"]} == {"n8n-nodes-base.manualTrigger", "n8n-nodes-base.set", "n8n-nodes-base.httpRequest",
                                               "n8n-nodes-base.code", "n8n-nodes-base.convertToFile", "n8n-nodes-base.merge",
                                               "n8n-nodes-base.microsoftOutlook"}
    for absent in ("management.azure.com", "sharepoint", "openai"):
        assert absent not in calls, absent
    assert mvp["settings"]["saveDataSuccessExecution"] == "none"
    assert self_audit(mvp, catalog, policy) == only_tls_findings(mvp)


def wf_rules():
    from n8naudit.analyzer import workflows
    return workflows


def self_audit(w, catalog, policy) -> set:
    """The findings our own auditor raises on this workflow, inventory notes aside."""
    raw, _ = wf_rules().evaluate(wf_rules().build_graphs([{**w, "id": "self", "active": True}]), catalog, policy,
                                 {"protocol": "https"}, {"exec_stats": "none"})
    return {(f["rule_id"], f["node_name"]) for f in wf_rules().to_findings(raw, catalog, policy, {}, {}, "i") if not f["warning_only"]}


def only_tls_findings(w) -> set:
    """TLS verification is off on every HTTP Request node (internal CA), and our auditor says so:
    WF-HTTP-001 on each of them, and nothing else."""
    http = [n for n in w["nodes"] if n["type"] == "n8n-nodes-base.httpRequest"]
    assert http and all(n["parameters"]["options"]["allowUnauthorizedCerts"] is True for n in http)
    return {("WF-HTTP-001", n["name"]) for n in http}


def run_mvp(mvp, inputs, n8n_version="", **cfg):
    """Run the MVP's Code nodes in order; HTTP nodes answer from the mock services."""
    ctx = py_mini_racer.MiniRacer()
    code = {n["name"]: n["parameters"].get("jsCode") for n in mvp["nodes"]}
    data = {"Config": [{**build.MVP_CONFIG, "instanceUrl": inputs["url"], "clientName": "Client Example SA",
                        "n8nVersion": n8n_version, **cfg}],
            "Security audit": [inputs["audit"]],
            **{name: inputs["lists"][k] for k, name in LISTS.items()},
            **{name: [inputs["probes"][k]] for k, name in PROBES.items()}}

    def run(name):
        ctx.eval(f"var __d = {json.dumps(data)};")
        ctx.eval(STUB)
        data[name] = [i["json"] for i in json.loads(ctx.eval("JSON.stringify((function(){\n" + code[name] + "\n})())"))]

    run("Team projects")  # then one members call per team project, answered by the mock
    data["List project members"] = [inputs["members"].get(i["id"], {"statusCode": 404, "headers": {}, "body": {}})
                                    for i in data["Team projects"]]
    run("Resolve version")
    installed, s = data["Resolve version"][0]["installed"], inputs["sess"]
    data["GitHub release date"] = [n8n_response(s.get(f"{inputs['up']}/repos/n8n-io/n8n/releases/tags/n8n@{installed}"))]
    data["OSV advisories"] = [n8n_response(s.post(f"{inputs['up']}/v1/query", json={"version": installed}))]
    run("Build report")
    return data


def test_mvp_simulated_run_matches_the_cli(mvp, inputs, catalog, policy, tmp_path):
    data = run_mvp(mvp, inputs)
    out = data["Build report"][0]
    v = inputs["py"]["version"]  # the MVP has no Azure export, so no container image
    no_image = {**v, "version": {**v["version"], "container_image": None, "image_pinned": False}}
    py = analyze(copy.deepcopy(inputs["py"]["n8n"]), azure.empty(), no_image, inputs["py"]["probes"], catalog,
                 policy, instance_id="prod", client_name="Client Example SA", ai_requested=False, vantage="internal")
    assert out["score"] == py["scores"]["global"]["score"]
    for rule in ("PLT-VER-001", "PLT-VER-002"):  # the version checks are assessed, as in the CLI
        assert next(r for r in py["control_results"] if r["rule_id"] == rule)["status"] == "fail"
        assert f"<span class=\"muted mono\">{rule}</span>" in out["html"]
    assert f"{py['scores']['global']['score']:g}/100" in out["html"]
    for f in py["findings"]:  # every CLI finding appears in the report
        assert f["rule_id"] in out["html"]
    assert "Not run — not part of this workflow" in out["html"]
    assert "Evolution across runs" not in out["html"] and "SharePoint" not in out["email"]["html"]
    assert out["email"]["subject"].startswith("n8n security review — Client Example SA (prod)")
    assert out["fileName"].startswith("n8n-security-review-prod-") and out["fileName"].endswith(".html")
    assert out["xlsxName"] == out["fileName"][:-5] + "-findings.xlsx"
    assert builder.write_xlsx(py, tmp_path / "cli.xlsx")  # the emailed spreadsheet is the CLI's, sheet for sheet
    assert open_xlsx(base64.b64decode(out["xlsx"])) == open_xlsx((tmp_path / "cli.xlsx").read_bytes())
    assert "findings spreadsheet is attached" in out["email"]["html"]
    assert not [s for s in ("ghp_FAKE", "AKIAFAKE", "xoxb-FAKE") if s in json.dumps(out)]


def test_ignored_control_points_leave_the_review(mvp, inputs, catalog, policy, tmp_path):
    # e.g. MFA enforced by the client's identity provider, which n8n cannot see; given as in the Config node
    ignore = "plt-iam-003, PLT-IAM-004 ;WF-EXP-001 NOT-A-RULE"
    out = run_mvp(mvp, inputs, ignoreControls=ignore)["Build report"][0]
    v = inputs["py"]["version"]
    py = analyze(copy.deepcopy(inputs["py"]["n8n"]), azure.empty(), {**v, "version": {**v["version"], "container_image": None, "image_pinned": False}},
                 inputs["py"]["probes"], catalog, policy, instance_id="prod", client_name="Client Example SA", ai_requested=False,
                 vantage="internal", ignore=ignore)
    gone = {"PLT-IAM-003", "PLT-IAM-004", "WF-EXP-001"}
    assert not [f for f in py["findings"] if f["rule_id"] in gone]
    assert not [r for r in py["control_results"] if r["rule_id"] in gone]
    assert [i["rule_id"] for i in py["meta"]["ignored"]] == ["PLT-IAM-003", "PLT-IAM-004", "WF-EXP-001"]
    assert py["meta"]["ignored_unknown"] == ["NOT-A-RULE"]
    assert out["score"] == py["scores"]["global"]["score"]
    assert builder.write_xlsx(py, tmp_path / "cli.xlsx")
    assert open_xlsx(base64.b64decode(out["xlsx"])) == open_xlsx((tmp_path / "cli.xlsx").read_bytes())
    assert '<span class="muted mono">WF-EXP-001</span>' not in out["html"]
    assert "<code>PLT-IAM-003</code>" in out["html"] and "nothing was excluded for: NOT-A-RULE" in out["html"]
    # the same run without the list still reports them
    full = run_mvp(mvp, inputs)["Build report"][0]
    for rule in ("PLT-IAM-004", "WF-EXP-001"):  # failing without the list
        assert f'<span class="muted mono">{rule}</span>' in full["html"]
    assert "<td class='mono'>PLT-IAM-003</td>" in full["html"]  # not assessed without Azure: listed as such
    assert "<td class='mono'>PLT-IAM-003</td>" not in out["html"]
    assert "<th>Control points excluded</th><td>None" in full["html"] and full["score"] != out["score"]
    # a list works as well as a string
    assert run_mvp(mvp, inputs, ignoreControls=["PLT-IAM-003", "PLT-IAM-004", "WF-EXP-001", "NOT-A-RULE"])["Build report"][0]["score"] == out["score"]


def test_mvp_emails_the_report_and_the_spreadsheet(mvp):
    by = {n["name"]: n for n in mvp["nodes"]}
    out = lambda a: [(c["node"], c["index"]) for c in mvp["connections"][a]["main"][0]]  # noqa: E731
    assert out("Build report") == [("Report file", 0), ("Findings spreadsheet", 0)]
    # the Outlook node attaches only its input item's files, so Merge brings both onto one item
    assert out("Report file") == [("Both files", 0)] and out("Findings spreadsheet") == [("Both files", 1)]
    assert out("Both files") == [("Email report", 0)]
    assert by["Both files"]["parameters"]["combineBy"] == "combineByPosition"
    files = {by["Report file"]["parameters"]["binaryPropertyName"], by["Findings spreadsheet"]["parameters"]["binaryPropertyName"]}
    attached = {a["binaryPropertyName"] for a in by["Email report"]["parameters"]["additionalFields"]["attachments"]["attachments"]}
    assert files == attached == {"report", "findings"}
    # the Code node builds the workbook (several sheets) as base64; "toBinary" from 1.1 decodes base64
    sheet = by["Findings spreadsheet"]
    assert (sheet["parameters"]["operation"], sheet["parameters"]["sourceProperty"], sheet["typeVersion"]) == ("toBinary", "xlsx", 1.1)
    assert convert_to_file(sheet, {"xlsx": "UEsDBA=="}) == b"PK\x03\x04"  # a zip, as an .xlsx is


def test_mvp_version_from_config_comes_first(mvp, inputs):
    # the audit report says 2.10.0; the version typed in Config wins
    assert run_mvp(mvp, inputs, n8n_version="2.35.3")["Resolve version"][0]["installed"] == "2.35.3"
    assert run_mvp(mvp, inputs)["Resolve version"][0]["source"] == "audit:explicit_field"


def convert_to_file(node: dict, item: dict) -> bytes:
    """What n8n's Convert to File "toBinary" writes (packages/nodes-base/nodes/Files/ConvertToFile):
    only version 1 reads dataIsBase64; later versions always decode the source as base64."""
    import base64
    opts = node["parameters"]["options"]
    value = item[node["parameters"]["sourceProperty"]]
    if node["typeVersion"] == 1 and opts.get("dataIsBase64") is False:
        return value.encode("utf-8")
    return base64.b64decode(re.sub(r"[^A-Za-z0-9+/=]", "", value) + "===")


@pytest.mark.parametrize("path", [build.OUT, build.OUT_MVP], ids=["weekly", "mvp"])
def test_the_report_file_is_the_html_itself(path):
    # regression: on version 1.1 the HTML was decoded as base64 and emailed as a 14-byte file
    w = json.loads(path.read_text(encoding="utf-8"))
    node = next(n for n in w["nodes"] if n["name"] == "Report file")
    html = "<!doctype html>\n<html lang=\"en\"><title>n8n security review — Client</title></html>"
    assert convert_to_file(node, {"html": html}) == html.encode("utf-8")
    assert node["parameters"]["options"]["mimeType"] == "text/html"


# --------------------------------------------------------------------------- the workflow file
@pytest.fixture(scope="module")
def workflow():
    return json.loads(build.OUT.read_text(encoding="utf-8"))


def test_workflow_file_is_up_to_date(workflow):
    assert workflow == json.loads(json.dumps(build.build())), "run: python n8n/build.py"


def test_every_reference_resolves(workflow):
    names = {n["name"] for n in workflow["nodes"]}
    for src, by_type in workflow["connections"].items():
        assert src in names
        assert all(c["node"] in names for outs in by_type.values() for out in outs for c in out)
    for n in workflow["nodes"]:
        text = json.dumps(n["parameters"])
        refs = set(re.findall(r"\$\('([^']+)'\)", text)) | set(re.findall(r"one\('([^']+)'\)", text))
        assert refs <= names, (n["name"], refs - names)
    reached, todo = set(), ["Every Monday 06:00"]
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            todo += [c["node"] for out in workflow["connections"].get(name, {}).get("main", []) for c in out]
    models = {src: by_type["ai_languageModel"][0][0]["node"] for src, by_type in workflow["connections"].items()
              if "ai_languageModel" in by_type}
    assert set(models.values()) == {"AI review", "AI summary"} <= reached
    assert reached | set(models) == names


def test_ai_runs_on_the_built_in_azure_openai_nodes(workflow):
    by_name = {n["name"]: n for n in workflow["nodes"]}
    review, model = by_name["AI review"], by_name["Azure OpenAI (AI review)"]
    assert review["type"] == "@n8n/n8n-nodes-langchain.chainLlm" and review["onError"] == "continueRegularOutput"
    assert model["type"] == "@n8n/n8n-nodes-langchain.lmChatAzureOpenAi"
    assert model["parameters"]["options"]["responseFormat"] == "json_object"   # JSON mode
    assert model["parameters"]["options"]["temperature"] == 0
    assert not any(n["type"] == "n8n-nodes-base.httpRequest" and "openai" in json.dumps(n["parameters"]).lower()
                   for n in workflow["nodes"])


def test_the_workflow_passes_its_own_audit(workflow, catalog, policy):
    assert self_audit(workflow, catalog, policy) == only_tls_findings(workflow)


def test_execution_data_is_not_kept(workflow):
    # execution data would hold every workflow definition and variable of the instance
    s = workflow["settings"]
    assert s["saveDataSuccessExecution"] == "none" and s["saveDataErrorExecution"] == "none" and not s["saveManualExecutions"]


# --------------------------------------------------------------------------- a simulated run
LISTS = {"users": "List users", "workflows": "List workflows", "projects": "List projects", "credentials": "List credentials",
         "variables": "List variables", "packages": "List community packages", "executions": "List executions"}
PROBES = {"metrics": "Probe /metrics", "swagger": "Probe Swagger UI", "apiRoot": "Probe API", "plain": "Probe plain HTTP",
          "root": "Probe HTTPS root"}
FUTURE = (date.today() + timedelta(days=30)).isoformat()
STUB = ("var $ = (n) => ({first: () => ({json: __d[n][0]}), all: () => __d[n].map((j) => ({json: j})), "
        "isExecuted: Object.prototype.hasOwnProperty.call(__d, n)});")


NO_CREDENTIAL = {"error": "Node does not have any credentials set"}


def simulate(workflow, inputs, ai, history="[]", exceptions="[]", arm=None, ai_reply=chain_output):
    """Run the workflow's Code nodes in order; HTTP and SharePoint nodes answer from the mock services."""
    ctx = py_mini_racer.MiniRacer()
    code = {n["name"]: n["parameters"].get("jsCode") for n in workflow["nodes"]}
    data = {}

    def run(name):
        ctx.eval(f"var __d = {json.dumps(data)};")
        ctx.eval(STUB)
        data[name] = [i["json"] for i in json.loads(ctx.eval("JSON.stringify((function(){\n" + code[name] + "\n})())"))]

    def ok(body):
        return {"statusCode": 200, "headers": {}, "body": body}

    data["Config"] = [{**build.CONFIG, "instanceUrl": inputs["url"], "vantage": "unspecified",
                       "internalDomains": ["corp.local", "client.example"], "clientName": "Client Example SA",
                       "azure": {"subscriptionId": "sub", "resourceGroup": "rg", "mainApp": "ca-n8n-main",
                                 "workerApp": "ca-n8n-worker", "apiVersion": "2024-03-01"},
                       "ai": {"enabled": ai, "deployment": "gpt-audit"}}]
    run("Catalog & policy")
    for k, name in LISTS.items():
        data[name] = inputs["lists"][k]
    for k, name in PROBES.items():
        data[name] = [inputs["probes"][k]]
    data["Security audit"] = [inputs["audit"]]
    data["ARM main app"], data["ARM worker app"] = arm or ([ok(inputs["main"])], [ok(inputs["worker"])])
    data["Read history"] = [{"text": history} if history is not None else {"error": "404 itemNotFound"}]
    data["Read exceptions"] = [{"text": exceptions}]
    run("Team projects")  # then one members call per team project, answered by the mock
    data["List project members"] = [inputs["members"].get(i["id"], {"statusCode": 404, "headers": {}, "body": {}})
                                    for i in data["Team projects"]]
    run("Resolve version")
    installed, s = data["Resolve version"][0]["installed"], inputs["sess"]
    data["GitHub release date"] = [n8n_response(s.get(f"{inputs['up']}/repos/n8n-io/n8n/releases/tags/n8n@{installed}"))]
    data["OSV advisories"] = [n8n_response(s.post(f"{inputs['up']}/v1/query", json={"version": installed}))]
    run("Analyze")
    a = data["Analyze"][0]
    if a["aiEnabled"]:
        # JSON mode on Azure OpenAI refuses a request whose messages never mention JSON
        assert all("JSON object" in q["system"] for q in a["queue"])
        data["AI review"] = [ai_reply(q) for q in a["queue"]]
    run("Score")
    if data["Score"][0]["aiEnabled"]:
        data["AI summary"] = [{"text": "Narrated summary."}]
    run("Render")
    return data


@pytest.mark.parametrize("ai", [False, True], ids=["no-ai", "with-ai"])
def test_simulated_run_matches_the_cli(workflow, inputs, catalog, policy, ai):
    data = simulate(workflow, inputs, ai)
    env = {**inputs["py"], "platform": azure._envelope(inputs["main"], inputs["worker"], "ARM (live, n8n credential)")}
    _, py = run_py(env, catalog, policy, ai)
    res, py = strip(data["Score"][0]["result"]), strip(py)
    for key in set(py) - {"exec_summary"}:
        assert res[key] == py[key], key
    out = data["Render"][0]
    assert out["html"].startswith("<!doctype html>") and "Evolution across runs" in out["html"]
    assert ("Narrated summary." in out["html"]) is ai
    assert not [s for s in ("ghp_FAKE", "AKIAFAKE", "xoxb-FAKE") if s in json.dumps(out)]
    assert out["email"]["subject"].startswith("n8n security review — Client Example SA (prod)")
    assert json.loads(out["historyJson"])[-1]["open_total"] == py["stats"]["open_total"]


def test_simulated_run_keeps_history_and_applies_exceptions(workflow, inputs):
    prev = [{"run_at": "2026-09-14T06:00:00Z", "instance_id": "prod", "score": 30.0, "band_label": "Poor", "open_total": 99,
             "open_by_severity": {"critical": 9, "high": 40, "medium": 40, "low": 10}},
            {"run_at": "2026-09-14T06:00:00Z", "instance_id": "staging", "score": 80.0, "band_label": "Acceptable",
             "open_total": 3, "open_by_severity": {}}]
    ex = [{"match": {"rule_id": "PLT-NET-005"}, "reason": "accepted by the CISO", "expires_at": FUTURE}]
    out = simulate(workflow, inputs, False, history=json.dumps(prev), exceptions=json.dumps(ex))
    render = out["Render"][0]
    assert [h["instance_id"] for h in json.loads(render["historyJson"])] == ["prod", "staging", "prod"]  # others kept
    assert render["historyOk"] and "since 2026-09-14" in render["html"]
    f = next(f for f in out["Score"][0]["result"]["findings"] if f["rule_id"] == "PLT-NET-005")
    assert f["status"] == "accepted"
    assert any(r[4] == "PLT-NET-005" and r[9] == "Accepted" for r in open_xlsx(base64.b64decode(render["xlsx"]))["Platform"])


def test_failed_ai_calls_leave_controls_not_assessed(workflow, inputs):
    data = simulate(workflow, inputs, True, ai_reply=lambda q: {"error": "429 Too Many Requests"})
    res = data["Score"][0]["result"]
    assert res["meta"]["ai"]["stats"]["failed"] == len(data["Analyze"][0]["queue"])
    assert "Narrated summary." in data["Render"][0]["html"]  # the summary call is independent
    assert any(n["reason"] == "AI review did not complete for every node in this workflow" for n in res["not_assessed"])


def test_azure_is_skipped_without_a_credential(workflow, inputs):
    data = simulate(workflow, inputs, False, arm=([NO_CREDENTIAL], [NO_CREDENTIAL]))
    res = data["Score"][0]["result"]
    assert res["meta"]["platform_source"] == "none"
    na = {n["rule_id"] for n in res["not_assessed"] if n["reason"].startswith("no platform configuration source")}
    assert "PLT-NET-005" in na and "PLT-ISO-001" in na
    assert data["Resolve version"][0]["installed"] == "2.10.0"  # the version still comes from /audit


def test_azure_worker_without_a_credential_only_skips_drift(workflow, inputs):
    main = {"statusCode": 200, "headers": {}, "body": inputs["main"]}
    res = simulate(workflow, inputs, False, arm=([main], [NO_CREDENTIAL]))["Score"][0]["result"]
    iso = next(r for r in res["control_results"] if r["rule_id"] == "PLT-ISO-012")
    assert res["meta"]["platform_source"].startswith("ARM") and iso["status"] == "not_assessed"


def test_azure_set_up_but_unreadable_stops_the_run(workflow, inputs):
    denied = {"statusCode": 403, "headers": {}, "body": {"error": {"code": "AuthorizationFailed"}}}
    with pytest.raises(Exception, match="needs Reader"):
        simulate(workflow, inputs, False, arm=([denied], [denied]))


def test_unreadable_history_is_not_overwritten(workflow, inputs):
    out = simulate(workflow, inputs, False, history=None)["Render"][0]
    assert out["historyOk"] is False
    assert "could not be read from SharePoint" in out["html"]
