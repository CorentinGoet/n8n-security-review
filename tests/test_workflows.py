import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from helpers import workflow
from n8naudit.analyzer import workflows as wf

HOOK, CODE, SHELL = "n8n-nodes-base.webhook", "n8n-nodes-base.code", "n8n-nodes-base.executeCommand"
AGENT, SCHED = "@n8n/n8n-nodes-langchain.agent", "n8n-nodes-base.scheduleTrigger"
FACTS = {"protocol": "https", "allow_insecure": False, "ssrf_protection_enabled": False}


def run(catalog, policy, *workflows, facts=FACTS, coverage=None):
    graphs = wf.build_graphs(list(workflows))
    raw, queue = wf.evaluate(graphs, catalog, policy, facts, coverage or {})
    return graphs, raw, queue


def hits(raw) -> set:
    return {(r["rule_id"], r["node"]["name"] if r["node"] else None) for r in raw}


@pytest.fixture(scope="module")
def fixture_run(catalog, policy):
    fx = json.loads((Path(__file__).parent / "fixture-vulnerable-workflow.json").read_text(encoding="utf-8"))
    w = {"id": "vuln", "name": fx["name"], "active": True, "nodes": fx["nodes"], "connections": fx["connections"],
         "settings": fx["settings"], "pin_data": fx["pinData"]}
    graphs, raw, queue = run(catalog, policy, w)
    return graphs[0], raw, queue, wf.to_findings(raw, catalog, policy, FACTS, {}, "i")


# --------------------------------------------------------------------------- graph
def test_taint_follows_main_connections_only_from_untrusted_triggers(catalog, policy):
    g = wf.build_graphs([workflow([("Hook", HOOK), ("A", CODE), ("B", SHELL), ("Cron", SCHED), ("C", CODE)],
                                  edges=[("Hook", "A"), ("A", "B"), ("Cron", "C")])])[0]
    n = {x["name"]: x for x in g["nodes"]}
    assert [n[k]["tainted"] for k in ("Hook", "A", "B", "Cron", "C")] == [True, True, True, False, False]
    assert (n["A"]["taint_depth"], n["B"]["taint_depth"]) == (1, 2)
    assert n["B"]["taint_origin"] == [HOOK]
    assert g["untrusted_trigger_types"] == [HOOK] and g["reaches_dangerous_node"]


def test_tools_of_a_tainted_agent_are_tainted(catalog, policy):
    g = wf.build_graphs([workflow([("Hook", HOOK), ("Agent", AGENT), ("Tool", "@n8n/n8n-nodes-langchain.toolCode")],
                                  edges=[("Hook", "Agent")], tools=[("Tool", "Agent")])])[0]
    n = {x["name"]: x for x in g["nodes"]}
    assert n["Tool"]["tainted"] and n["Tool"]["taint_depth"] == 2
    assert n["Agent"]["agent_tools"] == [{"name": "Tool", "type": "@n8n/n8n-nodes-langchain.toolCode"}]


@pytest.mark.parametrize("policy_value,open_", [(None, True), ("any", True), ("workflowsFromAList", False)])
def test_sub_workflow_trigger_is_untrusted_unless_callers_are_restricted(catalog, policy, policy_value, open_):
    w = workflow([("In", "n8n-nodes-base.executeWorkflowTrigger"), ("Run", CODE)], edges=[("In", "Run")],
                 settings={"errorWorkflow": "e", **({"callerPolicy": policy_value} if policy_value else {})})
    g, raw, _ = run(catalog, policy, w)
    assert g[0]["caller_policy_open"] is open_
    assert g[0]["nodes"][1]["tainted"] is open_
    assert (("WF-EXP-007", None) in hits(raw)) is open_


# --------------------------------------------------------------------------- the vulnerable fixture
@pytest.mark.parametrize("rule,node", [
    ("WF-EXP-001", "Webhook (no auth)"),
    ("WF-EXP-003", "Webhook (no auth)"),
    ("WF-NODE-001", "Code (vulnerable)"),
    ("WF-CODE-004", "Code (vulnerable)"),
    ("WF-SQL-001", "Postgres (injectable)"),
    ("WF-SQL-003", "Postgres (raw query for an insert)"),
    ("WF-NODE-002", "Shell (injectable)"),
    ("WF-HTTP-001", "HTTP (insecure)"),
    ("WF-HTTP-002", "HTTP (insecure)"),        # plaintext URL written as an expression (=http://...)
    ("WF-FS-001", "Read file (traversal)"),
    ("WF-CFG-004", "Set (uses $env)"),
    ("WF-NODE-005", "Shell (disabled but retained)"),
    ("WF-CFG-002", "Ops runbook"),
    ("WF-CFG-005", None),
])
def test_fixture_raises(fixture_run, rule, node):
    assert (rule, node) in hits(fixture_run[1])


def test_fixture_secret_in_code_is_reported_once(fixture_run):
    # regression: the code body used to raise WF-CODE-004 and WF-CFG-001 for the same secret
    assert ("WF-CFG-001", "Code (vulnerable)") not in hits(fixture_run[1])


def test_fixture_disabled_node_is_not_inventoried_as_active(fixture_run):
    assert ("WF-NODE-002", "Shell (disabled but retained)") not in hits(fixture_run[1])


def test_fixture_reachability_raises_severity(fixture_run):
    findings = {(f["rule_id"], f["node_name"]): f for f in fixture_run[3]}
    tainted = findings[("WF-NODE-001", "Code (vulnerable)")]
    trusted = findings[("WF-NODE-001", "Code (identical family, trusted input)")]
    assert (tainted["severity"], tainted["severity_escalated"]) == ("high", True)
    assert (trusted["severity"], trusted["severity_escalated"]) == ("low", False)
    assert findings[("WF-EXP-001", "Webhook (no auth)")]["severity"] == "critical"


def test_fixture_findings_are_unique(fixture_run):
    ids = [f["finding_id"] for f in fixture_run[3]]
    assert len(ids) == len(set(ids))


def test_fixture_queue(fixture_run):
    queue = {q["node_name"]: q for q in fixture_run[2]}
    assert queue["Reviewer note"]["prompt_family"] == "secret_detection"   # sticky notes reach the AI review
    assert "WF-CFG-008" in queue["Reviewer note"]["allowed_rule_ids"]
    assert queue["Code (vulnerable)"]["prompt_family"] == "code_review"
    assert "Shell (disabled but retained)" not in queue      # disabled nodes are not reviewed
    assert "Webhook (no auth)" not in queue and "Schedule" not in queue  # triggers are not reviewed
    assert all(set(q["allowed_rule_ids"]) for q in queue.values())


# --------------------------------------------------------------------------- individual rules
@pytest.mark.parametrize("facts,fires", [({**FACTS, "protocol": "http"}, True), ({**FACTS, "allow_insecure": True}, True),
                                         (FACTS, False)])
def test_basic_auth_webhook_over_plaintext(catalog, policy, facts, fires):
    _, raw, _ = run(catalog, policy, workflow([("Hook", HOOK, {"authentication": "basicAuth"})]), facts=facts)
    assert (("WF-EXP-002", "Hook") in hits(raw)) is fires
    assert ("WF-EXP-001", "Hook") not in hits(raw)


@pytest.mark.parametrize("node_type,params,rule", [
    ("n8n-nodes-base.formTrigger", {}, "WF-EXP-004"),
    ("@n8n/n8n-nodes-langchain.chatTrigger", {"public": True}, "WF-EXP-005"),
    ("@n8n/n8n-nodes-langchain.mcpTrigger", {}, "WF-EXP-006"),
])
def test_unauthenticated_triggers(catalog, policy, node_type, params, rule):
    _, raw, _ = run(catalog, policy, workflow([("T", node_type, params)]))
    assert (rule, "T") in hits(raw)
    _, raw, _ = run(catalog, policy, workflow([("T", node_type, {**params, "authentication": "basicAuth"})]))
    assert (rule, "T") not in hits(raw)


def test_private_chat_trigger_is_not_public_exposure(catalog, policy):
    _, raw, _ = run(catalog, policy, workflow([("T", "@n8n/n8n-nodes-langchain.chatTrigger", {"public": False})]))
    assert ("WF-EXP-005", "T") not in hits(raw)


def test_agent_with_dangerous_tool_only_matters_when_reachable(catalog, policy):
    tool = ("Tool", "@n8n/n8n-nodes-langchain.toolCode")
    reachable = workflow([("Hook", HOOK), ("Agent", AGENT), tool], edges=[("Hook", "Agent")], tools=[("Tool", "Agent")])
    internal = workflow([("Cron", SCHED), ("Agent", AGENT), tool], edges=[("Cron", "Agent")], tools=[("Tool", "Agent")])
    assert ("WF-AGENT-001", "Agent") in hits(run(catalog, policy, reachable)[1])
    assert ("WF-AGENT-001", "Agent") not in hits(run(catalog, policy, internal)[1])


def test_agent_with_open_tool(catalog, policy):
    w = workflow([("Agent", AGENT), ("Http", "@n8n/n8n-nodes-langchain.toolHttpRequest")], tools=[("Http", "Agent")])
    assert ("WF-AGENT-002", "Agent") in hits(run(catalog, policy, w)[1])


def test_http_header_secret_is_reported_as_http_004_not_cfg_001(catalog, policy):
    w = workflow([("Http", "n8n-nodes-base.httpRequest", {"url": "https://api.example.com", "headerParameters": {
        "parameters": [{"name": "Authorization", "value": "ghp_" + "A" * 36}]}})])
    h = hits(run(catalog, policy, w)[1])
    assert ("WF-HTTP-004", "Http") in h and ("WF-CFG-001", "Http") not in h


@pytest.mark.parametrize("url,fires", [("http://api.example.com", True), ("=http://{{ $json.host }}/x", True),
                                       ("http://localhost:8080", False), ("https://api.example.com", False)])
def test_plaintext_http(catalog, policy, url, fires):
    w = workflow([("Http", "n8n-nodes-base.httpRequest", {"url": url})])
    assert (("WF-HTTP-002", "Http") in hits(run(catalog, policy, w)[1])) is fires


def test_secret_in_generic_node_parameter_and_pin_data(catalog, policy):
    w = workflow([("Set", "n8n-nodes-base.set", {"values": {"apiKey": "ghp_" + "A" * 36}})],
                 pin_data={"Set": [{"json": {"token": "xoxb-" + "1" * 20}}]})
    h = hits(run(catalog, policy, w)[1])
    assert ("WF-CFG-001", "Set") in h and ("WF-CFG-003", None) in h


@pytest.mark.parametrize("code,rule", [
    ("const k = process.env.SECRET", "WF-CODE-005"),
    ("import os\nos.environ['X']", "WF-CODE-005"),
    ("https.request({rejectUnauthorized: false})", "WF-CODE-006"),
])
def test_code_heuristics(catalog, policy, code, rule):
    assert (rule, "C") in hits(run(catalog, policy, workflow([("C", CODE, {"jsCode": code})]))[1])


@pytest.mark.parametrize("query,rule,fires", [
    ("=SELECT * FROM t WHERE id = {{ $json.id }}", "WF-SQL-001", True),
    ("SELECT * FROM t WHERE id = $1", "WF-SQL-001", False),
    ("DELETE FROM t WHERE id = 1", "WF-SQL-003", True),
    ("SELECT a FROM t JOIN u ON t.id = u.id", "WF-SQL-003", False),  # not a simple statement
])
def test_sql_rules(catalog, policy, query, rule, fires):
    w = workflow([("Db", "n8n-nodes-base.postgres", {"operation": "executeQuery", "query": query})])
    assert ((rule, "Db") in hits(run(catalog, policy, w)[1])) is fires


def test_community_node_is_inventoried(catalog, policy):
    assert ("WF-NODE-004", "X") in hits(run(catalog, policy, workflow([("X", "n8n-nodes-acme.thing")]))[1])
    assert ("WF-NODE-004", "X") not in hits(run(catalog, policy, workflow([("X", "@n8n/n8n-nodes-langchain.agent")]))[1])


def test_health_rules(catalog, policy):
    th = policy["thresholds"]
    old = (datetime.now(timezone.utc) - timedelta(days=th["workflow_abandonment_days"]["value"] + 5)).isoformat()
    stats = {"total_window": th["workflow_health_min_runs"]["value"], "error_window": 9,
             "error_rate_pct": th["workflow_error_rate_pct"]["value"] + 1, "last_run_at": old, "window_days": 7}
    h = hits(run(catalog, policy, workflow([("S", SCHED)], exec_stats=stats))[1])
    assert ("WF-HEALTH-001", None) in h and ("WF-HEALTH-002", None) in h

    recent = {**stats, "error_rate_pct": 0, "last_run_at": datetime.now(timezone.utc).isoformat()}
    h = hits(run(catalog, policy, workflow([("S", SCHED)], exec_stats=recent))[1])
    assert ("WF-HEALTH-001", None) not in h and ("WF-HEALTH-002", None) not in h


def test_abandonment_is_not_judged_without_execution_history(catalog, policy):
    h = hits(run(catalog, policy, workflow([("S", SCHED)]), coverage={"exec_stats": "none"})[1])
    assert ("WF-HEALTH-002", None) not in h


def test_inactive_workflow_needs_no_error_workflow(catalog, policy):
    h = hits(run(catalog, policy, workflow([("S", SCHED)], active=False, settings={}))[1])
    assert ("WF-CFG-005", None) not in h


# --------------------------------------------------------------------------- severity and results
@pytest.mark.parametrize("control,ev,facts,expected", [
    ({"severity": "low", "severity_modifiers": {"tainted": "+2"}}, {"tainted": True}, {}, "high"),
    ({"severity": "high", "severity_modifiers": {"tainted": "+2"}}, {"tainted": True}, {}, "critical"),  # clamped
    ({"severity": "low", "severity_modifiers": {"tainted": "+2"}}, {"tainted": False}, {}, "low"),
    ({"severity": "low", "severity_modifiers": {"ssrf_protection_enabled": "-1"}}, {}, {"ssrf_protection_enabled": True}, "low"),
    ({"severity": "high", "severity_modifiers": {"ssrf_protection_enabled": "-1"}}, {}, {"ssrf_protection_enabled": True}, "medium"),
])
def test_effective_severity(policy, control, ev, facts, expected):
    assert wf.effective_severity(control, ev, policy["severity"]["ladder"], facts) == expected


def test_control_results(catalog, policy):
    w = workflow([("C", CODE, {"jsCode": "return 1"})])
    graphs = wf.build_graphs([w])
    findings = [{"scope_id": "w1", "rule_id": "WF-NODE-001"},
                {"scope_id": "w1", "rule_id": "WF-CODE-002", "informational": True}]

    def status(rule, **kw):
        res = wf.control_results(graphs, findings, catalog, kw.get("ai", True), kw.get("failed", {}))
        return next(r for r in res if r["rule_id"] == rule)["status"]

    assert status("WF-NODE-001") == "fail"
    assert status("WF-SQL-001") == "not_applicable"            # no database node in this workflow
    assert status("WF-CODE-001") == "pass"
    assert status("WF-CODE-002") == "pass"                     # informational findings do not fail a control
    assert status("WF-CODE-001", ai=False) == "not_assessed"
    assert status("WF-CODE-001", failed={"w1": ["C"]}) == "not_assessed"
    assert status("WF-CODE-004", ai=False) == "pass"           # hybrid controls keep their deterministic half
