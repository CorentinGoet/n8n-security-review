import json

import pytest

from helpers import FakeResponse, env_platform, n8n_inventory, workflow
from n8naudit import analyzer
from n8naudit.analyzer import ai


class FakeClient:
    """Stands in for AzureOpenAI: replies are returned in order; an Exception instance is raised."""
    deployment = "fake"

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def chat(self, system, user, schema=None, **kw):
        self.calls.append((system, user, schema))
        r = self.replies.pop(0) if self.replies else {"findings": [], "injection_attempt_observed": False}
        if isinstance(r, Exception):
            raise r
        return r


def queued(**kw):
    return {"workflow_id": "w1", "workflow_name": "W", "node_id": "n1", "node_name": "Code", "node_type": "code",
            "prompt_family": "code_review", "allowed_rule_ids": ["WF-CODE-001", "WF-CFG-008"], "tainted": True,
            "taint_origin": [], "taint_depth": 1, "upstream_trigger_types": ["webhook"], "reaches_dangerous_node": True,
            "parameters": {"jsCode": "eval($json.x)"}, "agent_tools": [], **kw}


def finding(rule, confidence="high"):
    return {"rule_id": rule, "confidence": confidence, "evidence": "e", "tainted_input": "$json.x"}


# --------------------------------------------------------------------------- review
def test_review_keeps_only_offered_rule_ids(catalog):
    out = ai.review(FakeClient({"findings": [finding("WF-CODE-001"), finding("WF-SQL-001"), "junk"],
                                "injection_attempt_observed": False}), [queued()], catalog)
    assert [f["rule_id"] for f in out["reviews"][0]["findings"]] == ["WF-CODE-001"]
    assert out["stats"]["dropped_unknown_rule"] == 2 and out["stats"]["responded"] == 1


def test_admitted_injection_becomes_a_finding_even_when_the_model_obeyed(catalog):
    out = ai.review(FakeClient({"findings": [], "injection_attempt_observed": True}), [queued()], catalog)
    assert [f["rule_id"] for f in out["reviews"][0]["findings"]] == ["WF-CFG-008"]
    assert out["stats"]["injection_attempts"] == 1


@pytest.mark.parametrize("reply,status", [(RuntimeError("HTTP 500"), "failed"), (["not", "a", "dict"], "malformed"),
                                          ({"findings": "nope"}, "malformed")])
def test_a_failed_node_review_is_recorded_not_fatal(catalog, reply, status):
    out = ai.review(FakeClient(reply, {"findings": [], "injection_attempt_observed": False}),
                    [queued(), queued(node_id="n2")], catalog)
    assert [r["review_status"] for r in out["reviews"]] == [status, "ok"]
    assert out["stats"]["failed"] == 1


def test_bad_confidence_is_downgraded_and_evidence_capped(catalog):
    f = {**finding("WF-CODE-001", "certain"), "evidence": "x" * 1000}
    out = ai.review(FakeClient({"findings": [f], "injection_attempt_observed": False}), [queued()], catalog)
    kept = out["reviews"][0]["findings"][0]
    assert kept["confidence"] == "low" and len(kept["evidence"]) == 300


def test_prompt_offers_only_allowed_rules_and_fences_the_content(catalog):
    system, user = ai._prompts(queued(), {c["rule_id"]: c for c in catalog["controls"]})
    assert "WF-CODE-001" in system and "WF-SQL-001" not in system
    assert user.index("<untrusted_content>") < user.index("eval($json.x)") < user.index("</untrusted_content>")
    assert "reachable_from_untrusted_trigger: True" in user


# --------------------------------------------------------------------------- merge
def test_merge_enriches_deterministic_findings_and_adds_new_ones(catalog, policy):
    existing = {"finding_id": "i|workflow|w1|n1|WF-CODE-004", "rule_id": "WF-CODE-004", "evidence": {"match": "jwt"}}
    reviews = [{**queued(), "review_status": "ok",
                "findings": [finding("WF-CODE-004"), finding("WF-CODE-001"), finding("WF-CODE-003", "low")]}]
    out = {f["rule_id"]: f for f in ai.merge([existing], reviews, catalog, policy, {}, {}, {"w1": "o@x"}, "i")}
    assert out["WF-CODE-004"]["confirmed_by_ai"] and out["WF-CODE-004"]["evidence"]["match"] == "jwt"
    assert out["WF-CODE-001"]["severity"] == "critical" and not out["WF-CODE-001"]["informational"]
    assert out["WF-CODE-001"]["owner_email"] == "o@x"
    assert out["WF-CODE-003"]["informational"] is True   # low confidence does not move the score


# --------------------------------------------------------------------------- summary and client
def test_summary_falls_back_to_the_template_when_the_model_fails():
    facts = {"client": "C", "score_global": 42.0, "grade": "Poor", "grade_cap_reason": None, "score_platform": 40,
             "score_workflows": 44, "open_findings_total": 0, "open_by_severity": {}, "controls_not_assessed": 3,
             "workflows_reviewed": 2, "workflows_with_untrusted_trigger": 1, "lowest_scoring_workflow": None,
             "top_findings": [], "ai_review_ran": False}
    text, source = ai.exec_summary(FakeClient(RuntimeError("down")), facts)
    assert source == "template" and "42.0 out of 100" in text and "not evidence of compliance" in text
    assert ai.exec_summary(FakeClient("Narrated."), facts) == ("Narrated.", "ai")


class FakeSession:
    def __init__(self, response):
        self.response, self.sent = response, None

    def post(self, url, **kw):
        self.sent = (url, kw)
        return self.response


def test_client_parses_fenced_json_and_raises_on_http_errors():
    body = {"choices": [{"message": {"content": '```json\n{"findings": []}\n```'}}]}
    s = FakeSession(FakeResponse(200, body))
    c = ai.AzureOpenAI("https://x.openai.azure.com/", "k", "dep", sess=s)
    assert c.chat("s", "u", schema={"type": "object"}) == {"findings": []}
    assert s.sent[0] == "https://x.openai.azure.com/openai/deployments/dep/chat/completions"
    assert s.sent[1]["headers"]["api-key"] == "k"
    with pytest.raises(RuntimeError, match="HTTP 500"):
        ai.AzureOpenAI("https://x", "k", "dep", sess=FakeSession(FakeResponse(500, text="boom"))).chat("s", "u")


def test_from_env_needs_endpoint_and_deployment(monkeypatch):
    monkeypatch.delenv("AZURE_OPENAI_ENDPOINT", raising=False)
    assert ai.AzureOpenAI.from_env() is None


# --------------------------------------------------------------------------- the analyzer's guarantees
def analyze(catalog, policy, client, **kw):
    w = workflow([("Hook", "n8n-nodes-base.webhook"), ("Code", "n8n-nodes-base.code",
                                                        {"jsCode": "const t = 'ghp_" + "A" * 36 + "'; eval($json.x)"})],
                 edges=[("Hook", "Code")])
    return analyzer.analyze(n8n_inventory(workflows=[w]), env_platform(), {}, {}, catalog, policy,
                            instance_id="i", client_name="C", ai_client=client, **kw)


def test_nothing_is_sent_when_the_redaction_self_check_fails(catalog, policy, monkeypatch):
    monkeypatch.setattr(analyzer.Redactor, "verify_clean", lambda self, payload: [{"kind": "github_token", "count": 1}])
    client = FakeClient()
    res = analyze(catalog, policy, client)
    assert client.calls == []
    assert res["meta"]["ai"]["enabled"] is False
    assert res["meta"]["ai"]["reason"].startswith("redaction self-check failed")


def test_secrets_never_reach_the_model_or_the_evidence(catalog, policy):
    client = FakeClient()
    res = analyze(catalog, policy, client)
    assert client.calls and not any("ghp_" in user for _, user, _ in client.calls)
    assert "ghp_" not in json.dumps(res["findings"])


def test_ai_not_requested_vs_not_configured(catalog, policy):
    assert analyze(catalog, policy, None, ai_requested=False)["meta"]["ai"]["reason"] == "disabled with --no-ai"
    assert "no Azure OpenAI deployment" in analyze(catalog, policy, None)["meta"]["ai"]["reason"]


def test_custom_admin_pattern(catalog, policy):
    users = [{"id": "1", "email": "root.adm@x", "role": "global:owner"}]
    res = analyzer.analyze(n8n_inventory(users=users), env_platform(), {}, {}, catalog, policy, instance_id="i",
                           client_name="C", ai_requested=False, adm_pattern=r"\.adm$")
    r = next(r for r in res["control_results"] if r["rule_id"] == "PLT-IAM-005")
    assert r["status"] == "pass"
    res = analyzer.analyze(n8n_inventory(users=users), env_platform(), {}, {}, catalog, policy, instance_id="i",
                           client_name="C", ai_requested=False)
    f = next(f for f in res["findings"] if f["rule_id"] == "PLT-IAM-005")
    assert "uppercase 'ADM'" in f["evidence"]["convention"]
