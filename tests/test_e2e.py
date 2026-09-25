"""End to end: the real CLI against local mock services (n8n, Azure OpenAI, GitHub, OSV).

The mock model is adversarial — it hallucinates rule ids and obeys a prompt injection — so these
checks prove the tool enforces its own guarantees rather than trusting the model."""
import json
import os
import re
from pathlib import Path

import pytest

import mock_services as M
import n8n_audit
from n8naudit.collectors import n8n as nc

FIX = Path(__file__).parent / "fixtures"
SECRETS = ["ghp_FAKE000000000000000000000000000000", "AKIAFAKE000000000000", "xoxb-FAKEFAKEFAKE-000000000000",
           "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"]
INTERNAL = ["internal-api.corp.local", "client.example"]
AI_ENV = ("AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_DEPLOYMENT", "AZURE_OPENAI_API_KEY")


@pytest.fixture(scope="module")
def e2e(tmp_path_factory):
    n8n_url, up_url, servers = M.start()
    M.AI_REQUESTS.clear()
    root = tmp_path_factory.mktemp("e2e")
    base = ["--url", n8n_url, "--client", "Client Example SA", "--instance-id", "prod",
            "--azure-export", str(FIX / "az-containerapp-main.json"),
            "--azure-export-worker", str(FIX / "az-containerapp-worker.json"),
            "--internal-domains", "corp.local,client.example"]
    runs = {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("N8N_API_KEY", "test-key")
        mp.setattr(nc, "GITHUB_API", up_url)
        mp.setattr(nc, "OSV_API", up_url)
        for k in AI_ENV:
            mp.delenv(k, raising=False)

        n8n_audit.main(["run", "--dir", str(root / "no-ai"), "--no-ai"] + base)
        mp.setenv("AZURE_OPENAI_ENDPOINT", up_url)
        mp.setenv("AZURE_OPENAI_DEPLOYMENT", "gpt-audit")
        mp.setenv("AZURE_OPENAI_API_KEY", "fake")
        n8n_audit.main(["run", "--dir", str(root / "with-ai")] + base)

        # the staged workflow: collect at the client site, analyse and report later
        staged = root / "staged"
        n8n_audit.main(["collect", "--dir", str(staged), "--url", n8n_url, "--client", "Staged SA",
                        "--env-file", str(FIX / "docker.env"), "--no-probes"])
        n8n_audit.main(["analyze", "--dir", str(staged), "--no-ai"])
        n8n_audit.main(["report", "--dir", str(staged)])

    for label in ("no-ai", "with-ai", "staged"):
        runs[label] = (json.loads((root / label / "results.json").read_text(encoding="utf-8")), root / label)
    yield runs
    for s in servers:
        s.shutdown()


def test_no_secret_or_internal_host_reached_the_ai_service(e2e):
    blob = "\n".join(M.AI_REQUESTS)
    assert M.AI_REQUESTS
    assert not [s for s in SECRETS + INTERNAL if s in blob]


def test_structure_survived_redaction(e2e):
    blob = "\n".join(M.AI_REQUESTS)
    assert "{{ $json.name }}" in blob and "eval($json.expression)" in blob


def test_hallucinated_rule_ids_were_discarded(e2e):
    stats = e2e["with-ai"][0]["meta"]["ai"]["stats"]
    assert stats["dropped_unknown_rule"] > 0
    assert not [f for f in e2e["with-ai"][0]["findings"] if f["rule_id"] == "WF-MADE-UP-999"]


def test_obeyed_prompt_injection_still_produced_a_finding(e2e):
    inj = [f for f in e2e["with-ai"][0]["findings"] if f["rule_id"] == "WF-CFG-008"]
    assert [f["node_name"] for f in inj] == ["Reviewer note"]


def test_ai_added_findings_and_never_removed_a_deterministic_one(e2e):
    det = {f["finding_id"] for f in e2e["no-ai"][0]["findings"]}
    with_ai = {f["finding_id"]: f for f in e2e["with-ai"][0]["findings"]}
    assert det < set(with_ai)
    assert any(f["detection"] == "llm" for f in with_ai.values())


def test_without_ai_ai_only_controls_are_not_assessed_not_passed(e2e):
    no_ai = e2e["no-ai"][0]
    na = [n for n in no_ai["not_assessed"] if n["reason"] == "AI review disabled for this run"]
    assert na
    llm_rules = {n["rule_id"] for n in na}
    assert not [r for r in no_ai["control_results"] if r["rule_id"] in llm_rules and r["status"] == "pass"]


def test_summary_source(e2e):
    assert e2e["no-ai"][0]["exec_summary"]["source"] == "template"
    assert e2e["with-ai"][0]["exec_summary"]["source"] == "ai"


def test_reports_hold_no_raw_secret_and_load_nothing_remote(e2e):
    for label in ("no-ai", "with-ai"):
        html = (e2e[label][1] / "report.html").read_text(encoding="utf-8")
        assert not [s for s in SECRETS if s in html]
        assert not re.search(r'(src|href)="https?://(?!docs\.n8n\.io)', html)
        assert not [s for s in SECRETS if s in (e2e[label][1] / "results.json").read_text(encoding="utf-8")]


def test_open_criticals_hold_the_grade(e2e):
    res = e2e["with-ai"][0]
    g = res["scores"]["global"]
    assert res["stats"]["open_by_severity"]["critical"] > 0
    assert g["band"] in ("needs_attention", "poor")


def test_inapplicable_controls_are_not_counted_as_not_assessed(e2e):
    res = e2e["with-ai"][0]
    assert any(r["status"] == "not_applicable" for r in res["control_results"])
    assert not [n for n in res["not_assessed"] if n["reason"] == "no node of an applicable type in this workflow"]


def test_expected_platform_verdicts(e2e):
    res = {r["rule_id"]: r for r in e2e["no-ai"][0]["control_results"] if r["scope_id"] == "platform"}
    assert res["PLT-NET-005"]["status"] == "fail"       # N8N_SECURE_COOKIE=false
    assert res["PLT-CRED-002"]["status"] == "fail"      # Redis password inline, not a secret reference
    assert res["PLT-ISO-012"]["status"] == "fail"       # main and worker differ on env access
    assert res["PLT-VER-002"]["status"] == "fail"       # the mock OSV advisory
    assert res["PLT-NET-007"]["status"] == "fail"       # /metrics answered without authentication
    assert res["PLT-IAM-005"]["status"] == "fail"       # the owner is not a dedicated ADM account


def test_spreadsheet_written(e2e):
    assert (e2e["with-ai"][1] / "findings.xlsx").exists()


def test_staged_run_with_an_env_file(e2e):
    res, d = e2e["staged"]
    assert res["meta"]["client"] == "Staged SA"                       # carried over from collect's meta.json
    assert res["meta"]["platform_source"] == "environment file (docker.env)"
    assert res["meta"]["ai"]["enabled"] is False
    plat = {r["rule_id"]: r for r in res["control_results"] if r["scope_id"] == "platform"}
    assert plat["PLT-CRED-001"]["status"] == "pass"                   # key arrives via *_FILE
    assert plat["PLT-CRED-002"]["evidence"]["variables"] == ["DB_POSTGRESDB_PASSWORD"]
    assert plat["PLT-ISO-002"]["status"] == "pass"                    # external runners
    assert plat["PLT-NET-007"]["status"] == "pass"                    # probes skipped: judged on configuration
    assert (d / "report.html").exists() and (d / "review.log").exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX permission bits")
def test_collected_data_is_owner_only(e2e):
    d = e2e["with-ai"][1]
    assert oct((d / "collected" / "n8n.json").stat().st_mode & 0o777) == "0o600"
    assert oct((d / "collected").stat().st_mode & 0o777) == "0o700"
