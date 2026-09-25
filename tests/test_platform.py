import copy

import pytest

from helpers import SECRET_REF, env_platform, n8n_inventory
from n8naudit.analyzer import platform as plat
from n8naudit.collectors import azure

API_ENABLED = {"api_root": {"status": "ok", "http_status": 401, "api_enabled": True}}


def evaluate(catalog, policy, platform=None, n8n=None, version=None, probes=None, edition=None,
             vantage="unspecified", adm_label="label") -> dict:
    ctx = plat.build_context(n8n or n8n_inventory(), platform or env_platform(), version or {}, probes or {},
                             catalog, policy, edition, vantage, adm_label)
    return {r["rule_id"]: r for r in plat.evaluate(ctx)}, ctx


def status(catalog, policy, rule, **kw) -> str:
    return evaluate(catalog, policy, **kw)[0][rule]["status"]


def test_every_platform_control_has_a_rule(catalog, policy):
    res, _ = evaluate(catalog, policy)
    assert set(res) == {c["rule_id"] for c in catalog["controls"] if c["scope"] == "platform"}


def test_a_control_without_a_rule_refuses_to_run(catalog, policy):
    cat = copy.deepcopy(catalog)
    cat["controls"].append({**cat["controls"][0], "rule_id": "PLT-NEW-999", "scope": "platform"})
    with pytest.raises(SystemExit, match="PLT-NEW-999"):
        evaluate(cat, policy)


def test_no_environment_never_passes_environment_rules(catalog, policy):
    res, _ = evaluate(catalog, policy, platform=azure.empty())
    # the secure default for these is n8n's own default, so they would pass on no data
    for rule in ("PLT-NET-005", "PLT-ISO-001", "PLT-ISO-003", "PLT-DB-001"):
        assert res[rule]["status"] == "not_assessed"
        assert res[rule]["evidence"]["reason"] == plat.NO_ENV


def test_rules_that_need_no_environment_still_run_without_it(catalog, policy):
    owners = [{"id": str(i), "email": f"ADM-o{i}@x", "role": "global:owner"} for i in range(2)]
    res, _ = evaluate(catalog, policy, platform=azure.empty(), n8n=n8n_inventory(users=owners))
    assert res["PLT-IAM-006"]["status"] == "fail"


def test_a_broken_rule_is_not_assessed_not_fatal(catalog, policy):
    platform = env_platform(N8N_COMMUNITY_PACKAGES_ENABLED="true")
    n8n = {**n8n_inventory(), "community_packages": [{"unexpected": "shape"}]}
    r = evaluate(catalog, policy, platform=platform, n8n=n8n)[0]["PLT-ISO-008"]
    assert r["status"] == "not_assessed" and r["evidence"]["reason"].startswith("rule error")


@pytest.mark.parametrize("value,expected", [(None, "fail"), ("false", "fail"), ("true", "pass"), (SECRET_REF, "fail")])
def test_boolean_env_parsing(catalog, policy, value, expected):
    platform = env_platform(**({} if value is None else {"N8N_SSRF_PROTECTION_ENABLED": value}))
    assert status(catalog, policy, "PLT-NET-010", platform=platform) == expected


@pytest.mark.parametrize("rule,variables,expected", [
    # regression: a related variable from the catalog's env_aliases was read in place of the missing one
    ("PLT-NET-010", {"N8N_SSRF_PROTECTION_ENABLED": "true"}, "pass"),
    ("PLT-DB-008", {"EXECUTIONS_MODE": "queue", "QUEUE_BULL_REDIS_USERNAME": "n8n"}, "fail"),
    ("PLT-IAM-003", {"N8N_SECURITY_POLICY_MANAGED_BY_ENV": "true"}, "fail"),
    ("PLT-ISO-007", {"NODES_INCLUDE": '["n8n-nodes-base.executeCommand"]'}, "fail"),
    ("PLT-DB-005", {"EXECUTIONS_DATA_PRUNE_MAX_COUNT": "10000"}, "pass"),
    # true synonyms are still honoured
    ("PLT-CRED-001", {"N8N_ENCRYPTION_KEY_FILE": "/run/secrets/key"}, "pass"),
    ("PLT-ISO-010", {"N8N_PYTHON_ENABLED": "true"}, "fail"),
])
def test_related_variables_are_not_synonyms(catalog, policy, rule, variables, expected):
    assert status(catalog, policy, rule, platform=env_platform(**variables), edition="enterprise") == expected


def test_secure_cookie_default_passes_explicit_false_fails(catalog, policy):
    assert status(catalog, policy, "PLT-NET-005", platform=env_platform()) == "pass"
    assert status(catalog, policy, "PLT-NET-005", platform=env_platform(N8N_SECURE_COOKIE="false")) == "fail"


@pytest.mark.parametrize("edition,expected,reason", [
    ("community", "not_assessed", "Enterprise feature"),
    (None, "not_assessed", "--edition"),
    ("enterprise", "fail", None),
])
def test_enterprise_gate(catalog, policy, edition, expected, reason):
    r = evaluate(catalog, policy, edition=edition)[0]["PLT-IAM-001"]
    assert r["status"] == expected
    if reason:
        assert reason in r["evidence"]["reason"]


def test_sso_enabled_passes(catalog, policy):
    assert status(catalog, policy, "PLT-IAM-001", edition="enterprise",
                  platform=env_platform(N8N_SSO_SAML_ENABLED="true")) == "pass"


def test_public_api_gaps_are_always_not_assessed(catalog, policy):
    res, _ = evaluate(catalog, policy, edition="enterprise")
    for rule in ("PLT-VER-003", "PLT-DB-007", "PLT-IAM-002", "PLT-IAM-007", "PLT-IAM-009", "PLT-IAM-013",
                 "PLT-CRED-008", "PLT-LOG-003", "PLT-LOG-004"):
        assert res[rule]["status"] == "not_assessed"
        assert "not exposed by the public API" in res[rule]["evidence"]["reason"]


def test_exposure_from_probes_only_from_an_internet_vantage_point(catalog, policy):
    platform = azure.empty()
    assert status(catalog, policy, "PLT-NET-003", platform=platform, probes=API_ENABLED) == "not_assessed"
    r = evaluate(catalog, policy, platform=platform, probes=API_ENABLED, vantage="internet")[0]
    assert r["PLT-NET-001"]["status"] == "fail" and r["PLT-NET-001"]["evidence"]["exposure_source"] == "probe"
    assert r["PLT-NET-003"]["status"] == "fail"


def test_exposure_from_azure_ingress(catalog, policy):
    def app(restrictions):
        return {"properties": {"configuration": {"ingress": {"external": True, "ipSecurityRestrictions": restrictions}},
                               "template": {"containers": [{"name": "n8n", "env": []}]}}}
    open_ = azure._envelope(app([]), None, "test")
    closed = azure._envelope(app([{"ipAddressRange": "10.0.0.0/8"}]), None, "test")
    assert status(catalog, policy, "PLT-NET-003", platform=open_) == "fail"
    assert status(catalog, policy, "PLT-NET-003", platform=closed) == "pass"
    assert status(catalog, policy, "PLT-NET-001", platform=closed) == "pass"


def test_plaintext_listener_without_redirect_fails(catalog, policy):
    probes = {"tls": {"status": "ok", "plaintext_listener": True, "redirects_to_https": False}}
    assert status(catalog, policy, "PLT-NET-004", probes=probes) == "fail"
    probes = {"tls": {"status": "ok", "plaintext_listener": True, "redirects_to_https": True}}
    assert status(catalog, policy, "PLT-NET-004", probes=probes) == "pass"


def test_unauthenticated_metrics_probe_overrides_configuration(catalog, policy):
    probes = {"metrics": {"status": "ok", "http_status": 200, "unauthenticated_access": True}}
    assert status(catalog, policy, "PLT-NET-007", platform=env_platform(N8N_METRICS="false"), probes=probes) == "fail"


@pytest.mark.parametrize("builtin,expected", [("crypto", "pass"), ("crypto, child_process", "fail"), ("*", "fail"),
                                              ("", "pass")])
def test_code_node_module_allow_list(catalog, policy, builtin, expected):
    assert status(catalog, policy, "PLT-ISO-004", platform=env_platform(NODE_FUNCTION_ALLOW_BUILTIN=builtin)) == expected


@pytest.mark.parametrize("paths,expected", [(None, "fail"), ("/data;/etc", "fail"), ("/home/node/files", "pass")])
def test_file_access_restriction(catalog, policy, paths, expected):
    platform = env_platform(**({} if paths is None else {"N8N_RESTRICT_FILE_ACCESS_TO": paths}))
    assert status(catalog, policy, "PLT-ISO-005", platform=platform) == expected


def test_queue_mode_controls(catalog, policy):
    assert status(catalog, policy, "PLT-DB-008", platform=env_platform()) == "not_assessed"
    assert status(catalog, policy, "PLT-DB-008", platform=env_platform(EXECUTIONS_MODE="queue")) == "fail"
    assert status(catalog, policy, "PLT-DB-008", platform=env_platform(
        EXECUTIONS_MODE="queue", QUEUE_BULL_REDIS_PASSWORD=SECRET_REF)) == "pass"


def test_worker_drift_is_a_finding_with_the_contradiction(catalog, policy):
    def app(block):
        return {"properties": {"template": {"containers": [{"name": "n8n", "env": [
            {"name": "EXECUTIONS_MODE", "value": "queue"}, {"name": "N8N_BLOCK_ENV_ACCESS_IN_NODE", "value": block}]}]}}}
    platform = azure._envelope(app("true"), app("false"), "test")
    res, ctx = evaluate(catalog, policy, platform=platform)
    assert res["PLT-ISO-012"]["status"] == "fail"
    finding = next(f for f in plat.emit(ctx, list(res.values()), catalog, policy, "i") if f["rule_id"] == "PLT-ISO-012")
    assert finding["evidence"]["declared_vs_effective"] is True


@pytest.mark.parametrize("key,value,match", [
    ("SLACK", "xoxb-" + "1" * 20, "slack_token"),
    ("NOTES", "prefix ghp_" + "A" * 36, "github_token"),
    ("DB_PASSWORD", "twelve-chars", "secret_named_with_value"),
    ("BLOB", "Q" * 44, "long_base64"),
    ("REGION", "eu-west-1", None),
])
def test_secret_detection_in_instance_variables(catalog, policy, key, value, match):
    r = evaluate(catalog, policy, n8n=n8n_inventory(variables=[{"key": key, "value": value}]))[0]["PLT-CRED-009"]
    assert r["status"] == ("fail" if match else "pass")
    if match:
        assert r["evidence"]["variables"] == [{"key": key, "match": match}]


def test_variables_not_listed_are_not_assessed(catalog, policy):
    n8n = n8n_inventory()
    n8n["coverage"]["variables"] = "none"
    assert status(catalog, policy, "PLT-CRED-009", n8n=n8n) == "not_assessed"


def test_admin_naming_convention(catalog, policy):
    users = [{"id": "1", "email": "alice@x", "role": "global:owner", "is_adm_account": False},
             {"id": "2", "email": "ADM-bob@x", "role": "global:admin", "is_adm_account": True},
             {"id": "3", "email": "carol@x", "role": "global:member", "is_adm_account": False}]
    r = evaluate(catalog, policy, n8n=n8n_inventory(users=users), adm_label="my convention")[0]["PLT-IAM-005"]
    assert r["status"] == "fail"
    assert r["evidence"]["affected_users"] == [{"email": "alice@x", "role": "global:owner"}]
    assert r["evidence"]["convention"] == "my convention"


def test_mfa_state_unknown_is_not_assessed(catalog, policy):
    users = [{"id": "1", "email": "a@x", "role": "global:owner", "mfa_enabled": None}]
    assert status(catalog, policy, "PLT-IAM-004", n8n=n8n_inventory(users=users)) == "not_assessed"
    users[0]["mfa_enabled"] = False
    assert status(catalog, policy, "PLT-IAM-004", n8n=n8n_inventory(users=users)) == "fail"


# --------------------------------------------------------------------------- findings
def test_cvss_raises_severity_but_never_lowers_it(catalog, policy):
    base = next(c["severity"] for c in catalog["controls"] if c["rule_id"] == "PLT-VER-002")
    version = {"advisory_summary": {"count": 1, "max_cvss": 9.8}, "coverage": {"advisories": "full"}}
    res, ctx = evaluate(catalog, policy, version=version)
    f = next(f for f in plat.emit(ctx, list(res.values()), catalog, policy, "i") if f["rule_id"] == "PLT-VER-002")
    assert f["severity"] == "critical" and f["severity_base"] == base

    version["advisory_summary"]["max_cvss"] = 1.0
    res, ctx = evaluate(catalog, policy, version=version)
    f = next(f for f in plat.emit(ctx, list(res.values()), catalog, policy, "i") if f["rule_id"] == "PLT-VER-002")
    assert f["severity"] == base


def test_advisories_not_queried_are_not_a_pass(catalog, policy):
    assert status(catalog, policy, "PLT-VER-002", version={"advisory_summary": {"count": 0}}) == "not_assessed"


def test_platform_findings_are_owned_by_the_instance_owner(catalog, policy):
    users = [{"id": "1", "email": "owner@x", "role": "global:owner"}]
    res, ctx = evaluate(catalog, policy, n8n=n8n_inventory(users=users))
    findings = plat.emit(ctx, list(res.values()), catalog, policy, "i")
    assert findings and {f["owner_email"] for f in findings} == {"owner@x"}
    assert all(r["status"] == "fail" for r in res.values() if r["rule_id"] in {f["rule_id"] for f in findings})
