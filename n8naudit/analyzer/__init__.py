"""Analyzer — deterministic controls, optional AI review, scoring.

Input: the collector envelopes. Output: one results document that the report builder
renders. Findings evidence is redacted here, so no secret read from the instance ever
reaches the report, the spreadsheet or the AI service."""
from __future__ import annotations

import re
from typing import Any

from ..common import log, now_iso
from . import ai as ai_mod
from . import platform as plat
from . import scoring
from . import workflows as wf
from .redact import Redactor

ADM_DEFAULT = r"ADM|^(?i:adm-)"
ADM_DEFAULT_LABEL = "uppercase 'ADM' in the username, or an email local part starting with 'adm-'"


def ignore_list(v: list[str] | str | None) -> list[str]:
    """Rule ids to leave out, from a list or a comma/space separated string, upper-cased, deduplicated."""
    items = v if isinstance(v, list) else re.split(r"[\s,;]+", v or "")
    return list(dict.fromkeys(str(x).strip().upper() for x in items if str(x).strip()))


def analyze(n8n: dict, platform_env: dict, version: dict, probes: dict, catalog: dict, policy: dict, *,
            instance_id: str, client_name: str, ai_client: "ai_mod.AzureOpenAI | None" = None,
            ai_requested: bool = True, internal_domains: list[str] | None = None,
            edition: str | None = None, vantage: str = "unspecified",
            exceptions: list[dict] | None = None, adm_pattern: str | None = None,
            ignore: list[str] | str | None = None) -> dict:
    # Admin-account naming differs per client. The default (uppercase ADM in the username, or
    # an adm- prefix) was one client's convention; --adm-pattern replaces it for another.
    # n8n has no username field, so the email local part stands in for it.
    rx = re.compile(adm_pattern or ADM_DEFAULT)
    for u in n8n.get("users") or []:
        u["is_adm_account"] = bool(rx.search(str(u.get("email") or "").split("@")[0]))
    adm_label = f"email local part matching /{adm_pattern}/" if adm_pattern else ADM_DEFAULT_LABEL

    # ------------------------------------------------------------------ platform
    ctx = plat.build_context(n8n, platform_env, version, probes, catalog, policy, edition, vantage, adm_label)
    p_results = plat.evaluate(ctx)
    p_findings = plat.emit(ctx, p_results, catalog, policy, instance_id)
    log.info("platform: %d controls — %d fail, %d not assessed",
             len(p_results), sum(r["status"] == "fail" for r in p_results),
             sum(r["status"] == "not_assessed" for r in p_results))

    # ------------------------------------------------------------------ workflows
    env = platform_env.get("env") or {}

    def envv(k):
        e = env.get(k) or {}
        return None if e.get("via_secret_ref") else e.get("value")
    facts = {"protocol": envv("N8N_PROTOCOL") or ("http" if (probes.get("tls") or {}).get("detail", "").startswith(
                 "the instance URL itself is plaintext") else "https"),
             "allow_insecure": (ctx["exposure"] or {}).get("allow_insecure") is True,
             "ssrf_protection_enabled": str(envv("N8N_SSRF_PROTECTION_ENABLED")).lower() in ("true", "1")}
    graphs = wf.build_graphs(n8n.get("workflows") or [])
    raw, queue = wf.evaluate(graphs, catalog, policy, facts, n8n.get("coverage") or {})
    users = {u["id"]: u for u in n8n.get("users") or []}
    w_findings = wf.to_findings(raw, catalog, policy, facts, users, instance_id)
    owners_by_wf = {g["id"]: (users.get(g.get("owner_user_id")) or {}).get("email") for g in graphs}

    # ------------------------------------------------------------------ AI review
    redactor = Redactor(internal_domains)
    ai_meta: dict[str, Any] = {"requested": ai_requested, "enabled": False, "reason": None, "stats": None,
                               "deployment": None, "queued_nodes": len(queue)}
    failed_nodes: dict[str, list] = {}
    if not ai_requested:
        ai_meta["reason"] = "disabled with --no-ai"
    elif ai_client is None:
        ai_meta["reason"] = "no Azure OpenAI deployment configured (AZURE_OPENAI_ENDPOINT / AZURE_OPENAI_DEPLOYMENT)"
    else:
        red_queue = [{**q, "parameters": redactor.tree(q["parameters"])} for q in queue]
        leaks = redactor.verify_clean([q["parameters"] for q in red_queue])
        if leaks:
            # Never send. A redactor bug must stop the AI stage, not leak the secret.
            ai_meta["reason"] = "redaction self-check failed: " + ", ".join(f"{l['kind']}×{l['count']}" for l in leaks)
            log.error("AI review skipped — %s", ai_meta["reason"])
        else:
            out = ai_mod.review(ai_client, red_queue, catalog)
            ai_meta.update(enabled=True, stats=out["stats"], deployment=ai_client.deployment)
            for r in out["reviews"]:
                if r["review_status"] != "ok":
                    failed_nodes.setdefault(r["workflow_id"], []).append(r["node_name"])
            w_findings = ai_mod.merge(w_findings, out["reviews"], catalog, policy, facts, users, owners_by_wf,
                                      instance_id)
    if not ai_meta["enabled"]:
        log.info("AI review off (%s): AI-only controls will be not_assessed", ai_meta["reason"])

    w_results = wf.control_results(graphs, w_findings, catalog, ai_meta["enabled"], failed_nodes)

    # ------------------------------------------------------------------ ignored control points
    # The reviewer can leave out control points that do not fit the client, e.g. MFA enforced by an
    # external identity provider, which n8n cannot see. They are neither failures nor passes.
    skip = ignore_list(ignore)
    titles = {c["rule_id"]: c["title"] for c in catalog["controls"]}
    p_results, w_results = [r for r in p_results if r["rule_id"] not in skip], [r for r in w_results if r["rule_id"] not in skip]
    p_findings, w_findings = [f for f in p_findings if f["rule_id"] not in skip], [f for f in w_findings if f["rule_id"] not in skip]

    # ------------------------------------------------------------------ exceptions, scoring
    findings = p_findings + w_findings
    exception_issues = scoring.apply_exceptions(findings, exceptions or [])
    scored = scoring.score(p_results, w_results, findings, graphs, catalog, policy)

    # Secrets are redacted before evidence reaches the report or the spreadsheet. Accounts and
    # hosts stay: the client's security team needs them to act on a finding.
    report_redactor = Redactor(redact_emails=False, redact_hosts=False)
    for f in findings:
        f["evidence"] = report_redactor.tree(f.get("evidence") or {})

    result = {
        "meta": {"generated_at": now_iso(), "instance_id": instance_id, "client": client_name,
                 "catalog_version": catalog.get("catalog_version"), "policy_version": policy.get("policy_version"),
                 "edition": ctx["edition"], "edition_source": ctx["edition_source"],
                 "platform_source": ctx["platform_source"], "vantage": vantage,
                 "n8n_source": (n8n.get("meta") or {}).get("source"),
                 "version": version.get("version") or {}, "advisory_summary": version.get("advisory_summary") or {},
                 "failed_endpoints": (n8n.get("meta") or {}).get("failed_endpoints") or [],
                 "ignored": [{"rule_id": r, "title": titles[r]} for r in skip if r in titles],
                 "ignored_unknown": [r for r in skip if r not in titles],
                 "ai": ai_meta, "redaction": {"values_redacted": len(report_redactor.tokens), "by_kind": report_redactor.counts,
                               "ai_values_redacted": len(redactor.tokens) if ai_meta["enabled"] else None}},
        "findings": findings,
        "control_results": p_results + w_results,
        "exception_issues": exception_issues,
        **scored,
    }
    result["stats"]["version_installed"] = (version.get("version") or {}).get("installed")
    result["advisories"] = version.get("advisories") or []
    result["not_assessed"] = [{"rule_id": r["rule_id"], "scope_id": r["scope_id"],
                               "reason": (r.get("evidence") or {}).get("reason")}
                              for r in p_results + w_results if r["status"] == "not_assessed"]
    facts_for_summary = ai_mod.summary_facts(result, client_name)
    text, source = ai_mod.exec_summary(ai_client if ai_meta["enabled"] else None, facts_for_summary)
    result["exec_summary"] = {"text": text, "source": source, "facts": facts_for_summary}
    return result
