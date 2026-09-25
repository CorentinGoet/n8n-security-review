"""Platform controls — a port of the SEC-04 rule table.

Every catalog control with scope 'platform' has exactly one rule here, and the module
refuses to run otherwise: a control without a rule would silently vanish from the score.

Differences from the workflow version, all deliberate:
  * The environment source is optional here. When no platform configuration was provided,
    every rule that depends on it resolves to not_assessed. Without that guard, rules whose
    secure value is n8n's default (secure cookie, runners on, ...) would pass on no data.
  * There is no in-instance probe of process.env, so PLT-ISO-003 is judged on configuration.
  * Exposure can come from Azure ingress or, failing that, from probes run from an internet
    vantage point (--vantage internet), which is recorded as the evidence source.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Callable

from ..common import log

NO_ENV = "no platform configuration source was provided (Azure, az export or env file)"


def _days_since(v: Any) -> int | None:
    if not v:
        return None
    try:
        ts = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - ts).days


def build_context(n8n: dict, platform: dict, version: dict, probes: dict, catalog: dict,
                  policy: dict, edition_override: str | None = None, vantage: str = "unspecified") -> dict:
    controls = [c for c in catalog["controls"] if c["scope"] == "platform"]
    env = platform.get("env") or {}
    env_available = (platform.get("coverage") or {}).get("env") == "full"

    edition = edition_override or (n8n.get("meta") or {}).get("edition") or "unknown"
    edition_source = ("set by the auditor" if edition_override
                      else (n8n.get("meta") or {}).get("edition_source", "not determined"))

    # Exposure: ARM ingress is authoritative. Without it, a probe that reached the API from an
    # internet vantage point proves reachability (though not the absence of an allow-list that
    # happens to include the auditor's address).
    exposure = dict(platform.get("exposure") or {"status": "unknown"})
    if exposure.get("status") == "unknown" and vantage == "internet":
        api_root = probes.get("api_root") or {}
        if api_root.get("status") == "ok" and api_root.get("http_status") not in (None,):
            exposure = {"status": "ok", "source": "probe", "external": True, "allow_insecure": None,
                        "ip_restricted": False, "client_cert_required": False,
                        "internet_reachable": True,
                        "evidence": "the instance answered probes sent from an internet vantage point; "
                                    "an allow-list that includes the auditor's address cannot be ruled out"}

    exec_mode = env.get("EXECUTIONS_MODE")
    queue_mode = bool(exec_mode and not exec_mode.get("via_secret_ref")
                      and str(exec_mode.get("value")).lower() == "queue")
    users = n8n.get("users") or []
    owners = [u for u in users if u.get("role") == "global:owner" and not u.get("disabled")]

    coverage = {**(n8n.get("coverage") or {}), **(platform.get("coverage") or {}),
                **(version.get("coverage") or {})}

    # declared configuration that the probes contradict
    contradictions = []
    declared_api_off = str((env.get("N8N_PUBLIC_API_DISABLED") or {}).get("value")).lower() == "true"
    if declared_api_off and (probes.get("api_root") or {}).get("api_enabled"):
        contradictions.append({"control_hint": "PLT-NET-001",
                               "detail": "N8N_PUBLIC_API_DISABLED is true but the API answered as enabled"})
    if (platform.get("azure") or {}).get("worker_drift"):
        contradictions.append({"control_hint": "PLT-ISO-012",
                               "detail": f"{len(platform['azure']['worker_drift'])} isolation-sensitive "
                                         "variable(s) differ between main and worker"})
    return {
        "controls": controls, "raw_env": env, "env_available": env_available,
        "edition": edition, "edition_source": edition_source,
        "queue_mode": queue_mode, "coverage": coverage,
        "users": users, "owners": owners,
        "platform_owner": {"id": owners[0]["id"], "email": owners[0]["email"]} if owners else None,
        "workflows": n8n.get("workflows") or [], "credentials": n8n.get("credentials") or [],
        "api_keys": n8n.get("api_keys") or [], "variables": n8n.get("variables") or [],
        "community_packages": n8n.get("community_packages") or [],
        "settings": n8n.get("settings") or {},
        "azure": platform.get("azure") or {}, "exposure": exposure, "probes": probes or {},
        "inline_secret_vars": platform.get("inline_secret_vars") or [],
        "platform_source": (platform.get("meta") or {}).get("source", "none"),
        "contradictions": contradictions,
        "version": version.get("version") or {}, "advisory_summary": version.get("advisory_summary") or {},
        "thresholds": policy["thresholds"], "policy": policy, "vantage": vantage,
    }


def evaluate(C: dict) -> list[dict]:
    by_id = {c["rule_id"]: c for c in C["controls"]}
    raw = C["raw_env"]

    def PASS(**ev): return {"status": "pass", "evidence": ev}
    def FAIL(**ev): return {"status": "fail", "evidence": ev}
    def NA(reason): return {"status": "not_assessed", "evidence": {"reason": reason}}
    def T(name): return C["thresholds"][name]["value"]

    def E(rule_id: str, preferred: str | None = None):
        names = [preferred] + list((by_id.get(rule_id) or {}).get("env_aliases") or [])
        for n in names:
            if n and n in raw:
                return {"name": n, **raw[n]}
        return None

    def B(e, default):
        if not e:
            return {"v": default, "explicit": False, "name": None}
        if e.get("via_secret_ref"):
            return {"v": default, "explicit": False, "name": e["name"], "unreadable": True}
        s = str(e.get("value")).strip().lower()
        if s in ("true", "1"):
            return {"v": True, "explicit": True, "name": e["name"]}
        if s in ("false", "0"):
            return {"v": False, "explicit": True, "name": e["name"]}
        return {"v": default, "explicit": False, "name": e["name"]}

    def N(e):
        if not e or e.get("via_secret_ref"):
            return None
        s = re.sub(r"[^0-9.]", "", str(e.get("value")))
        try:
            return float(s) if s else None
        except ValueError:
            return None

    def S(e):
        return None if (not e or e.get("via_secret_ref") or e.get("value") is None) else str(e["value"])

    ent = lambda: C["edition"] == "enterprise"  # noqa: E731
    settings_ok = lambda: C["coverage"].get("settings") == "full"  # noqa: E731

    def setting(rx):
        return next(((k, v) for k, v in C["settings"].items() if re.search(rx, k, re.I)), None)

    def enterprise_gate():
        if C["edition"] == "community":
            return NA("Enterprise feature; the instance is not licensed for it")
        if C["edition"] != "enterprise":
            return NA("licence edition could not be determined; pass --edition to assess Enterprise controls")
        return None

    R: dict[str, Callable[[], dict]] = {}
    # Rules that read only the environment are wrapped: no environment, no verdict.
    env_only: set[str] = set()

    def rule(rid, needs_env=True):
        def deco(fn):
            R[rid] = fn
            if needs_env:
                env_only.add(rid)
            return fn
        return deco

    probes = C["probes"]
    ex = C["exposure"]

    # ------------------------------------------------------------------ version
    @rule("PLT-VER-001", needs_env=False)
    def _():
        v = C["version"]
        if v.get("age_days") is None:
            return NA("release date of the installed version could not be determined")
        if v["age_days"] > T("patch_lag_days"):
            return FAIL(installed=v.get("installed"), age_days=v["age_days"], latest=v.get("latest"),
                        threshold_days=T("patch_lag_days"), image_pinned=v.get("image_pinned"))
        return PASS(installed=v.get("installed"), age_days=v["age_days"])

    @rule("PLT-VER-002", needs_env=False)
    def _():
        if C["coverage"].get("advisories") != "full":
            return NA("advisory source did not answer, or the installed version is unknown")
        s = C["advisory_summary"]
        if s.get("count"):
            return FAIL(count=s["count"], max_cvss=s.get("max_cvss"), max_band=s.get("max_band"),
                        advisory_ids=s.get("ids"), cves=s.get("cves"), min_safe_version=s.get("min_safe_version"))
        return PASS(installed=C["version"].get("installed"), count=0)

    @rule("PLT-VER-003", needs_env=False)
    def _():
        if not settings_ok():
            return NA("licence details are not exposed by the public API")
        return PASS() if setting(r"^license\.") else FAIL(detail="no licence present", edition=C["edition"])

    @rule("PLT-VER-004")
    def _():
        b = B(E("PLT-VER-004", "N8N_VERSION_NOTIFICATIONS_ENABLED"), True)
        return FAIL(variable=b["name"], value="false") if b["explicit"] and b["v"] is False else PASS()

    @rule("PLT-VER-005")
    def _():
        b = B(E("PLT-VER-005", "N8N_DIAGNOSTICS_ENABLED"), True)
        if b["v"] is True:
            return FAIL(variable=b["name"] or "N8N_DIAGNOSTICS_ENABLED", explicit=b["explicit"],
                        detail="set to true" if b["explicit"] else "unset; enabled by default")
        return PASS()

    # ------------------------------------------------------------------ network
    def api_enabled_declared():
        return not B(E("PLT-NET-001", "N8N_PUBLIC_API_DISABLED"), False)["v"]

    @rule("PLT-NET-001", needs_env=False)
    def _():
        probe = probes.get("api_root") or {}
        if C["env_available"]:
            enabled = api_enabled_declared()
        elif probe.get("status") == "ok":
            enabled = bool(probe.get("api_enabled"))
        else:
            return NA(NO_ENV + ", and the API probe did not answer")
        if not enabled:
            return PASS(detail="public API disabled", probe_status=probe.get("http_status"))
        if ex.get("status") == "unknown":
            return NA("exposure unknown: no ingress configuration, and probes were not run from an "
                      "internet vantage point (--vantage internet)")
        if ex.get("internet_reachable"):
            return FAIL(api_enabled=True, exposure_source=ex.get("source"), ingress_external=ex.get("external"),
                        ip_restrictions="present" if ex.get("ip_restricted") else "none",
                        probe_http_status=probe.get("http_status"), note=ex.get("evidence"))
        return PASS(api_enabled=True, mitigation="ingress IP restrictions" if ex.get("ip_restricted")
                    else "ingress not external")

    @rule("PLT-NET-002", needs_env=False)
    def _():
        probe = probes.get("swagger") or {}
        if probe.get("status") == "ok" and probe.get("reachable"):
            return FAIL(probe_reachable=True, http_status=probe.get("http_status"),
                        verified_by="probe from the auditor workstation")
        if not C["env_available"]:
            if probe.get("status") == "ok":
                return PASS(probe_reachable=False, verified_by="probe")
            return NA(NO_ENV)
        if not api_enabled_declared():
            return PASS(detail="public API disabled")
        b = B(E("PLT-NET-002", "N8N_PUBLIC_API_SWAGGERUI_DISABLED"), False)
        return PASS() if b["v"] is True else FAIL(variable=b["name"] or "N8N_PUBLIC_API_SWAGGERUI_DISABLED",
                                                   probe_reachable=probe.get("reachable"))

    @rule("PLT-NET-003", needs_env=False)
    def _():
        if ex.get("status") == "unknown":
            return NA("exposure unknown: no ingress configuration, and probes were not run from an "
                      "internet vantage point (--vantage internet)")
        if ex.get("internet_reachable") and not ex.get("client_cert_required"):
            return FAIL(exposure_source=ex.get("source"), ip_restriction_count=0, note=ex.get("evidence"))
        return PASS(ip_restricted=ex.get("ip_restricted"), client_cert_required=ex.get("client_cert_required"))

    @rule("PLT-NET-004", needs_env=False)
    def _():
        tls = probes.get("tls") or {}
        proto = S(E("PLT-NET-004", "N8N_PROTOCOL"))
        if ex.get("allow_insecure") is True:
            return FAIL(allow_insecure=True, protocol=proto)
        if tls.get("plaintext_listener") and tls.get("redirects_to_https") is False:
            return FAIL(plaintext_listener=True, redirects_to_https=False, http_status=tls.get("http_status"),
                        verified_by="probe from the auditor workstation")
        if not C["env_available"] and tls.get("status") != "ok":
            return NA(NO_ENV + ", and the TLS probe did not answer")
        return PASS(protocol=proto, redirects_to_https=tls.get("redirects_to_https"), hsts=tls.get("hsts"))

    @rule("PLT-NET-005")
    def _():
        b = B(E("PLT-NET-005", "N8N_SECURE_COOKIE"), True)
        ev = {"variable": b["name"] or "N8N_SECURE_COOKIE",
              "assurance": "declared configuration only — an unauthenticated probe receives no session cookie"}
        return FAIL(**ev, value="false") if b["explicit"] and b["v"] is False else PASS(**ev)

    @rule("PLT-NET-006")
    def _():
        v = (S(E("PLT-NET-006", "N8N_SAMESITE_COOKIE")) or "lax").lower()
        return FAIL(same_site=v, assurance="declared configuration only") if v == "none" else PASS(same_site=v)

    @rule("PLT-NET-007", needs_env=False)
    def _():
        p = probes.get("metrics") or {}
        if p.get("status") == "ok" and p.get("unauthenticated_access"):
            return FAIL(metrics_enabled=True, http_status=p.get("http_status"), unauthenticated=True,
                        verified_by="probe from the auditor workstation")
        if not C["env_available"]:
            return PASS(verified_by="probe", http_status=p.get("http_status")) if p.get("status") == "ok" else NA(NO_ENV)
        b = B(E("PLT-NET-007", "N8N_METRICS"), False)
        if not b["v"]:
            return PASS(metrics_enabled=False)
        if p.get("status") != "ok":
            return NA("metrics are enabled but the endpoint probe did not answer")
        return PASS(metrics_enabled=True, http_status=p.get("http_status"))

    @rule("PLT-NET-008")
    def _():
        if ex.get("status") == "unknown":
            return NA("exposure unknown")
        if not ex.get("external"):
            return PASS(detail="not internet-facing")
        n = N(E("PLT-NET-008", "N8N_PROXY_HOPS"))
        if n is None or n < 1:
            return FAIL(proxy_hops=n, detail="behind a reverse proxy but hop count unset or zero; "
                                             "X-Forwarded-For is attacker-controlled")
        return PASS(proxy_hops=n)

    @rule("PLT-NET-009")
    def _():
        sub = E("PLT-NET-009", "N8N_TUNNEL_SUBDOMAIN")
        main = C["azure"].get("main") or {}
        args = [str(a) for a in (main.get("args") or []) + (main.get("command") or [])]
        flag = any("--tunnel" in a for a in args)
        return FAIL(tunnel_subdomain=bool(sub), tunnel_flag=flag, args=args) if (sub or flag) else PASS()

    @rule("PLT-NET-010")
    def _():
        b = B(E("PLT-NET-010", "N8N_SSRF_PROTECTION_ENABLED"), False)
        if b["v"] is not True:
            return FAIL(enabled=False, detail="SSRF protection is off by default; workflows can reach internal "
                                              "services and the cloud metadata endpoint")
        ranges = S(E("PLT-NET-010", "N8N_SSRF_BLOCKED_IP_RANGES")) or ""
        if re.search(r"default", ranges, re.I) or ranges == "":
            return PASS(enabled=True, blocked_ranges=ranges or "default")
        return FAIL(enabled=True, blocked_ranges=ranges,
                    detail="enabled but the built-in default ranges were replaced rather than extended")

    @rule("PLT-NET-011")
    def _():
        b = B(E("PLT-NET-011", "N8N_SKIP_AUTH_ON_OAUTH_CALLBACK"), False)
        return FAIL(variable=b["name"], value="true") if b["v"] is True else PASS()

    @rule("PLT-NET-012")
    def _():
        n = N(E("PLT-NET-012", "N8N_PAYLOAD_SIZE_MAX"))
        if n is None:
            return PASS(detail="unset; n8n default applies")
        return FAIL(payload_size_max_mib=n, threshold=T("payload_size_max_mib")) if n > T("payload_size_max_mib") \
            else PASS(payload_size_max_mib=n)

    # ------------------------------------------------------------------ database
    def db_type():
        return (S(E("PLT-DB-001", "DB_TYPE")) or "sqlite").lower()

    @rule("PLT-DB-001")
    def _():
        return PASS(db_type=db_type()) if db_type().startswith("postgres") else \
            FAIL(db_type=db_type(), detail="the credential store is a single file inside the container")

    @rule("PLT-DB-002")
    def _():
        if not db_type().startswith("postgres"):
            return PASS(detail="not applicable to this database type")
        b = B(E("PLT-DB-002", "DB_POSTGRESDB_SSL_ENABLED"), False)
        ev = {"assurance": "client-side setting only; server-side enforcement is not visible to this review"}
        return PASS(**ev, ssl_enabled=True) if b["v"] is True else FAIL(**ev, ssl_enabled=False)

    @rule("PLT-DB-003")
    def _():
        b = B(E("PLT-DB-003", "DB_POSTGRESDB_SSL_REJECT_UNAUTHORIZED"), True)
        return FAIL(reject_unauthorized=False) if b["explicit"] and b["v"] is False else PASS()

    @rule("PLT-DB-004")
    def _():
        b = B(E("PLT-DB-004", "EXECUTIONS_DATA_PRUNE"), True)
        return FAIL(pruning=False) if b["v"] is False else PASS(pruning=True)

    @rule("PLT-DB-005")
    def _():
        n = N(E("PLT-DB-005", "EXECUTIONS_DATA_MAX_AGE"))
        if n is None:
            return PASS(detail="unset; n8n default applies")
        lim = T("execution_retention_max_hours")
        return FAIL(max_age_hours=n, max_age_days=round(n / 24), threshold_hours=lim) if n > lim \
            else PASS(max_age_hours=n)

    @rule("PLT-DB-006")
    def _():
        v = (S(E("PLT-DB-006", "EXECUTIONS_DATA_SAVE_ON_SUCCESS")) or "all").lower()
        redacted = settings_ok() and bool(setting(r"redact"))
        return FAIL(save_on_success=v, redaction_enabled=redacted) if v == "all" and not redacted \
            else PASS(save_on_success=v, redaction_enabled=redacted)

    @rule("PLT-DB-007", needs_env=False)
    def _():
        g = enterprise_gate()
        if g:
            return g
        if not settings_ok():
            return NA("redaction settings are not exposed by the public API")
        return PASS() if setting(r"redact") else FAIL(redaction_enabled=False)

    @rule("PLT-DB-008")
    def _():
        if not C["queue_mode"]:
            return NA("instance is not running in queue mode")
        e = E("PLT-DB-008", "QUEUE_BULL_REDIS_PASSWORD")
        return PASS(password_configured=True, via_secret_ref=e["via_secret_ref"]) if e \
            else FAIL(password_configured=False)

    @rule("PLT-DB-009")
    def _():
        if not C["queue_mode"]:
            return NA("instance is not running in queue mode")
        b = B(E("PLT-DB-009", "QUEUE_BULL_REDIS_TLS"), False)
        ev = {"assurance": "client-side setting only"}
        return PASS(**ev, tls=True) if b["v"] is True else FAIL(**ev, tls=False)

    # ------------------------------------------------------------------ IAM
    def sso_on():
        saml = B(E("PLT-IAM-001", "N8N_SSO_SAML_ENABLED"), False)["v"]
        oidc = B(E("PLT-IAM-001", "N8N_SSO_OIDC_ENABLED"), False)["v"]
        return saml or oidc or (settings_ok() and bool(setting(r"sso|saml|oidc")))

    @rule("PLT-IAM-001")
    def _():
        g = enterprise_gate()
        if g:
            return g
        return PASS(sso_enabled=True) if sso_on() else FAIL(sso_enabled=False, user_count=len(C["users"]))

    @rule("PLT-IAM-002", needs_env=False)
    def _():
        g = enterprise_gate()
        if g:
            return g
        if C["coverage"].get("user_local_password") != "full":
            return NA("local password state is not exposed by the public API")
        if not sso_on():
            return NA("SSO is not enabled, so local login is the only mechanism")
        bad = [u for u in C["users"] if u.get("has_password") is True and u.get("role") != "global:owner"
               and not u.get("disabled")]
        return FAIL(count=len(bad), affected_users=[u["email"] for u in bad]) if bad else PASS()

    @rule("PLT-IAM-003")
    def _():
        g = enterprise_gate()
        if g:
            return g
        b = B(E("PLT-IAM-003", "N8N_SECURITY_POLICY_ENFORCE_MFA"), False)
        managed = B(E("PLT-IAM-003", "N8N_SECURITY_POLICY_MANAGED_BY_ENV"), False)["v"]
        if b["v"] is True:
            return PASS(enforced=True, managed_by_env=managed)
        if settings_ok() and setting(r"mfa|security.?policy"):
            return PASS(enforced=True, source="settings")
        return FAIL(enforced=False, managed_by_env=managed,
                    note="judged from environment variables; enforcement set in the UI is not visible to the public API")

    @rule("PLT-IAM-004", needs_env=False)
    def _():
        known = [u for u in C["users"] if u.get("mfa_enabled") is not None]
        if not known:
            return NA("MFA enrolment state is not exposed by this n8n version's API")
        bad = [u for u in known if u["mfa_enabled"] is not True and not u.get("disabled") and not u.get("is_pending")]
        priv = [u for u in bad if u.get("role") in ("global:owner", "global:admin")]
        return FAIL(count=len(bad), privileged_count=len(priv), affected_users=[u["email"] for u in bad],
                    privileged_users=[u["email"] for u in priv]) if bad else PASS(enrolled=len(known))

    @rule("PLT-IAM-005", needs_env=False)
    def _():
        priv = [u for u in C["users"] if u.get("role") in ("global:owner", "global:admin") and not u.get("disabled")]
        bad = [u for u in priv if not u.get("is_adm_account")]
        if bad:
            return FAIL(count=len(bad), affected_users=[{"email": u["email"], "role": u["role"]} for u in bad],
                        convention=C["policy"].get("_adm_convention_label",
                                                   "uppercase 'ADM' in the username, or an email local part "
                                                   "starting with 'adm-'"))
        return PASS(privileged_accounts=len(priv), all_conform=True)

    @rule("PLT-IAM-006", needs_env=False)
    def _():
        o = C["owners"]
        return FAIL(count=len(o), affected_users=[u["email"] for u in o]) if len(o) > 1 else PASS(count=len(o))

    @rule("PLT-IAM-007", needs_env=False)
    def _():
        if C["coverage"].get("user_last_active") != "full":
            return NA("last sign-in time is not exposed by the public API")
        lim = T("user_dormancy_days")
        bad = [u for u in C["users"] if not u.get("disabled") and not u.get("is_pending")
               and (u.get("last_active_at") is None or (_days_since(u["last_active_at"]) or 0) > lim)]
        return FAIL(count=len(bad), threshold_days=lim,
                    affected_users=[{"email": u["email"], "days": _days_since(u.get("last_active_at"))} for u in bad]) \
            if bad else PASS(threshold_days=lim)

    @rule("PLT-IAM-008", needs_env=False)
    def _():
        lim = T("pending_invitation_days")
        bad = [u for u in C["users"] if u.get("is_pending") and (_days_since(u.get("created_at")) or 0) > lim]
        return FAIL(count=len(bad), threshold_days=lim,
                    affected_users=[{"email": u["email"], "days_pending": _days_since(u.get("created_at"))} for u in bad]) \
            if bad else PASS(threshold_days=lim)

    @rule("PLT-IAM-009", needs_env=False)
    def _():
        if C["coverage"].get("api_keys") != "full":
            return NA("the API key inventory is not exposed by the public API")
        return PASS(key_count=len(C["api_keys"]))

    @rule("PLT-IAM-011")
    def _():
        b = B(E("PLT-IAM-011", "N8N_USER_MANAGEMENT_DISABLED"), False)
        return FAIL(variable=b["name"], value="true", detail="the editor is unauthenticated") if b["v"] is True else PASS()

    @rule("PLT-IAM-012", needs_env=False)
    def _():
        lim = T("asset_share_max_principals")
        wf = [w["name"] for w in C["workflows"] if len(w.get("shared_with") or []) > lim]
        cr = [c["name"] for c in C["credentials"] if len(c.get("shared_with") or []) > lim]
        return FAIL(threshold=lim, workflows=wf, credentials=cr) if (wf or cr) else PASS(threshold=lim)

    @rule("PLT-IAM-013", needs_env=False)
    def _():
        g = enterprise_gate()
        if g:
            return g
        if not settings_ok():
            return NA("email verification settings are not exposed by the public API")
        return PASS() if setting(r"email.?verif") else FAIL(email_verification_required=False)

    # ------------------------------------------------------------------ credentials
    @rule("PLT-CRED-001")
    def _():
        e = E("PLT-CRED-001", "N8N_ENCRYPTION_KEY")
        return PASS(variable=e["name"], via_secret_ref=e["via_secret_ref"]) if e else \
            FAIL(detail="no encryption key variable is set; n8n generates one and persists it inside the container")

    @rule("PLT-CRED-002")
    def _():
        v = C["inline_secret_vars"]
        if v:
            return FAIL(count=len(v), variables=v, source=C["platform_source"],
                        detail="plaintext values are readable by anyone who can read the deployment configuration")
        return PASS(detail="all secret-named variables arrive as secret references")

    @rule("PLT-CRED-003")
    def _():
        b = B(E("PLT-CRED-003", "N8N_ENCRYPTION_KEY_ROTATION_ENABLED"), False)
        return PASS(rotation_enabled=True) if b["v"] is True else FAIL(rotation_enabled=False)

    def cred_gate():
        return None if C["coverage"].get("credentials") == "full" else NA("the credential inventory could not be listed")

    @rule("PLT-CRED-004", needs_env=False)
    def _():
        g = cred_gate()
        if g:
            return g
        bad = [c for c in C["credentials"] if not c.get("used_by_workflow_ids")]
        return FAIL(count=len(bad), credentials=[{"name": c["name"], "type": c["type"]} for c in bad]) if bad \
            else PASS(total=len(C["credentials"]))

    @rule("PLT-CRED-005", needs_env=False)
    def _():
        g = cred_gate()
        if g:
            return g
        bad = [c for c in C["credentials"] if c.get("used_by_workflow_ids") and not c.get("used_by_active_workflow")]
        return FAIL(count=len(bad), credentials=[{"name": c["name"], "type": c["type"]} for c in bad]) if bad else PASS()

    @rule("PLT-CRED-006", needs_env=False)
    def _():
        g = cred_gate()
        if g:
            return g
        if C["coverage"].get("exec_stats") == "none":
            return NA("execution history not collected")
        lim = T("credential_stale_days")
        bad = [c for c in C["credentials"] if c.get("used_by_workflow_ids")
               and (c.get("last_execution_at") is None or (_days_since(c["last_execution_at"]) or 0) > lim)]
        return FAIL(count=len(bad), threshold_days=lim,
                    credentials=[{"name": c["name"], "days": _days_since(c.get("last_execution_at"))} for c in bad]) \
            if bad else PASS(threshold_days=lim)

    @rule("PLT-CRED-007", needs_env=False)
    def _():
        g = cred_gate()
        if g:
            return g
        lw, lp = T("credential_max_workflows"), T("credential_max_projects")
        bad = [c for c in C["credentials"] if len(c.get("used_by_workflow_ids") or []) > lw
               or len({s["project_id"] for s in c.get("shared_with") or []}) > lp]
        return FAIL(thresholds={"workflows": lw, "projects": lp},
                    credentials=[{"name": c["name"], "workflows": len(c.get("used_by_workflow_ids") or []),
                                  "projects": len({s["project_id"] for s in c.get("shared_with") or []})} for c in bad]) \
            if bad else PASS(thresholds={"workflows": lw, "projects": lp})

    @rule("PLT-CRED-008", needs_env=False)
    def _():
        g = enterprise_gate()
        if g:
            return g
        if not settings_ok():
            return NA("external secrets settings are not exposed by the public API")
        return PASS() if setting(r"external.?secret") else FAIL(external_secrets_configured=False)

    @rule("PLT-CRED-009", needs_env=False)
    def _():
        if C["coverage"].get("variables") != "full":
            return NA("instance variables could not be listed (licensed feature, or missing scope)")
        pats = [(r"^-{5}BEGIN [A-Z ]*PRIVATE KEY", "private_key"), (r"^eyJ[A-Za-z0-9_-]{10,}\.", "jwt"),
                (r"^(AKIA|ASIA)[0-9A-Z]{16}$", "aws_access_key"), (r"^gh[pousr]_[A-Za-z0-9]{20,}$", "github_token"),
                (r"^xox[baprs]-[A-Za-z0-9-]{10,}$", "slack_token"), (r"^sk-[A-Za-z0-9_-]{20,}$", "openai_key"),
                (r"^[A-Za-z0-9+/]{40,}={0,2}$", "long_base64")]
        hits = []
        for v in C["variables"]:
            val = "" if v.get("value") is None else str(v["value"])
            m = next((kind for rx, kind in pats if re.search(rx, val)), None)
            if m:
                hits.append({"key": v.get("key"), "match": m})
            elif re.search(r"(KEY|PASSWORD|SECRET|TOKEN|CREDENTIAL|PASSWD)", str(v.get("key")), re.I) and len(val) >= 12:
                hits.append({"key": v.get("key"), "match": "secret_named_with_value"})
        return FAIL(count=len(hits), variables=hits,
                    detail="variables are not encrypted and are readable by every workflow editor") if hits \
            else PASS(checked=len(C["variables"]))

    # ------------------------------------------------------------------ isolation
    @rule("PLT-ISO-001")
    def _():
        b = B(E("PLT-ISO-001", "N8N_RUNNERS_ENABLED"), True)
        return FAIL(runners_enabled=False) if b["explicit"] and b["v"] is False else PASS(runners_enabled=True)

    @rule("PLT-ISO-002")
    def _():
        m = (S(E("PLT-ISO-002", "N8N_RUNNERS_MODE")) or "internal").lower()
        return PASS(mode=m) if m == "external" else FAIL(mode=m)

    @rule("PLT-ISO-003")
    def _():
        b = B(E("PLT-ISO-003", "N8N_BLOCK_ENV_ACCESS_IN_NODE"), True)
        declared = (raw.get("N8N_BLOCK_ENV_ACCESS_IN_NODE") or {}).get("value", "unset (blocked by default in 2.x)")
        return FAIL(verified_by="configuration", blocked=False, declared=declared) if b["v"] is False \
            else PASS(verified_by="configuration", blocked=True, declared=declared,
                      note="not verified from inside a Code node; this review has no in-instance probe")

    @rule("PLT-ISO-004")
    def _():
        ext = S(E("PLT-ISO-004", "NODE_FUNCTION_ALLOW_EXTERNAL")) or ""
        bi = S(E("PLT-ISO-004", "NODE_FUNCTION_ALLOW_BUILTIN")) or ""
        allv = f"{ext},{bi}"
        dangerous = ["child_process", "fs", "net", "http", "https", "dns", "vm", "cluster", "worker_threads"]
        wildcard = bool(re.search(r"(^|,)\s*\*\s*($|,)", allv))
        hits = [m for m in dangerous if re.search(rf"(^|,)\s*{m}\s*($|,)", allv)]
        return FAIL(wildcard=wildcard, dangerous_modules=hits, allow_external=ext, allow_builtin=bi) \
            if (wildcard or hits) else PASS(allow_external=ext or "(empty)", allow_builtin=bi or "(empty)")

    @rule("PLT-ISO-005")
    def _():
        v = S(E("PLT-ISO-005", "N8N_RESTRICT_FILE_ACCESS_TO"))
        if not v:
            return FAIL(restricted_to=None, detail="file-reading nodes can access any path the container user can read")
        bad = [p.strip() for p in re.split(r"[;:,]", v) if p.strip() in ("/", "/etc", "/root", "/proc", "/var", "/usr", "/home")]
        return FAIL(restricted_to=v, system_paths=bad) if bad else PASS(restricted_to=v)

    @rule("PLT-ISO-006")
    def _():
        b = B(E("PLT-ISO-006", "N8N_BLOCK_FILE_ACCESS_TO_N8N_FILES"), True)
        return FAIL(blocked=False) if b["v"] is False else PASS(blocked=True)

    @rule("PLT-ISO-007")
    def _():
        exv = S(E("PLT-ISO-007", "NODES_EXCLUDE")) or ""
        return PASS(nodes_exclude=exv) if re.search(r"executeCommand", exv, re.I) else \
            FAIL(nodes_exclude=exv or "(empty)", detail="the Execute Command node is available to every workflow author")

    @rule("PLT-ISO-008")
    def _():
        b = B(E("PLT-ISO-008", "N8N_COMMUNITY_PACKAGES_ENABLED"), True)
        if b["v"] is not True:
            return PASS(enabled=False)
        pk = C["community_packages"]
        return FAIL(enabled=True, installed_count=len(pk),
                    packages=[f"{p['package_name']}@{p['installed_version']}" for p in pk])

    @rule("PLT-ISO-009")
    def _():
        b = B(E("PLT-ISO-009", "N8N_COMMUNITY_PACKAGES_ALLOW_TOOL_USAGE"), False)
        return FAIL(allow_tool_usage=True) if b["v"] is True else PASS()

    @rule("PLT-ISO-010")
    def _():
        b = B(E("PLT-ISO-010", "N8N_NATIVE_PYTHON_RUNNER_ENABLED"), False)
        if b["v"] is not True:
            return PASS(python_enabled=False)
        used = any(n.get("type") == "n8n-nodes-base.code" and (n.get("parameters") or {}).get("language") == "python"
                   for w in C["workflows"] for n in w.get("nodes") or [])
        return PASS(python_enabled=True, in_use=True) if used else FAIL(python_enabled=True, in_use=False)

    @rule("PLT-ISO-011")
    def _():
        b = B(E("PLT-ISO-011", "N8N_TEMPLATES_ENABLED"), True)
        return FAIL(templates_enabled=True) if b["v"] is True else PASS(templates_enabled=False)

    @rule("PLT-ISO-012")
    def _():
        if not C["queue_mode"]:
            return NA("instance is not running in queue mode, so there is no worker to compare against")
        if not C["azure"].get("worker_present"):
            return NA("the worker configuration was not provided, so drift cannot be assessed")
        d = C["azure"].get("worker_drift") or []
        return FAIL(count=len(d), drift=d, detail="the worker executes the same workflows with different "
                                                  "isolation settings") if d else PASS(worker_present=True, drift=0)

    # ------------------------------------------------------------------ logging
    @rule("PLT-LOG-001")
    def _():
        lvl = (S(E("PLT-LOG-001", "N8N_LOG_LEVEL")) or "info").lower()
        return FAIL(log_level=lvl) if lvl in ("error", "silent") else PASS(log_level=lvl)

    @rule("PLT-LOG-002")
    def _():
        out = (S(E("PLT-LOG-002", "N8N_LOG_OUTPUT")) or "console").lower()
        ev = {"log_output": out, "assurance": "n8n-side setting only; log forwarding at the hosting layer "
                                              "is not visible to this review"}
        return FAIL(**ev) if out == "console" else PASS(**ev)

    @rule("PLT-LOG-003", needs_env=False)
    def _():
        g = enterprise_gate()
        if g:
            return g
        if not settings_ok():
            return NA("log streaming configuration is not exposed by the public API")
        return PASS() if setting(r"log.?stream") else FAIL(log_streaming_configured=False)

    @rule("PLT-LOG-004", needs_env=False)
    def _():
        g = enterprise_gate()
        if g:
            return g
        if not settings_ok():
            return NA("log streaming configuration is not exposed by the public API")
        s = setting(r"log.?stream")
        if not s:
            return NA("log streaming is not configured")
        blob = json.dumps(s[1]).lower()
        missing = [n for n in ("audit", "auth", "credential", "user") if n not in blob]
        return FAIL(missing_event_categories=missing) if missing else PASS()

    @rule("PLT-LOG-005")
    def _():
        g = enterprise_gate()
        if g:
            return g
        b = B(E("PLT-LOG-005", "N8N_WORKFLOW_HISTORY_ENABLED"), True)
        if b["v"] is False:
            return FAIL(enabled=False)
        h = N(E("PLT-LOG-005", "N8N_WORKFLOW_HISTORY_PRUNE_TIME"))
        lim = T("workflow_history_min_days")
        if h is None:
            return PASS(enabled=True, prune_time="unset (unlimited on Enterprise)")
        return FAIL(enabled=True, retention_days=round(h / 24), threshold_days=lim) if h / 24 < lim \
            else PASS(enabled=True, retention_days=round(h / 24))

    # ------------------------------------------------------------------ run
    ids = [c["rule_id"] for c in C["controls"]]
    missing = [i for i in ids if i not in R]
    if missing:
        raise SystemExit("platform controls without a rule: " + ", ".join(missing) +
                         " — every catalog control must be implemented or it would silently vanish from the score")
    orphans = [i for i in R if i not in ids]
    if orphans:
        log.debug("rules with no catalog entry (ignored): %s", orphans)

    results = []
    for c in C["controls"]:
        rid = c["rule_id"]
        if rid in env_only and not C["env_available"]:
            r = NA(NO_ENV)
        else:
            try:
                r = R[rid]()
            except Exception as exc:  # noqa: BLE001 — one broken rule must not take down the review
                log.exception("rule %s failed", rid)
                r = NA(f"rule error: {exc}")
        results.append({"rule_id": rid, "category": c["category"], "severity": c["severity"],
                        "warning_only": bool(c.get("warning_only")), "severity_source": c.get("severity_source"),
                        "status": r["status"], "evidence": r["evidence"],
                        "scope_type": "platform", "scope_id": "platform"})
    return results


def emit(C: dict, results: list[dict], catalog: dict, policy: dict, instance_id: str) -> list[dict]:
    by_id = {c["rule_id"]: c for c in catalog["controls"]}
    ladder = policy["severity"]["ladder"]
    cvss_map = policy["severity"].get("cvss_mapping") or {"critical": 9, "high": 7, "medium": 4, "low": 0}
    owner = C["platform_owner"]
    findings = []
    for r in results:
        if r["status"] != "fail":
            continue
        c = by_id[r["rule_id"]]
        sev = c["severity"]
        if c.get("severity_source") == "cvss_max" and r["evidence"].get("max_cvss") is not None:
            s = r["evidence"]["max_cvss"]
            band = ("critical" if s >= cvss_map["critical"] else "high" if s >= cvss_map["high"]
                    else "medium" if s >= cvss_map["medium"] else "low")
            if ladder.index(band) > ladder.index(sev):
                sev = band            # the catalog severity is the floor, never the ceiling
        for k, v in (c.get("severity_modifiers") or {}).items():
            if k == "packages_installed" and (r["evidence"].get("installed_count") or 0) > 0:
                sev = ladder[max(0, min(len(ladder) - 1, ladder.index(sev) + int(v)))]
        f = {
            "finding_id": "|".join([instance_id, "platform", "platform", "", r["rule_id"]]),
            "rule_id": r["rule_id"], "title": c["title"], "category": c["category"],
            "severity_base": c["severity"], "severity": sev, "severity_escalated": sev != c["severity"],
            "warning_only": bool(c.get("warning_only")),
            "scope_type": "platform", "scope_id": "platform", "scope_name": "Platform",
            "node_id": "", "node_name": None, "node_type": None,
            "detection": c["detection"], "confidence": "high", "evidence": r["evidence"],
            "impact": c["impact"], "remediation": c["remediation"], "doc_url": c["doc_url"],
            "owasp": c.get("owasp"),
            "owner_email": owner["email"] if owner else None,
        }
        for cd in C["contradictions"]:
            if cd["control_hint"] == r["rule_id"]:
                f["evidence"] = {**f["evidence"], "contradiction": cd["detail"], "declared_vs_effective": True}
        findings.append(f)
    return findings
