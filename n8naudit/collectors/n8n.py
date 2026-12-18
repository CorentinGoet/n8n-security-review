"""n8n collector — everything that comes from the n8n instance itself.

Three sources, all reached from the auditor's workstation:
  * the public API (inventory, and the /audit report for version information)
  * public release metadata (GitHub release dates, OSV advisories)
  * a handful of unauthenticated HTTP probes against the instance

The output is the same "envelope" contract the n8n workflows used, so the analyzer rules
are a direct port. Anything that cannot be collected is recorded in `coverage` and later
resolves to `not_assessed` — a control with no input is never a pass.
"""
from __future__ import annotations

import math
import os
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests

from ..common import days_since, log, now_iso, parse_ts

SEMVER = re.compile(r"(?<![\d.])(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?\b")  # also "v1.2.3", "n8n@1.2.3"
FLOATING_TAGS = re.compile(r"^(latest|stable|next|beta|dev|main|master|nightly)$", re.I)
ERROR_STATES = {"error", "crashed", "failed"}
PERSONAL_PROJECT = re.compile(r"<([^<>\s]+@[^<>\s]+)>\s*$")
LICENCE_HINT = re.compile(r"licen[cs]e|feature.*not.*(enabled|available)|upgrade", re.I)


# --------------------------------------------------------------------------- helpers
def _semver(value: Any) -> str | None:
    if value is None:
        return None
    m = SEMVER.search(str(value))
    return m.group(0) if m else None


def _vkey(v: str) -> list[int]:
    """Sort key for a semantic version; pre-release suffixes are ignored."""
    return [int(x) if x.isdigit() else 0 for x in str(v).lstrip("v").split("-")[0].split(".")[:3]]


# --------------------------------------------------------------------------- API client
class N8nApi:
    def __init__(self, sess: requests.Session, base_url: str, api_key: str, page_limit: int = 250):
        self.s = sess
        self.base = base_url.rstrip("/")
        if not re.search(r"/api/v1$", self.base):
            self.base += "/api/v1"
        self.headers = {"X-N8N-API-KEY": api_key, "Accept": "application/json"}
        self.page_limit = page_limit
        self.timeout = getattr(sess, "request_timeout", 30)

    def list(self, path: str, params: dict | None = None, max_pages: int = 50,
             stop=None) -> dict:
        """Cursor-paginated GET. Returns {ok, rows, pages, status, error, truncated}.

        A failed call is returned as data, not raised, so an optional endpoint degrades
        coverage instead of aborting the run."""
        rows: list = []
        cursor = None
        pages = 0
        truncated = False
        while True:
            q = dict(params or {}, limit=self.page_limit)
            if cursor:
                q["cursor"] = cursor
            try:
                r = self.s.get(self.base + path, headers=self.headers, params=q, timeout=self.timeout)
            except requests.RequestException as exc:
                return {"ok": False, "rows": rows, "pages": pages, "status": None,
                        "error": f"{type(exc).__name__}: {exc}"[:300], "truncated": False}
            if r.status_code >= 400:
                return {"ok": False, "rows": rows, "pages": pages, "status": r.status_code,
                        "error": r.text[:300], "truncated": False}
            body = r.json()
            data = body.get("data", body if isinstance(body, list) else [])
            rows.extend(data)
            pages += 1
            cursor = body.get("nextCursor") if isinstance(body, dict) else None
            if not cursor:
                break
            if stop and stop(data):
                break
            if pages >= max_pages:
                truncated = True
                break
        return {"ok": True, "rows": rows, "pages": pages, "status": 200, "error": None,
                "truncated": truncated}

    def audit(self, days_abandoned: int = 90) -> dict:
        body = {"additionalOptions": {
            "categories": ["instance", "credentials", "database", "nodes", "filesystem"],
            "daysAbandonedWorkflow": days_abandoned}}
        try:
            r = self.s.post(self.base + "/audit", headers=self.headers, json=body,
                            timeout=max(self.timeout, 90))
        except requests.RequestException as exc:
            return {"ok": False, "status": None, "error": str(exc)[:300], "report": None}
        if r.status_code >= 400:
            return {"ok": False, "status": r.status_code, "error": r.text[:300], "report": None}
        return {"ok": True, "status": r.status_code, "error": None, "report": r.json()}


# --------------------------------------------------------------------------- inventory
def collect_inventory(api: N8nApi, window_days: int = 7, abandon_days: int = 90,
                      max_exec_pages: int = 20) -> dict:
    log.info("n8n: listing users, projects, workflows, credentials, variables, packages")
    U = api.list("/users", {"includeRole": "true"})
    if not U["ok"]:
        raise SystemExit(f"n8n: cannot list users ({U['status']}: {U['error']}). The API key "
                         "must belong to the instance owner or an admin, and hold user:list.")
    W = api.list("/workflows", {"excludePinnedData": "false"})
    if not W["ok"]:
        raise SystemExit(f"n8n: cannot list workflows ({W['status']}: {W['error']}).")
    P = api.list("/projects")
    C = api.list("/credentials")
    V = api.list("/variables")
    K = api.list("/community-packages")

    # Executions come newest first. Page until we are past the abandonment window, so that
    # both the 7-day health window and the 90-day last-run date are complete.
    horizon = datetime.now(timezone.utc).timestamp() - max(window_days, abandon_days) * 86400

    def older_than_horizon(page: list) -> bool:
        stamps = [parse_ts(e.get("startedAt")) for e in page]
        stamps = [s.timestamp() for s in stamps if s]
        return bool(stamps) and min(stamps) < horizon

    log.info("n8n: reading execution history (up to %d pages)", max_exec_pages)
    E = api.list("/executions", {"includeData": "false"}, max_pages=max_exec_pages,
                 stop=older_than_horizon)

    # ---- edition. The public API does not expose the licence. Licensed-only endpoints
    # answering with a licence error is the strongest signal available without it.
    edition, edition_source = "unknown", "no licensed-only endpoint answered conclusively"
    licence_refusals = [r for r in (P, V) if not r["ok"] and r["status"] in (401, 403)
                        and LICENCE_HINT.search(r["error"] or "")]
    if P["ok"] or V["ok"]:
        edition, edition_source = "enterprise", "licensed endpoints (projects/variables) answered"
    elif licence_refusals:
        edition, edition_source = "community", "licensed endpoints refused with a licence error"

    # ---- users
    users = [{
        "id": str(u.get("id")),
        "email": u.get("email"),
        "role": u.get("role") or (u.get("globalRole") or {}).get("name"),
        "disabled": u.get("disabled") is True,
        "mfa_enabled": u.get("mfaEnabled") if isinstance(u.get("mfaEnabled"), bool) else None,
        "is_pending": u.get("isPending") is True,
        "created_at": u.get("createdAt"),
    } for u in U["rows"]]

    # ---- projects
    # The project listing no longer carries members: a team project lists them on its own endpoint
    # (a personal project is named after its owner, see owner_of).
    team_members = {str(p.get("id")): api.list(f"/projects/{p.get('id')}/users")
                    for p in P["rows"] if p.get("type") == "team"}
    projects = []
    for p in P["rows"]:
        members = [{"user_id": str(m.get("userId") or (m.get("user") or {}).get("id")),
                    "role": m.get("role")} for m in (p.get("relations") or p.get("members") or [])]
        listed = team_members.get(str(p.get("id"))) or {}
        if not members and listed.get("ok"):
            members = [{"user_id": str(u.get("id")), "role": u.get("role")} for u in listed["rows"]]
        projects.append({"id": str(p.get("id")), "name": p.get("name"), "type": p.get("type"),
                         "members": members})
    by_project = {p["id"]: p for p in projects}

    user_by_email = {str(u.get("email") or "").lower(): str(u.get("id")) for u in U["rows"] if u.get("email")}

    def owner_of(pid: str | None, project: dict) -> str | None:
        p = by_project.get(str(pid)) if pid else None
        if p and p["members"]:
            rel = next((m for m in p["members"]
                        if re.search(r"personalOwner|project:admin", m["role"] or "")), p["members"][0])
            return rel["user_id"]
        # The project listing no longer carries members. A personal project is named
        # "First Last <email>" (or "<email>"), so its owner is the user with that email.
        m = PERSONAL_PROJECT.search(project.get("name") or "") if project.get("type") == "personal" else None
        return user_by_email.get(m.group(1).lower()) if m else None

    # ---- execution statistics
    cutoff = datetime.now(timezone.utc).timestamp() - window_days * 86400
    agg: dict[str, dict] = {}
    for e in E["rows"]:
        wid = str(e.get("workflowId"))
        ts = parse_ts(e.get("startedAt"))
        a = agg.setdefault(wid, {"last": None, "total": 0, "err": 0})
        if ts:
            t = ts.timestamp()
            if a["last"] is None or t > a["last"]:
                a["last"] = t
            if t > cutoff:
                a["total"] += 1
                if e.get("status") in ERROR_STATES:
                    a["err"] += 1

    workflows = []
    for w in W["rows"]:
        shared = w.get("shared") or []
        share = next((s for s in shared if s.get("role") == "workflow:owner"), shared[0] if shared else {})
        project = share.get("project") or {}  # the owning project, as the workflow listing embeds it
        pid = share.get("projectId") or w.get("projectId")
        proj = by_project.get(str(pid)) if pid else None
        a = agg.get(str(w.get("id")), {"last": None, "total": 0, "err": 0})
        workflows.append({
            "id": str(w.get("id")),
            "name": w.get("name"),
            "active": w.get("active") is True,
            "project_id": str(pid) if pid else None,
            "project_name": proj["name"] if proj else project.get("name"),
            "project_type": proj["type"] if proj else project.get("type"),
            "owner_user_id": owner_of(pid, project),
            "version_id": w.get("versionId"),
            "created_at": w.get("createdAt"),
            "updated_at": w.get("updatedAt"),
            "shared_with": [{"project_id": str(s.get("projectId")), "role": s.get("role")} for s in shared],
            "nodes": w.get("nodes") or [],
            "connections": w.get("connections") or {},
            "settings": w.get("settings") or {},
            "pin_data": w.get("pinData") or {},
            "exec_stats": {
                "last_run_at": datetime.fromtimestamp(a["last"], timezone.utc).isoformat() if a["last"] else None,
                "window_days": window_days,
                "total_window": a["total"],
                "error_window": a["err"],
                "error_rate_pct": round(a["err"] / a["total"] * 100, 1) if a["total"] else None,
            },
        })

    # ---- credential usage, derived from the workflow graph
    usage: dict[str, set] = {}
    for w in workflows:
        for n in w["nodes"]:
            for c in (n.get("credentials") or {}).values():
                if isinstance(c, dict) and c.get("id"):
                    usage.setdefault(str(c["id"]), set()).add(w["id"])
    wf_by_id = {w["id"]: w for w in workflows}
    credentials = []
    for c in C["rows"]:
        used = sorted(usage.get(str(c.get("id")), set()))
        used_wf = [wf_by_id[i] for i in used if i in wf_by_id]
        runs = sorted(w["exec_stats"]["last_run_at"] for w in used_wf if w["exec_stats"]["last_run_at"])
        credentials.append({
            "id": str(c.get("id")), "name": c.get("name"), "type": c.get("type"),
            "created_at": c.get("createdAt"), "updated_at": c.get("updatedAt"),
            "shared_with": [{"project_id": str(s.get("projectId")), "role": s.get("role")}
                            for s in (c.get("shared") or [])],
            "used_by_workflow_ids": used,
            "used_by_active_workflow": any(w["active"] for w in used_wf),
            "last_execution_at": runs[-1] if runs else None,
        })

    coverage = {
        "users": "full", "workflows": "full",
        "projects": "full" if P["ok"] else "none",
        "credentials": "full" if C["ok"] else "none",
        "exec_stats": "none" if not E["ok"] else ("partial" if E["truncated"] else "full"),
        "variables": "full" if V["ok"] else "none",
        "community_packages": "full" if K["ok"] else "none",
    }
    failed = [{"endpoint": name, "status": r["status"], "reason": (r["error"] or "")[:200]}
              for name, r in (("projects", P), ("credentials", C), ("executions", E),
                              ("variables", V), ("community-packages", K)) if not r["ok"]]
    if not any(u["role"] == "global:owner" for u in users):
        log.warning("n8n: no account holds global:owner — platform findings will have no owner")

    return {
        "meta": {"collected_at": now_iso(), "source": api.base, "mode": "api",
                 "failed_endpoints": failed, "edition": edition, "edition_source": edition_source},
        "users": users, "projects": projects, "workflows": workflows, "credentials": credentials,
        "variables": [{"id": str(v.get("id")), "key": v.get("key"), "value": v.get("value"),
                       "type": v.get("type")} for v in V["rows"]],
        "community_packages": [{"package_name": p.get("packageName") or p.get("name"),
                                "installed_version": p.get("installedVersion") or p.get("version")}
                               for p in K["rows"]],
        "coverage": coverage,
    }


# --------------------------------------------------------------------------- version
def resolve_version(audit_report: Any, image: str | None = None, override: str | None = None) -> dict:
    """Installed and latest version from the /audit 'Outdated instance' section.

    n8n publishes the section title but not the field names inside it, so several layouts
    are tried and the winning strategy is recorded. An explicit --n8n-version from the
    auditor (read from the editor's About dialog) outranks everything."""
    raw = audit_report
    if isinstance(raw, dict) and "data" in raw and "Instance Risk Report" not in raw:
        raw = raw["data"]
    reports = raw if isinstance(raw, list) else list((raw or {}).values()) if isinstance(raw, dict) else []

    def is_outdated(sec):
        return isinstance(sec, dict) and re.search(r"outdated instance", sec.get("title") or "", re.I)

    instance = next((r for r in reports if isinstance(r, dict) and (
        r.get("risk") == "instance" or any(is_outdated(s) for s in r.get("sections") or []))), None)
    outdated = next((s for s in (instance or {}).get("sections") or [] if is_outdated(s)), None)
    nxt = (outdated or {}).get("nextVersions") or (outdated or {}).get("next_versions") or []
    next_names = [v for v in (_semver((x or {}).get("name") or (x or {}).get("version") or x) for x in nxt) if v]

    image_tag = None
    if image:
        tail = image.split("/")[-1]
        if ":" in tail:
            image_tag = tail.split(":", 1)[1].split("@")[0]

    installed, source = None, None
    if override and _semver(override):
        installed, source = _semver(override), "auditor_override"
    if not installed and outdated:
        v = _semver(outdated.get("currentVersionName") or outdated.get("current_version_name")
                    or outdated.get("currentVersion") or outdated.get("current_version"))
        if v:
            installed, source = v, "audit:explicit_field"
    if not installed and outdated:
        v = _semver(" ".join(str(outdated.get(k) or "") for k in ("description", "recommendation")))
        if v:
            installed, source = v, "audit:section_text"
    if not installed and image_tag and _semver(image_tag):
        installed, source = _semver(image_tag), "container_image_tag"

    latest = max(next_names, key=_vkey) if next_names else (installed if outdated is None else None)
    return {
        "installed": installed, "source": source, "latest": latest, "container_image": image,
        "image_pinned": bool(image and ("@sha256:" in image or (image_tag and _semver(image_tag)
                                                               and not FLOATING_TAGS.match(image_tag)))),
    }


def cvss3(vector: str) -> float | None:
    """CVSS v3.x base score from the vector string. Matches the reference implementation
    across all 2,592 base-metric combinations (verified when the workflow version was built)."""
    try:
        p = dict(part.split(":") for part in str(vector).split("/")[1:])
        scope_changed = p["S"] == "C"
        AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[p["AV"]]
        AC = {"L": 0.77, "H": 0.44}[p["AC"]]
        PR = ({"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed else {"N": 0.85, "L": 0.62, "H": 0.27})[p["PR"]]
        UI = {"N": 0.85, "R": 0.62}[p["UI"]]
        w = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - ((1 - w[p["C"]]) * (1 - w[p["I"]]) * (1 - w[p["A"]]))
        impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_changed else 6.42 * iss
        if impact <= 0:
            return 0.0
        expl = 8.22 * AV * AC * PR * UI
        raw = min(1.08 * (impact + expl) if scope_changed else impact + expl, 10)
        # CVSS 3.1 "Roundup": avoid floating-point artefacts before ceiling to one decimal
        i = round(raw * 100000)
        return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0
    except (KeyError, ValueError, IndexError):
        return None


# Overridable for air-gapped environments (an internal mirror) and for tests.
GITHUB_API = os.environ.get("N8N_AUDIT_GITHUB_API", "https://api.github.com")
OSV_API = os.environ.get("N8N_AUDIT_OSV_API", "https://api.osv.dev")

SEV_WORD = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}


def collect_version(sess: requests.Session, api: N8nApi, image: str | None = None,
                    override: str | None = None, abandon_days: int = 90) -> dict:
    log.info("n8n: requesting the instance security audit (/audit)")
    audit = api.audit(abandon_days)
    if not audit["ok"]:
        log.warning("n8n: /audit failed (%s) — the API key needs the audit scope", audit["status"])
    v = resolve_version(audit.get("report"), image, override)
    if not v["installed"]:
        log.warning("n8n: installed version could not be determined; version controls will be "
                    "not_assessed. Pass --n8n-version (from the editor's About dialog) to fix this.")

    t = getattr(sess, "request_timeout", 30)
    installed_date = None
    if v["installed"]:
        try:
            r = sess.get(f"{GITHUB_API}/repos/n8n-io/n8n/releases/tags/n8n@{v['installed']}",
                         headers={"Accept": "application/vnd.github+json"}, timeout=t)
            installed_date = r.json().get("published_at") if r.ok else None
        except requests.RequestException:
            pass

    osv_ok, vulns = False, []
    if v["installed"]:
        try:
            r = sess.post(f"{OSV_API}/v1/query", timeout=t, json={
                "version": v["installed"], "package": {"name": "n8n", "ecosystem": "npm"}})
            osv_ok = r.ok
            vulns = r.json().get("vulns", []) if r.ok else []
        except requests.RequestException as exc:
            log.warning("OSV lookup failed: %s", exc)

    advisories = []
    for x in vulns:
        score, vector = None, None
        for s in x.get("severity") or []:
            if "CVSS_V3" in (s.get("type") or "").upper():
                vector, score = s.get("score"), cvss3(s.get("score"))
                break
            if "CVSS_V4" in (s.get("type") or "").upper() and not vector:
                vector = s.get("score")
        word = (x.get("database_specific") or {}).get("severity")
        if score is None and word and word.upper() in SEV_WORD:
            score = SEV_WORD[word.upper()]
        fixed = sorted({e["fixed"] for a in x.get("affected") or [] for rg in a.get("ranges") or []
                        for e in rg.get("events") or [] if e.get("fixed")}, key=_vkey)
        advisories.append({"id": x.get("id"), "aliases": x.get("aliases") or [],
                           "cve": [a for a in x.get("aliases") or [] if a.startswith("CVE-")],
                           "summary": x.get("summary"), "published": x.get("published"),
                           "cvss_score": score, "cvss_vector": vector, "cvss_band": _band(score),
                           "fixed_versions": fixed})
    advisories.sort(key=lambda a: -(a["cvss_score"] or -1))
    scores = [a["cvss_score"] for a in advisories if a["cvss_score"] is not None]
    max_cvss = max(scores) if scores else None
    fixes = [f for a in advisories for f in a["fixed_versions"] if _semver(f)]

    return {
        "meta": {"collected_at": now_iso()},
        "version": {
            "installed": v["installed"], "installed_source": v["source"],
            "installed_release_date": installed_date, "age_days": days_since(installed_date),
            "latest": v["latest"], "container_image": v["container_image"], "image_pinned": v["image_pinned"],
        },
        "advisories": advisories,
        "advisory_summary": {
            "count": len(advisories), "max_cvss": max_cvss,
            "max_band": None if max_cvss is None else _band(max_cvss),
            "ids": [a["id"] for a in advisories], "cves": [c for a in advisories for c in a["cve"]],
            "min_safe_version": max(fixes, key=_vkey) if fixes else None,
        },
        "audit_report": audit.get("report"),
        # zero advisories and "we could not ask" must never look the same
        "coverage": {"advisories": "full" if osv_ok else "none"},
    }


def _band(score: float | None) -> str:
    return ("unknown" if score is None else "critical" if score >= 9 else "high" if score >= 7
            else "medium" if score >= 4 else "low")


# --------------------------------------------------------------------------- probes
def probe(sess: requests.Session, site_url: str) -> dict:
    """Unauthenticated probes from the auditor's workstation. They measure exposure from
    this network position — run the tool from outside the client network to measure
    internet exposure, from inside to measure internal exposure."""
    site = site_url.rstrip("/")
    site = re.sub(r"/api/v1$", "", site)
    t = min(getattr(sess, "request_timeout", 30), 15)
    out: dict[str, Any] = {}

    def get(url, **kw):
        try:
            return sess.get(url, timeout=t, allow_redirects=False, **kw)
        except requests.RequestException as exc:
            return exc

    r = get(site + "/metrics")
    out["metrics"] = ({"status": "unknown", "reason": str(r)[:150]} if isinstance(r, Exception) else
                      {"status": "ok", "http_status": r.status_code,
                       "unauthenticated_access": r.status_code == 200 and "# HELP" in r.text[:4000]})
    r = get(site + "/api/v1/docs/")
    out["swagger"] = ({"status": "unknown", "reason": str(r)[:150]} if isinstance(r, Exception) else
                      {"status": "ok", "http_status": r.status_code,
                       "reachable": r.status_code == 200 and "swagger" in r.text[:20000].lower()})
    r = get(site + "/api/v1/workflows")
    out["api_root"] = ({"status": "unknown", "reason": str(r)[:150]} if isinstance(r, Exception) else
                       {"status": "ok", "http_status": r.status_code,
                        "api_enabled": r.status_code in (200, 401, 403),
                        "unauthenticated_read": r.status_code == 200})
    parsed = urlparse(site)
    if parsed.scheme == "https":
        plain = urlunparse(parsed._replace(scheme="http"))
        r = get(plain + "/")
        if isinstance(r, Exception):
            out["tls"] = {"status": "ok", "plaintext_listener": False,
                          "redirects_to_https": None, "detail": "no plaintext listener answered"}
        else:
            loc = r.headers.get("location", "")
            out["tls"] = {"status": "ok", "plaintext_listener": True, "http_status": r.status_code,
                          "redirects_to_https": r.status_code in (301, 302, 307, 308) and loc.startswith("https:")}
        r = get(site + "/")
        if not isinstance(r, Exception):
            out["tls"]["hsts"] = "strict-transport-security" in {k.lower() for k in r.headers}
    else:
        out["tls"] = {"status": "ok", "plaintext_listener": True, "redirects_to_https": False,
                      "detail": "the instance URL itself is plaintext http"}
    out["vantage"] = "auditor workstation"
    return out
