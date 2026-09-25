"""Scoring — SEC-07 without history. Control-point model, severity-weighted, with the
critical-finding grade cap: the band is held down while any critical finding is open, and
the numeric score is left untouched so the gap is visible and explained."""
from __future__ import annotations

from datetime import datetime, timezone

SEV_ORDER = ["critical", "high", "medium", "low"]


def apply_exceptions(findings: list[dict], exceptions: list[dict]) -> list[dict]:
    """Optional accepted risks for a one-off review, e.g. a risk the client has formally
    accepted. An expired or incomplete exception grants nothing."""
    issues = []
    now = datetime.now(timezone.utc)
    for f in findings:
        f.setdefault("status", "open")
        for ex in exceptions or []:
            m = ex.get("match") or {}
            hit = (m.get("finding_id") and m["finding_id"] == f["finding_id"]) or \
                  (m.get("rule_id") == f["rule_id"] and (not m.get("scope_id") or m["scope_id"] == f["scope_id"]))
            if not hit:
                continue
            if not ex.get("reason") or not ex.get("expires_at"):
                issues.append({"finding_id": f["finding_id"], "issue": "exception lacks a reason or an expiry"})
                break
            exp = datetime.fromisoformat(str(ex["expires_at"]).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < now:
                issues.append({"finding_id": f["finding_id"], "issue": f"exception expired on {ex['expires_at']}"})
                f["exception_expired"] = True
                break
            f["status"] = "accepted"
            f["exception"] = {"reason": ex["reason"], "approved_by": ex.get("approved_by"),
                              "expires_at": ex["expires_at"]}
            break
    return issues


def score_scope(results: list[dict], open_findings: list[dict], policy: dict, catalog_by_id: dict) -> dict:
    W = policy["severity"]["weights"]
    ladder = policy["severity"]["ladder"]
    mul = policy["scoring"].get("category_multipliers") or {}
    bands = policy["scoring"]["bands"]
    caps = policy["scoring"].get("caps") or {"enabled": False}

    # Index by scope AND rule: matching on rule alone lets one workflow's finding mark the same
    # control as failing in every other workflow (a bug found when testing the workflow version).
    worst: dict[tuple, dict] = {}
    for f in open_findings:
        k = (str(f["scope_id"]), f["rule_id"])
        if k not in worst or ladder.index(f["severity"]) > ladder.index(worst[k]["severity"]):
            worst[k] = f
    num = den = 0.0
    sl = {"pass": 0, "fail": 0, "not_assessed": 0}
    for r in results:
        c = catalog_by_id.get(r["rule_id"])
        # not_applicable is neither a pass nor a gap: a SQL control on a workflow with no
        # database node simply has nothing to check, and must not inflate "not assessed".
        if not c or c.get("warning_only") or r["status"] == "not_applicable":
            continue
        if r["status"] == "not_assessed":
            sl["not_assessed"] += 1
            continue
        hit = worst.get((str(r["scope_id"]), r["rule_id"]))
        failing = r["status"] == "fail" and hit is not None
        w = W[hit["severity"] if failing else c["severity"]] * mul.get(c["category"], 1)
        den += w
        if failing:
            sl["fail"] += 1
        else:
            num += w
            sl["pass"] += 1
    score = round(100 * num / den, 1) if den else None
    band = next((b for b in bands if score is not None and score >= b["min"]), None)
    cap_reason = None
    if score is not None and caps.get("enabled"):
        for sev, cap_id in (caps.get("by_open_severity") or {}).items():
            n = sum(1 for f in open_findings if f["severity"] == sev)
            cap = next((b for b in bands if b["id"] == cap_id), None)
            if n and cap and band and band["min"] > cap["min"]:
                band, cap_reason = cap, f"{n} open {sev} finding{'s' if n > 1 else ''}"
    return {"score": score, "band": band["id"] if band else None,
            "band_label": band["label"] if band else "Not scored", "cap_reason": cap_reason, **sl}


def score(platform_results: list, workflow_results: list, findings: list, graphs: list,
          catalog: dict, policy: dict) -> dict:
    by_id = {c["rule_id"]: c for c in catalog["controls"]}
    scoring = [f for f in findings if f.get("status", "open") == "open"
               and not f.get("warning_only") and not f.get("informational")]
    plat_open = [f for f in scoring if f["scope_type"] == "platform"]
    wf_open = [f for f in scoring if f["scope_type"] == "workflow"]

    platform = score_scope(platform_results, plat_open, policy, by_id)
    workflows = score_scope(workflow_results, wf_open, policy, by_id)

    comp = policy["scoring"].get("global_score_composition") or {"platform": 0.5, "workflows": 0.5}
    if platform["score"] is not None and workflows["score"] is not None:
        g = round(platform["score"] * comp["platform"] + workflows["score"] * comp["workflows"], 1)
    else:
        g = platform["score"] if platform["score"] is not None else workflows["score"]
    bands = policy["scoring"]["bands"]
    band = next((b for b in bands if g is not None and g >= b["min"]), None)
    cap_reason = None
    caps = policy["scoring"].get("caps") or {}
    if g is not None and caps.get("enabled") and caps.get("global_inherits_from_child_scopes", True):
        for sev, cap_id in (caps.get("by_open_severity") or {}).items():
            n = sum(1 for f in scoring if f["severity"] == sev)
            cap = next((b for b in bands if b["id"] == cap_id), None)
            if n and cap and band and band["min"] > cap["min"]:
                band, cap_reason = cap, f"{n} open {sev} finding{'s' if n > 1 else ''} on the instance"
    glob = {"score": g, "band": band["id"] if band else None, "band_label": band["label"] if band else "Not scored",
            "cap_reason": cap_reason, "composition": comp,
            "pass": platform["pass"] + workflows["pass"], "fail": platform["fail"] + workflows["fail"],
            "not_assessed": platform["not_assessed"] + workflows["not_assessed"]}

    per_wf = []
    for g_ in graphs:
        res = [r for r in workflow_results if r["scope_id"] == g_["id"]]
        op = [f for f in wf_open if f["scope_id"] == g_["id"]]
        s = score_scope(res, op, policy, by_id)
        allf = [f for f in findings if f["scope_id"] == g_["id"]]
        per_wf.append({
            "workflow_id": g_["id"], "workflow_name": g_["name"], "active": g_.get("active"),
            "project_name": g_.get("project_name"), "node_count": g_["node_count"],
            "untrusted_trigger_types": g_["untrusted_trigger_types"],
            "reaches_dangerous_node": g_["reaches_dangerous_node"], "exec_stats": g_.get("exec_stats"),
            **s,
            "findings": {"total": len(allf), "open": len([f for f in allf if f.get("status", "open") == "open"]),
                         "by_severity": {sv: sum(1 for f in op if f["severity"] == sv) for sv in SEV_ORDER if
                                         any(f["severity"] == sv for f in op)}},
        })
    per_wf.sort(key=lambda w: (w["score"] if w["score"] is not None else 101, w["workflow_name"] or ""))

    by_cat: dict[str, dict] = {}
    for f in scoring:
        d = by_cat.setdefault(f["category"], {"category": f["category"], "scope": f["scope_type"], "count": 0})
        d["count"] += 1
    top = sorted(scoring, key=lambda f: (SEV_ORDER.index(f["severity"]), f["scope_name"] or ""))[:5]
    return {
        "scores": {"global": glob, "platform": platform, "workflows": workflows},
        "per_workflow": per_wf,
        "by_category": sorted(by_cat.values(), key=lambda d: -d["count"]),
        "stats": {
            "open_total": len(scoring),
            "open_by_severity": {sv: sum(1 for f in scoring if f["severity"] == sv) for sv in SEV_ORDER},
            "warning_only": sum(1 for f in findings if f.get("warning_only")),
            "informational": sum(1 for f in findings if f.get("informational")),
            "accepted": sum(1 for f in findings if f.get("status") == "accepted"),
            "workflows_with_untrusted_trigger": sum(1 for w in per_wf if w["untrusted_trigger_types"]),
            "worst_workflow": ({"name": per_wf[0]["workflow_name"], "score": per_wf[0]["score"]}
                               if per_wf and per_wf[0]["score"] is not None else None),
            "top_findings": [{"rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"],
                              "scope": f["scope_name"]} for f in top],
        },
    }
