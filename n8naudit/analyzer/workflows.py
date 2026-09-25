"""Workflow controls — a port of SEC-05 (graph, taint, deterministic rules, LLM queue).

Taint is what separates signal from noise: a Code node behind a schedule trigger is an
inventory note, the same node reachable from an unauthenticated webhook is Critical.

Two changes from the workflow version, both found while testing it against a deliberately
vulnerable fixture:
  * a secret inside a Code node raised both WF-CODE-004 and WF-CFG-001 — the same secret
    reported twice. The generic parameter scan now skips the code body.
  * sticky notes never reached the AI review, so a prompt-injection note went unseen. They
    are now queued under the secret-detection family, which also offers WF-CFG-008.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .patterns import credential_documentation, expr_on_input, scan_secret, walk, SECRET_PATTERNS

UNTRUSTED_TRIGGERS = {
    "n8n-nodes-base.webhook", "n8n-nodes-base.formTrigger", "n8n-nodes-base.emailReadImap",
    "@n8n/n8n-nodes-langchain.chatTrigger", "@n8n/n8n-nodes-langchain.mcpTrigger",
}
DANGEROUS_NODES = {
    "n8n-nodes-base.code", "n8n-nodes-base.function", "n8n-nodes-base.functionItem",
    "n8n-nodes-base.executeCommand", "n8n-nodes-base.ssh", "n8n-nodes-base.readWriteFile",
    "n8n-nodes-base.ftp", "n8n-nodes-base.postgres", "n8n-nodes-base.mySql", "n8n-nodes-base.microsoftSql",
}
DB_NODES = {"n8n-nodes-base.postgres", "n8n-nodes-base.mySql", "n8n-nodes-base.microsoftSql",
            "n8n-nodes-base.snowflake", "n8n-nodes-base.questDb", "n8n-nodes-base.crateDb",
            "n8n-nodes-base.timescaleDb", "n8n-nodes-base.mongoDb"}
FS_NODES = {"n8n-nodes-base.readWriteFile", "n8n-nodes-base.localFileTrigger", "n8n-nodes-base.ftp",
            "n8n-nodes-base.s3", "n8n-nodes-base.awsS3"}
CMD_NODES = {"n8n-nodes-base.executeCommand", "n8n-nodes-base.ssh"}
CODE_NODES = {"n8n-nodes-base.code", "n8n-nodes-base.function", "n8n-nodes-base.functionItem"}
AGENT_NODES = {"@n8n/n8n-nodes-langchain.agent", "@n8n/n8n-nodes-langchain.chainLlm"}
BENIGN = {
    "n8n-nodes-base.set", "n8n-nodes-base.if", "n8n-nodes-base.switch", "n8n-nodes-base.merge",
    "n8n-nodes-base.noOp", "n8n-nodes-base.stickyNote", "n8n-nodes-base.dateTime",
    "n8n-nodes-base.splitInBatches", "n8n-nodes-base.filter", "n8n-nodes-base.sort", "n8n-nodes-base.limit",
    "n8n-nodes-base.aggregate", "n8n-nodes-base.itemLists", "n8n-nodes-base.removeDuplicates",
    "n8n-nodes-base.splitOut", "n8n-nodes-base.summarize", "n8n-nodes-base.renameKeys",
    "n8n-nodes-base.manualTrigger", "n8n-nodes-base.scheduleTrigger", "n8n-nodes-base.stopAndError",
    "n8n-nodes-base.wait", "n8n-nodes-base.executeWorkflowTrigger",
}
CODE_BODY_KEYS = {"jsCode", "pythonCode", "functionCode"}
FAMILY_PROMPT = {"code": "code_review", "db": "sql_review", "cmd": "command_review", "fs": "filesystem_review",
                 "http": "http_review", "agent": "agent_review", "sticky": "secret_detection"}


def _is_trigger(t: str) -> bool:
    return bool(re.search(r"trigger$", t or "", re.I)) or t == "n8n-nodes-base.webhook"


def _family(t: str) -> str:
    if t in CODE_NODES: return "code"
    if t in DB_NODES: return "db"
    if t in CMD_NODES: return "cmd"
    if t in FS_NODES: return "fs"
    if t == "n8n-nodes-base.httpRequest": return "http"
    if t in AGENT_NODES: return "agent"
    if t == "n8n-nodes-base.stickyNote": return "sticky"
    return "other"


# --------------------------------------------------------------------------- graph
def build_graphs(workflows: list[dict]) -> list[dict]:
    out = []
    for w in workflows:
        nodes = w.get("nodes") or []
        by_name = {n.get("name"): n for n in nodes}
        fwd: dict[str, list] = {}
        tools: dict[str, list] = {}
        # n8n keys connections by node NAME and splits them by type. 'main' is data flow;
        # 'ai_tool' attaches a tool to an agent and runs tool -> agent.
        for src, by_type in (w.get("connections") or {}).items():
            for ctype, outputs in (by_type or {}).items():
                for arr in outputs or []:
                    for c in arr or []:
                        if ctype == "main":
                            fwd.setdefault(src, []).append(c["node"])
                        elif ctype == "ai_tool":
                            tools.setdefault(c["node"], []).append(src)

        caller_open = (w.get("settings") or {}).get("callerPolicy") != "workflowsFromAList"
        untrusted = [n for n in nodes if n.get("type") in UNTRUSTED_TRIGGERS or
                     (n.get("type") == "n8n-nodes-base.executeWorkflowTrigger" and caller_open)]

        tainted, depth, origin = set(), {}, {}
        stack = [(n["name"], 0) for n in untrusted]
        for n in untrusted:
            origin[n["name"]] = [n["type"]]
        while stack:
            name, d = stack.pop()
            if name in tainted:
                continue
            tainted.add(name)
            depth[name] = d
            for nxt in fwd.get(name, []):
                origin[nxt] = sorted(set(origin.get(nxt, [])) | set(origin.get(name, [])))
                if nxt not in tainted:
                    stack.append((nxt, d + 1))
        for agent, tnames in tools.items():
            if agent in tainted:
                for tn in tnames:
                    tainted.add(tn)
                    origin[tn] = sorted(set(origin.get(tn, [])) | set(origin.get(agent, [])))
                    depth[tn] = depth.get(agent, 0) + 1

        reaches = any(n.get("name") in tainted and n.get("type") in DANGEROUS_NODES for n in nodes)
        enriched = [{
            "id": n.get("id"), "name": n.get("name"), "type": n.get("type") or "",
            "disabled": n.get("disabled") is True, "parameters": n.get("parameters") or {},
            "credentials": n.get("credentials") or {}, "tainted": n.get("name") in tainted,
            "taint_origin": origin.get(n.get("name"), []), "taint_depth": depth.get(n.get("name")),
            "is_trigger": _is_trigger(n.get("type")), "is_benign": n.get("type") in BENIGN,
            "is_first_party": bool(re.match(r"^(n8n-nodes-base\.|@n8n/)", n.get("type") or "")),
            "family": _family(n.get("type") or ""),
            "agent_tools": [{"name": t, "type": (by_name.get(t) or {}).get("type")} for t in tools.get(n.get("name"), [])],
        } for n in nodes]
        out.append({**{k: w.get(k) for k in ("id", "name", "active", "project_name", "project_type",
                                              "owner_user_id", "exec_stats")},
                    "settings": w.get("settings") or {}, "pin_data": w.get("pin_data") or {},
                    "caller_policy_open": caller_open, "nodes": enriched, "node_count": len(enriched),
                    "tainted_count": sum(1 for n in enriched if n["tainted"]),
                    "untrusted_trigger_types": [n["type"] for n in untrusted],
                    "reaches_dangerous_node": reaches})
    return out


# --------------------------------------------------------------------------- rules
def evaluate(graphs: list[dict], catalog: dict, policy: dict, platform_facts: dict, coverage: dict) -> tuple[list, list]:
    controls = {c["rule_id"]: c for c in catalog["controls"] if c["scope"] == "workflow"}
    th = policy["thresholds"]
    T = lambda n: th[n]["value"]  # noqa: E731
    raw, queue = [], []

    def raise_(w, n, rid, ev, confidence="high"):
        if rid not in controls:
            raise KeyError(f"workflow rule raised unknown rule_id {rid}")
        raw.append({"rule_id": rid, "workflow": w, "node": n, "evidence": ev, "confidence": confidence,
                    "detection": controls[rid]["detection"]})

    for w in graphs:
        st = w.get("exec_stats") or {}
        if any(n["type"] == "n8n-nodes-base.executeWorkflowTrigger" for n in w["nodes"]) and w["caller_policy_open"]:
            raise_(w, None, "WF-EXP-007", {"caller_policy": w["settings"].get("callerPolicy") or "(unset)"})
        if (st.get("total_window") or 0) >= T("workflow_health_min_runs") and \
                (st.get("error_rate_pct") or 0) > T("workflow_error_rate_pct"):
            raise_(w, None, "WF-HEALTH-001", {"error_rate_pct": st.get("error_rate_pct"), "total": st.get("total_window"),
                                              "errors": st.get("error_window"), "window_days": st.get("window_days"),
                                              "threshold_pct": T("workflow_error_rate_pct")})
        if w.get("active") and coverage.get("exec_stats") != "none":
            last = st.get("last_run_at")
            days = None
            if last:
                days = (datetime.now(timezone.utc) - datetime.fromisoformat(str(last).replace("Z", "+00:00"))).days
            if days is None or days > T("workflow_abandonment_days"):
                raise_(w, None, "WF-HEALTH-002", {"last_run_at": last, "days_since_last_run": days,
                                                  "threshold_days": T("workflow_abandonment_days")})
        if w.get("active") and not w["settings"].get("errorWorkflow"):
            raise_(w, None, "WF-CFG-005", {"error_workflow": None})
        for path, v, key in walk(w["pin_data"]):
            hit = scan_secret(v, key)
            if hit:
                raise_(w, None, "WF-CFG-003", {"path": path, "match": hit})

        for n in w["nodes"]:
            p = n["parameters"]
            ctx = {"tainted": n["tainted"], "taint_origin": n["taint_origin"],
                   "reaches_dangerous_node": w["reaches_dangerous_node"]}
            t = n["type"]

            if t == "n8n-nodes-base.webhook":
                auth = p.get("authentication") or "none"
                if auth == "none":
                    raise_(w, n, "WF-EXP-001", {**ctx, "authentication": "none", "path": p.get("path"),
                                                "http_method": p.get("httpMethod") or "GET"})
                elif auth in ("basicAuth", "headerAuth") and (platform_facts.get("allow_insecure") is True
                                                              or platform_facts.get("protocol") == "http"):
                    raise_(w, n, "WF-EXP-002", {"authentication": auth, **platform_facts})
                if (p.get("options") or {}).get("allowedOrigins") == "*":
                    raise_(w, n, "WF-EXP-003", {"allowed_origins": "*"})
            if t == "n8n-nodes-base.formTrigger" and (p.get("authentication") or "none") == "none":
                raise_(w, n, "WF-EXP-004", {**ctx, "authentication": "none"})
            if t == "@n8n/n8n-nodes-langchain.chatTrigger" and p.get("public") is True \
                    and (p.get("authentication") or "none") == "none":
                raise_(w, n, "WF-EXP-005", {**ctx, "public": True, "authentication": "none"})
            if t == "@n8n/n8n-nodes-langchain.mcpTrigger" and (p.get("authentication") or "none") == "none":
                raise_(w, n, "WF-EXP-006", {**ctx, "authentication": "none"})

            fam = n["family"]
            if fam == "code" and not n["disabled"]:
                raise_(w, n, "WF-NODE-001", {**ctx, "language": p.get("language") or "javaScript"})
            if fam == "cmd" and not n["disabled"]:
                raise_(w, n, "WF-NODE-002", {**ctx})
            if fam == "fs" and not n["disabled"]:
                raise_(w, n, "WF-NODE-003", {**ctx})
            if not n["is_first_party"]:
                raise_(w, n, "WF-NODE-004", {"package": t.split(".")[0]})
            if n["disabled"] and fam in ("code", "cmd", "fs"):
                raise_(w, n, "WF-NODE-005", {"family": fam, "has_credentials": bool(n["credentials"])})

            if fam == "code":
                code = str(p.get("jsCode") or p.get("pythonCode") or p.get("functionCode") or "")
                for rx, kind in SECRET_PATTERNS:
                    if rx.search(code):
                        raise_(w, n, "WF-CODE-004", {"match": kind})
                        break
                if re.search(r"process\.env|os\.environ|import\s+os\b", code):
                    raise_(w, n, "WF-CODE-005", {**ctx, "detail": "code references the process environment"})
                if re.search(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", code):
                    raise_(w, n, "WF-CODE-006", {"detail": "TLS verification disabled in code"})

            if fam == "db":
                op, q = p.get("operation") or "", str(p.get("query") or "")
                if op == "executeQuery" and q:
                    if expr_on_input(q):
                        raise_(w, n, "WF-SQL-001", {**ctx, "operation": op, "detail":
                               "workflow input is interpolated into the statement rather than passed as a query parameter"})
                    simple = re.match(r"^\s*(insert\s+into|update|delete\s+from|select\s[\s\S]*?\sfrom)\s+[`\"\[]?\w+[`\"\]]?[\s\S]*$",
                                      q, re.I) and not re.search(r"\bjoin\b|\bunion\b|\bwith\b|;\s*\S", q, re.I)
                    if simple:
                        raise_(w, n, "WF-SQL-003", {"operation": op, "statement_shape": q.strip().split()[0].upper()})

            if fam == "fs":
                sysrx = re.compile(r"(^|[\"'\s=])(/etc/|/root/|/proc/|/var/run/|/usr/|~/\.n8n|/home/node/\.n8n)")
                for path, v, _ in walk(p):
                    if sysrx.search(v):
                        raise_(w, n, "WF-FS-001", {"path": path, "value_hint": v[:120]})

            if fam == "http":
                if (p.get("options") or {}).get("allowUnauthorizedCerts") is True:
                    raise_(w, n, "WF-HTTP-001", {"ignore_ssl_issues": True})
                url = str(p.get("url") or "")
                if re.match(r"^=?http://", url, re.I) and not re.match(r"^=?http://(localhost|127\.|\[::1\])", url, re.I):
                    raise_(w, n, "WF-HTTP-002", {"url": url[:200]})
                for bag in ("headerParameters", "queryParameters", "bodyParameters"):
                    for prm in ((p.get(bag) or {}).get("parameters") or []):
                        hit = scan_secret(prm.get("value"), prm.get("name"))
                        if hit:
                            raise_(w, n, "WF-HTTP-004", {"location": bag, "parameter": prm.get("name"), "match": hit})

            if fam == "agent":
                bad = [x for x in n["agent_tools"] if re.search(r"toolCode|toolWorkflow|executeCommand|ssh|readWriteFile",
                                                                 x.get("type") or "", re.I)]
                if bad and n["tainted"]:
                    raise_(w, n, "WF-AGENT-001", {**ctx, "tools": bad, "trigger_types": w["untrusted_trigger_types"]})
                opn = [x for x in n["agent_tools"] if re.search(r"toolHttpRequest|toolPostgres|toolMySql", x.get("type") or "", re.I)]
                if opn:
                    raise_(w, n, "WF-AGENT-002", {**ctx, "tools": opn})

            if fam != "sticky":
                for path, v, key in walk(p):
                    if re.search(r"\$env\b", v):
                        raise_(w, n, "WF-CFG-004", {"parameter_path": path, "expression": v[:160]})
                    if fam == "code" and path.split(".")[0] in CODE_BODY_KEYS:
                        continue   # the code body is covered by WF-CODE-004; don't report the secret twice
                    hit = scan_secret(v, key)
                    if hit and not (fam == "http" and "Parameters" in path):
                        raise_(w, n, "WF-CFG-001", {"parameter_path": path, "match": hit})
            else:
                content = str(p.get("content") or "")
                hit = scan_secret(content, "sticky")
                if hit or credential_documentation(content):
                    raise_(w, n, "WF-CFG-002", {"match": hit or "credential_documentation"})

            # ------------- queue for the AI review
            prompt = FAMILY_PROMPT.get(fam)
            if prompt is None and not n["is_benign"] and not n["is_trigger"]:
                prompt = "generic_config_review"
            if prompt and not n["disabled"]:
                allowed = [c for c in controls.values() if c.get("llm_prompt_family") in (prompt, "*")]
                if allowed:
                    queue.append({
                        "workflow_id": w["id"], "workflow_name": w["name"], "node_id": n["id"],
                        "node_name": n["name"], "node_type": t, "prompt_family": prompt,
                        "allowed_rule_ids": [c["rule_id"] for c in allowed],
                        "tainted": n["tainted"], "taint_origin": n["taint_origin"], "taint_depth": n["taint_depth"],
                        "upstream_trigger_types": w["untrusted_trigger_types"],
                        "reaches_dangerous_node": w["reaches_dangerous_node"],
                        "parameters": p, "agent_tools": n["agent_tools"],
                    })
    return raw, queue


def effective_severity(control: dict, ev: dict, ladder: list, platform_facts: dict) -> str:
    i = ladder.index(control["severity"])
    for k, v in (control.get("severity_modifiers") or {}).items():
        on = (ev.get("tainted") is True if k == "tainted" else
              ev.get("reaches_dangerous_node") is True if k == "reaches_dangerous_node" else
              platform_facts.get("ssrf_protection_enabled") is True if k == "ssrf_protection_enabled" else False)
        if on:
            i += int(v)
    return ladder[max(0, min(len(ladder) - 1, i))]


def to_findings(raw: list, catalog: dict, policy: dict, platform_facts: dict, users: dict, instance_id: str) -> list:
    by_id = {c["rule_id"]: c for c in catalog["controls"]}
    ladder = policy["severity"]["ladder"]
    seen, out = set(), []
    for r in raw:
        c, w, n = by_id[r["rule_id"]], r["workflow"], r["node"]
        fid = "|".join([instance_id, "workflow", str(w["id"]), str(n["id"]) if n else "", r["rule_id"]])
        if fid in seen:          # one finding per control per node, however many paths matched
            continue
        seen.add(fid)
        sev = effective_severity(c, r["evidence"], ladder, platform_facts)
        owner = users.get(w.get("owner_user_id")) or {}
        out.append({
            "finding_id": fid, "rule_id": r["rule_id"], "title": c["title"], "category": c["category"],
            "severity_base": c["severity"], "severity": sev, "severity_escalated": sev != c["severity"],
            "warning_only": bool(c.get("warning_only")), "scope_type": "workflow", "scope_id": w["id"],
            "scope_name": w["name"], "node_id": n["id"] if n else "", "node_name": n["name"] if n else None,
            "node_type": n["type"] if n else None, "detection": c["detection"], "confidence": r["confidence"],
            "tainted": r["evidence"].get("tainted"), "evidence": r["evidence"], "impact": c["impact"],
            "remediation": c["remediation"], "doc_url": c["doc_url"], "owasp": c.get("owasp"),
            "owner_email": owner.get("email"), "project_name": w.get("project_name"),
        })
    return out


def control_results(graphs: list, findings: list, catalog: dict, ai_enabled: bool, ai_failed_nodes: dict) -> list:
    """Per-workflow control results. An AI-only control resolves to not_assessed when the
    AI review is off, or failed for any node of that workflow — never to pass."""
    controls = [c for c in catalog["controls"] if c["scope"] == "workflow"]
    hits: dict[str, set] = {}
    for f in findings:
        if not f.get("informational"):
            hits.setdefault(f["scope_id"], set()).add(f["rule_id"])
    out = []
    for w in graphs:
        wh = hits.get(w["id"], set())
        for c in controls:
            if c.get("node_types") and not any(n["type"] in c["node_types"] for n in w["nodes"]):
                status, reason = "not_applicable", "no node of an applicable type in this workflow"
            elif c["rule_id"] in wh:
                status, reason = "fail", None
            elif c["detection"] == "llm" and not ai_enabled:
                status, reason = "not_assessed", "AI review disabled for this run"
            elif c["detection"] == "llm" and w["id"] in ai_failed_nodes:
                status, reason = "not_assessed", "AI review did not complete for every node in this workflow"
            else:
                status, reason = "pass", None
            out.append({"rule_id": c["rule_id"], "category": c["category"], "severity": c["severity"],
                        "warning_only": bool(c.get("warning_only")), "status": status,
                        "evidence": {"reason": reason} if reason else {},
                        "scope_type": "workflow", "scope_id": w["id"]})
    return out
