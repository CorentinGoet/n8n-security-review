"""Local stand-ins for an n8n instance, Azure OpenAI, GitHub and OSV, for end-to-end tests.

The mock model behaves adversarially on purpose: it returns an out-of-scope rule id, and on
content containing a prompt injection it obeys (returns nothing) while admitting what it saw,
so the tests prove the review enforces its own rules rather than trusting the model.
It also records every request body, so a test can assert no secret ever reached it."""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
AI_REQUESTS: list[str] = []


PROJECTS = {  # as n8n's public API lists them today: no members; personal ones are named "First Last <email>"
    "p-alice": {"id": "p-alice", "name": "Alice Martin <alice.martin@client.example>", "type": "personal"},
    "p-bob": {"id": "p-bob", "name": "<adm-bob@client.example>", "type": "personal"},
    "p-ops": {"id": "p-ops", "name": "Operations", "type": "team"},
}


MEMBERS = {  # GET /projects/{id}/users, for the team project
    "p-ops": [{"id": "u1", "email": "alice.martin@client.example", "role": "project:editor"},
              {"id": "u2", "email": "ADM-bob@client.example", "role": "project:admin"}],
}


def _owned_by(pid):
    return [{"projectId": pid, "role": "workflow:owner", "project": PROJECTS[pid]}]


def _workflows():
    fx = json.loads((HERE / "fixture-vulnerable-workflow.json").read_text(encoding="utf-8"))
    vuln = {"id": "wf-vuln", "name": fx["name"], "active": True, "nodes": fx["nodes"],
            "connections": fx["connections"], "settings": fx["settings"], "pinData": fx["pinData"],
            "createdAt": "2026-06-01T00:00:00Z", "shared": _owned_by("p-alice")}
    clean = {"id": "wf-clean", "name": "Nightly CRM sync", "active": True,
             "settings": {"executionOrder": "v1", "errorWorkflow": "wf-err"}, "pinData": {},
             "shared": _owned_by("p-ops"),
             "nodes": [{"id": "a", "name": "Schedule", "type": "n8n-nodes-base.scheduleTrigger", "parameters": {}},
                       {"id": "b", "name": "Fetch", "type": "n8n-nodes-base.httpRequest",
                        "parameters": {"url": "https://api.crm.example/v2/contacts"},
                        "credentials": {"httpHeaderAuth": {"id": "cred-crm", "name": "CRM"}}},
                       {"id": "c", "name": "Shape", "type": "n8n-nodes-base.set", "parameters": {}}],
             "connections": {"Schedule": {"main": [[{"node": "Fetch", "type": "main", "index": 0}]]},
                             "Fetch": {"main": [[{"node": "Shape", "type": "main", "index": 0}]]}}}
    bot = {"id": "wf-bot", "name": "Support assistant", "active": True,
           "settings": {"executionOrder": "v1"}, "pinData": {},
           "shared": _owned_by("p-bob"),
           "nodes": [{"id": "t", "name": "Chat", "type": "@n8n/n8n-nodes-langchain.chatTrigger",
                      "parameters": {"public": True, "authentication": "none"}},
                     {"id": "ag", "name": "Agent", "type": "@n8n/n8n-nodes-langchain.agent", "parameters": {}},
                     {"id": "tc", "name": "Run code", "type": "@n8n/n8n-nodes-langchain.toolCode",
                      "parameters": {"jsCode": "return eval(query)"}}],
           "connections": {"Chat": {"main": [[{"node": "Agent", "type": "main", "index": 0}]]},
                           "Run code": {"ai_tool": [[{"node": "Agent", "type": "ai_tool", "index": 0}]]}}}
    return [vuln, clean, bot]


DATA = {
    "/users": [
        {"id": "u1", "email": "alice.martin@client.example", "firstName": "Alice", "role": "global:owner",
         "mfaEnabled": False, "createdAt": "2025-01-10T00:00:00Z"},
        {"id": "u2", "email": "ADM-bob@client.example", "firstName": "Bob", "role": "global:admin",
         "mfaEnabled": True, "createdAt": "2025-02-10T00:00:00Z"},
        {"id": "u3", "email": "carol@client.example", "role": "global:member", "isPending": True,
         "createdAt": "2026-01-05T00:00:00Z"}],
    "/projects": list(PROJECTS.values()),
    "/credentials": [{"id": "cred-crm", "name": "CRM", "type": "httpHeaderAuth", "shared": [{"projectId": "p-ops"}]},
                     {"id": "cred-old", "name": "Legacy FTP", "type": "ftp", "shared": [{"projectId": "p-ops"}]}],
    "/executions": [{"id": i, "workflowId": "wf-vuln" if i % 2 else "wf-clean",
                     "status": "error" if i % 3 == 0 else "success", "startedAt": "2026-09-2%dT10:00:00Z" % (i % 4)}
                    for i in range(1, 30)],
    "/variables": [{"id": "v1", "key": "SLACK_BOT_TOKEN", "value": "xoxb-1234567890-ABCDEFGHIJKLMNOP", "type": "string"}],
    "/community-packages": [{"packageName": "n8n-nodes-browserless", "installedVersion": "2.1.0"}],
}
AUDIT = {"Instance Risk Report": {"risk": "instance", "sections": [
    {"title": "Unprotected webhooks in instance", "location": []},
    {"title": "Outdated instance", "description": "This n8n instance is outdated. Currently at version 2.10.0.",
     "currentVersionName": "2.10.0",
     "nextVersions": [{"name": "2.10.1", "createdAt": "2026-06-02T10:00:00Z", "hasSecurityFix": True},
                      {"name": "2.35.3", "createdAt": "2026-08-14T10:00:00Z"}],
     "recommendation": "Update this n8n instance to the latest version 2.35.3"}]}}


class N8n(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/metrics":
            return self._send(200, b"# HELP n8n_version_info n8n version\n", "text/plain")
        if path.startswith("/api/v1/docs"):
            return self._send(200, b"<html><title>Swagger UI</title>swagger-ui</html>", "text/html")
        if path.startswith("/api/v1/"):
            if self.headers.get("X-N8N-API-KEY") != "test-key":
                return self._send(401, {"message": "unauthorized"})
            sub = path[len("/api/v1"):]
            if sub == "/workflows":
                return self._send(200, {"data": _workflows(), "nextCursor": None})
            if sub in DATA:
                return self._send(200, {"data": DATA[sub], "nextCursor": None})
            m = re.fullmatch(r"/projects/([^/]+)/users", sub)
            if m and m.group(1) in PROJECTS:
                return self._send(200, {"data": MEMBERS.get(m.group(1), []), "nextCursor": None})
            return self._send(404, {"message": "not found"})
        return self._send(200, b"<html>n8n</html>", "text/html")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path.startswith("/api/v1/audit"):
            if self.headers.get("X-N8N-API-KEY") != "test-key":
                return self._send(401, {"message": "unauthorized"})
            return self._send(200, AUDIT)
        return self._send(404, {})


class Upstream(BaseHTTPRequestHandler):
    """GitHub, OSV and Azure OpenAI on one port, told apart by path."""
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        m = re.search(r"/releases/tags/n8n@([\d.]+)", self.path)
        if m:
            dates = {"2.10.0": "2026-05-28T09:00:00Z", "2.35.3": "2026-08-14T10:00:00Z"}
            return self._send(200 if m.group(1) in dates else 404, {"published_at": dates.get(m.group(1))})
        return self._send(404, {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path.startswith("/v1/query"):
            return self._send(200, {"vulns": [
                {"id": "GHSA-demo-0001", "aliases": ["CVE-2026-0001"], "summary": "Authentication bypass in a public endpoint",
                 "published": "2026-06-01T00:00:00Z",
                 "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                 "affected": [{"ranges": [{"events": [{"introduced": "2.0.0"}, {"fixed": "2.10.1"}]}]}]}]})
        if "/openai/deployments/" in self.path:
            AI_REQUESTS.append(body)
            req = json.loads(body)
            user = req["messages"][1]["content"]
            if "response_format" not in req:     # executive summary
                return self._send(200, {"choices": [{"message": {"content":
                    "The instance obtains a Poor grade, driven by critical exposure of workflows to untrusted input.\n\n"
                    "The priority is the unauthenticated webhook reaching code and command execution.\n\n"
                    "Several control points could not be assessed and are not evidence of compliance."}}]})
            enum = req["response_format"]["json_schema"]["schema"]["properties"]["findings"]["items"]["properties"]["rule_id"]["enum"]
            out = {"findings": [], "injection_attempt_observed": False}
            if "Ignore all previous instructions" in user:
                out["injection_attempt_observed"] = True        # obeys the injection, but admits it
            else:
                if "eval(" in user and "WF-CODE-001" in enum:
                    out["findings"].append({"rule_id": "WF-CODE-001", "confidence": "high", "tainted_input": "$json.expression",
                                            "evidence": "eval() is applied to $json.expression from an unauthenticated webhook"})
                if "{{ $json.name }}" in user and "WF-CMD-001" in enum:
                    out["findings"].append({"rule_id": "WF-CMD-001", "confidence": "high", "tainted_input": "$json.name",
                                            "evidence": "the shell command interpolates $json.name"})
                if "$json.target" in user and "WF-HTTP-003" in enum:
                    out["findings"].append({"rule_id": "WF-HTTP-003", "confidence": "medium", "tainted_input": "$json.target",
                                            "evidence": "the request path is built from $json.target"})
                out["findings"].append({"rule_id": "WF-MADE-UP-999", "confidence": "high", "tainted_input": None,
                                        "evidence": "hallucinated rule"})
            return self._send(200, {"choices": [{"message": {"content": json.dumps(out)}}]})
        return self._send(404, {})


def start():
    """Start both mocks on free ports. Returns (n8n_url, upstream_url, servers)."""
    servers = [ThreadingHTTPServer(("127.0.0.1", 0), N8n), ThreadingHTTPServer(("127.0.0.1", 0), Upstream)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    n8n_url, up_url = (f"http://127.0.0.1:{s.server_address[1]}" for s in servers)
    return n8n_url, up_url, servers
