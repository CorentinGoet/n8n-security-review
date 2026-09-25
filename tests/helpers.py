"""Small builders so each test states only the input that matters to it."""
from __future__ import annotations

from n8naudit.collectors import azure

SECRET_REF = object()


def workflow(nodes, edges=(), tools=(), **kw) -> dict:
    """nodes: (name, type[, parameters[, extra node fields]]). edges: (src, dst) main connections.
    tools: (tool, agent) ai_tool connections."""
    conns: dict = {}
    for a, b in edges:
        conns.setdefault(a, {}).setdefault("main", [[]])[0].append({"node": b, "type": "main", "index": 0})
    for t, agent in tools:
        conns.setdefault(t, {}).setdefault("ai_tool", [[]])[0].append({"node": agent, "type": "ai_tool", "index": 0})
    return {"id": "w1", "name": "W", "active": True, "settings": {"errorWorkflow": "err"}, "pin_data": {},
            "exec_stats": None, "connections": conns,
            "nodes": [{"id": n[0], "name": n[0], "type": n[1], "parameters": n[2] if len(n) > 2 else {},
                       **(n[3] if len(n) > 3 else {})} for n in nodes],
            **kw}


def env_platform(**variables) -> dict:
    """A platform envelope from NAME=value pairs; pass SECRET_REF for a secret reference."""
    env = {k: ({"value": None, "secret_ref": "ref", "via_secret_ref": True} if v is SECRET_REF
               else {"value": v, "secret_ref": None, "via_secret_ref": False}) for k, v in variables.items()}
    return azure._plain(env, "test", [], {"status": "unknown"})


def n8n_inventory(users=None, workflows=None, credentials=None, variables=None, **coverage) -> dict:
    return {"meta": {"edition": "unknown"}, "users": users or [], "workflows": workflows or [],
            "credentials": credentials or [], "variables": variables or [], "community_packages": [],
            "coverage": {"users": "full", "workflows": "full", "credentials": "full", "variables": "full",
                         "exec_stats": "full", **coverage}}


class FakeResponse:
    def __init__(self, status=200, body=None, text="", headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}
        self.text = text or ("" if body is None else str(body))
        self.ok = status < 400

    def json(self):
        return self._body
