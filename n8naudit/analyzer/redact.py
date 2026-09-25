"""Redaction — remove values, keep structure.

Two profiles, because the two destinations differ:
  * AI profile (default): secrets, email addresses and internal hosts are replaced. Nothing
    identifying the client's people or network leaves for a third-party model.
  * report profile (redact_emails=False, redact_hosts=False): only secrets are replaced. The
    client's own security team needs the affected accounts and hosts to fix anything.


Applied to everything sent to the AI service and to all evidence written into the report.
An n8n expression, a SQL shape, a URL scheme and path and the shape of code must survive,
otherwise the reviewer can no longer see that a host is interpolated from $json or that
request data reaches eval(). Only the values are replaced, with stable per-run tokens so
repeated use of one secret or host stays visible.

Order matters: each pass consumes text, so the most specific rule runs first — otherwise a
broad rule eats half a value and leaves a fragment such as 'ops@[INTERNAL_HOST_4]'.
"""
from __future__ import annotations

import json
import re
from typing import Any

PATTERNS = [
    (re.compile(r"-{5}BEGIN [A-Z ]*PRIVATE KEY-{5}[\s\S]*?-{5}END [A-Z ]*PRIVATE KEY-{5}"), "private_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"), "jwt"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "github_token"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}\b"), "gitlab_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"), "slack_token"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{25,}\b"), "openai_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "google_api_key"),
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), "hex_blob"),
    (re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}"), "base64_blob"),
]
SECRET_KEY = re.compile(r"(api[_-]?key|apikey|password|passwd|pwd|secret|token|bearer|authorization|"
                        r"client[_-]?secret|private[_-]?key|credential)", re.I)
PLACEHOLDER = re.compile(r"^(\s*|<[^>]*>|x{3,}|\*{3,}|changeme|placeholder|your[_-].*|todo|n/a|null|undefined)$", re.I)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PRIVATE_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b")
INTERNAL_TLD = re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:local|internal|intranet|corp|lan|home|test)\b"
                          r"(?!\.[A-Za-z])", re.I)


class Redactor:
    def __init__(self, internal_domains: list[str] | None = None, redact_emails: bool = True,
                 redact_hosts: bool = True):
        self.tokens: dict[tuple, str] = {}
        self.counts: dict[str, int] = {}
        self.redact_emails = redact_emails
        self.redact_hosts = redact_hosts
        self.domain_rx = [re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.?" + re.escape(d.strip()) +
                                     r"\b(?!\.[A-Za-z])", re.I)
                          for d in (internal_domains or []) if d.strip()]

    def _tok(self, kind: str, value: str) -> str:
        k = (kind, value)
        if k not in self.tokens:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.tokens[k] = f"[{kind.upper()}_{self.counts[kind]}]"
        return self.tokens[k]

    def text(self, s: Any, key_name: Any = None) -> Any:
        if not isinstance(s, str) or not s:
            return s
        out = s
        for rx, kind in PATTERNS:
            out = rx.sub(lambda m, k=kind: self._tok(k, m.group(0)), out)
        if self.redact_emails:
            out = EMAIL.sub(lambda m: self._tok("email", m.group(0)), out)
        if self.redact_hosts:
            for rx in self.domain_rx:
                out = rx.sub(lambda m: self._tok("internal_host", m.group(0)), out)
            out = INTERNAL_TLD.sub(lambda m: self._tok("internal_host", m.group(0)), out)
            out = PRIVATE_IP.sub(lambda m: self._tok("internal_host", m.group(0)), out)
        if key_name is not None and SECRET_KEY.search(str(key_name)) and len(out) >= 12 \
                and not PLACEHOLDER.match(out) and not out.startswith("=") and "{{" not in out:
            out = self._tok("secret_value", out)
        return out

    def tree(self, node: Any, key_hint: Any = None) -> Any:
        if node is None:
            return None
        if isinstance(node, str):
            return self.text(node, key_hint)
        if isinstance(node, list):
            return [self.tree(v, key_hint) for v in node]
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                # n8n stores name/value pairs; carry the sibling name so {name: Authorization,
                # value: ...} is treated as secret-named.
                hint = node.get("name") if k == "value" and isinstance(node.get("name"), str) else k
                out[k] = self.tree(v, hint)
            return out
        return node

    def verify_clean(self, payload: Any) -> list[dict]:
        """Re-scan after redaction. Anything left is a redactor bug, and the caller must stop."""
        blob = json.dumps(payload, default=str)
        return [{"kind": kind, "count": len(rx.findall(blob))} for rx, kind in PATTERNS
                if kind not in ("hex_blob", "base64_blob") and rx.search(blob)]
