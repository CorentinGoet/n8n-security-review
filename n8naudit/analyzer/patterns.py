"""Patterns shared by the secret detectors and the redactor.

One definition on purpose: a value the detector calls a secret is always a value the
redactor removes before anything leaves the auditor's machine, and vice versa.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

# Full extent, not just a prefix: the redactor replaces whatever these match.
SECRET_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"-{5}BEGIN [A-Z ]*PRIVATE KEY(?:-{5}[\s\S]*?-{5}END [A-Z ]*PRIVATE KEY-{5})?"), "private_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"), "jwt"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "github_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"), "slack_token"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{25,}\b"), "openai_key"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}\b"), "gitlab_token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "google_api_key"),
]
SECRET_NAME = re.compile(r"(api[_-]?key|apikey|password|passwd|secret|token|bearer|authorization|"
                         r"client[_-]?secret|private[_-]?key)", re.I)
PLACEHOLDER = re.compile(r"^(\s*|<[^>]*>|\{\{.*\}\}|=.*|x{3,}|\*{3,}|changeme|placeholder|your[_-].*|"
                         r"todo|n/a|null|undefined)$", re.I | re.S)

# Credentials written as documentation: an identifier label and a secret label, each
# followed by an actual value, within a short distance of each other.
_ID = r"(?:user(?:name)?|login|account|acct|uid|client[_ -]?id)"
_SEC = r"(?:pass(?:word|wd)?|pwd|secret|api[_ -]?key|token|client[_ -]?secret)"
CRED_DOC = [re.compile(_ID + r"\s*[:=]\s*\S+[\s\S]{0,120}?" + _SEC + r"\s*[:=]\s*\S+", re.I),
            re.compile(_SEC + r"\s*[:=]\s*\S+[\s\S]{0,120}?" + _ID + r"\s*[:=]\s*\S+", re.I)]

INPUT_REF = re.compile(r"\$json|\$input\b|\$\(\s*['\"]|\$node\s*\[|\$binary|\$execution\.|\$prevNode")
EXPR = re.compile(r"\{\{[\s\S]*\}\}")


def scan_secret(value: Any, key_name: Any = None) -> str | None:
    s = "" if value is None else str(value)
    if not s or PLACEHOLDER.match(s):
        return None
    for rx, kind in SECRET_PATTERNS:
        if rx.search(s):
            return kind
    if key_name is not None and SECRET_NAME.search(str(key_name)) and len(s) >= 16 and not s.startswith("="):
        return "secret_named_literal"
    return None


def credential_documentation(text: str) -> bool:
    return any(rx.search(text or "") for rx in CRED_DOC)


def walk(obj: Any, path: tuple = ()) -> Iterator[tuple[str, str, Any]]:
    """Yield (dotted_path, string_value, last_key) for every string leaf."""
    if obj is None:
        return
    if isinstance(obj, str):
        yield ".".join(str(p) for p in path), obj, (path[-1] if path else None)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, path + (i,))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, path + (k,))


def is_expr(s: Any) -> bool:
    return isinstance(s, str) and s.startswith("=") and bool(EXPR.search(s))


def expr_on_input(s: Any) -> bool:
    return is_expr(s) and bool(INPUT_REF.search(s))
