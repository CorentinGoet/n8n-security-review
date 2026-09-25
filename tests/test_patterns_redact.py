import pytest

from n8naudit.analyzer.patterns import credential_documentation, expr_on_input, scan_secret, walk
from n8naudit.analyzer.redact import Redactor

GH = "ghp_" + "A" * 36
AWS = "AKIA" + "B" * 16
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"


# --------------------------------------------------------------------------- detection
@pytest.mark.parametrize("value,key,expected", [
    (GH, None, "github_token"),
    (f"token is {AWS} here", None, "aws_access_key"),
    (JWT, None, "jwt"),
    (PEM, None, "private_key"),
    ("-----BEGIN PRIVATE KEY----- (truncated)", None, "private_key"),
    ("xoxb-" + "1" * 20, None, "slack_token"),
    ("a-long-literal-password-value", "db_password", "secret_named_literal"),
    ("short", "password", None),                                # too short to be a secret
    ("={{ $json.password }}", "password", None),                # an expression, not a literal
    ("changeme", "password", None),                             # placeholder
    ("<your token here>", "api_key", None),
    ("a-long-ordinary-configuration-value", "hostname", None),  # not secret-named
    (None, "password", None),
])
def test_scan_secret(value, key, expected):
    assert scan_secret(value, key) == expected


def test_credential_documentation():
    assert credential_documentation("login: svc_bot\nsome notes\npassword: Hunter2")
    assert credential_documentation("api key = abc123, user = bob")
    assert not credential_documentation("Reset your password in the portal")
    assert not credential_documentation(None)


@pytest.mark.parametrize("s,expected", [
    ("={{ $json.name }}", True),
    ("=SELECT * FROM t WHERE id = {{ $('Webhook').item.json.id }}", True),
    ("={{ $now }}", False),               # expression, but not on workflow input
    ("{{ $json.name }}", False),          # not an n8n expression without the leading '='
    (42, False),
])
def test_expr_on_input(s, expected):
    assert expr_on_input(s) is expected


def test_walk_yields_string_leaves_with_paths():
    got = list(walk({"a": {"b": ["x", {"c": "y"}]}, "n": 1, "z": None}))
    assert got == [("a.b.0", "x", 0), ("a.b.1.c", "y", "c")]


# --------------------------------------------------------------------------- redaction
def test_same_value_same_token_different_value_new_token():
    r = Redactor()
    out = r.tree({"a": GH, "b": f"again {GH}", "c": "ghp_" + "C" * 36})
    assert out["a"] == "[GITHUB_TOKEN_1]"
    assert out["b"] == "again [GITHUB_TOKEN_1]"
    assert out["c"] == "[GITHUB_TOKEN_2]"
    assert r.counts == {"github_token": 2}


def test_ai_profile_removes_people_and_network_report_profile_keeps_them():
    text = f"mail ops@client.example from 10.0.0.12 via db.corp.local and api.client.example, key {AWS}"
    ai = Redactor(["client.example"]).text(text)
    for leaked in ("ops@", "10.0.0.12", "db.corp.local", "api.client.example", AWS):
        assert leaked not in ai
    assert "[EMAIL_1]" in ai and "[AWS_ACCESS_KEY_1]" in ai

    report = Redactor(redact_emails=False, redact_hosts=False).text(text)
    assert "ops@client.example" in report and "db.corp.local" in report
    assert AWS not in report


def test_internal_domain_does_not_eat_lookalikes():
    r = Redactor(["client.example"])
    assert r.text("https://client.example.com/x") == "https://client.example.com/x"
    assert r.text("https://portal.client.example/x") == "https://[INTERNAL_HOST_1]/x"


def test_private_key_block_is_replaced_whole():
    out = Redactor().text(f"before\n{PEM}\nafter")
    assert out == "before\n[PRIVATE_KEY_1]\nafter"


def test_truncated_private_key_header_is_still_replaced():
    out = Redactor().text("-----BEGIN PRIVATE KEY-----\n" + "Q" * 64)
    assert "BEGIN PRIVATE KEY" not in out and "Q" * 64 not in out


def test_secret_named_values_structure_and_placeholders():
    r = Redactor()
    out = r.tree({"headerParameters": {"parameters": [
        {"name": "Authorization", "value": "Bearer abcdefghijklmnop"},   # named by its sibling
        {"name": "X-Trace", "value": "abcdefghijklmnop"}]},
        "password": "changeme", "token": "={{ $json.token }}", "query": "SELECT {{ $json.id }}"})
    params = out["headerParameters"]["parameters"]
    assert params[0]["value"] == "[SECRET_VALUE_1]"
    assert params[1]["value"] == "abcdefghijklmnop"
    assert out["password"] == "changeme"
    assert out["token"] == "={{ $json.token }}"
    assert out["query"] == "SELECT {{ $json.id }}"


def test_non_strings_pass_through():
    assert Redactor().tree({"n": 1, "b": True, "z": None, "l": [1, None]}) == {"n": 1, "b": True, "z": None, "l": [1, None]}


def test_verify_clean_flags_leftovers_only():
    r = Redactor()
    assert r.verify_clean(r.tree({"x": GH, "y": JWT})) == []
    assert r.verify_clean({"x": GH}) == [{"kind": "github_token", "count": 1}]
    assert r.verify_clean({"x": "f" * 64}) == []  # blobs are redacted but not a leak signal on their own
