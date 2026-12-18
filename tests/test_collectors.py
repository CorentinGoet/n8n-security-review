import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests

import mock_services as M
from helpers import FakeResponse
from n8naudit.collectors import azure, n8n as nc

FIX = Path(__file__).parent / "fixtures"


# --------------------------------------------------------------------------- CVSS and versions
@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:X", None),
    ("garbage", None),
])
def test_cvss3(vector, score):
    assert nc.cvss3(vector) == score


def test_version_sort_key_is_numeric():
    assert sorted(["2.10.0", "2.9.1", "2.10.0-beta.1", "10.0.0"], key=nc._vkey) == \
        ["2.9.1", "2.10.0", "2.10.0-beta.1", "10.0.0"]


def outdated(**section):
    return {"Instance Risk Report": {"risk": "instance", "sections": [{"title": "Outdated instance", **section}]}}


@pytest.mark.parametrize("report,image,override,installed,source", [
    (M.AUDIT, None, None, "2.10.0", "audit:explicit_field"),
    ({"data": M.AUDIT}, None, None, "2.10.0", "audit:explicit_field"),
    (outdated(description="Currently at version 1.50.2."), None, None, "1.50.2", "audit:section_text"),
    (None, "docker.n8n.io/n8nio/n8n:1.99.0", None, "1.99.0", "container_image_tag"),
    (M.AUDIT, None, "v2.11.3", "2.11.3", "auditor_override"),
    (None, "n8nio/n8n:latest", None, None, None),
])
def test_resolve_version_strategies(report, image, override, installed, source):
    v = nc.resolve_version(report, image, override)
    assert (v["installed"], v["source"]) == (installed, source)


def test_resolve_latest_and_pinning():
    assert nc.resolve_version(M.AUDIT)["latest"] == "2.35.3"
    assert nc.resolve_version({}, "n8n:1.2.3")["latest"] == "1.2.3"   # no outdated section: already latest
    assert nc.resolve_version({}, "n8n:1.2.3")["image_pinned"] is True
    assert nc.resolve_version({}, "n8n:latest")["image_pinned"] is False
    assert nc.resolve_version({}, "n8n@sha256:abc")["image_pinned"] is True


class FakeApi:
    def __init__(self, audit=None, **lists):
        self.lists, self._audit, self.base = lists, audit, "http://n8n/api/v1"

    def list(self, path, params=None, max_pages=50, stop=None):
        r = self.lists.get(path, [])
        return r if isinstance(r, dict) else {"ok": True, "rows": r, "status": 200, "error": None, "truncated": False}

    def audit(self, days=90):
        return self._audit or {"ok": False, "status": 403, "error": "scope", "report": None}


class VersionSession:
    request_timeout = 5

    def __init__(self, osv):
        self.osv = osv

    def get(self, url, **kw):
        return FakeResponse(200, {"published_at": "2026-01-01T00:00:00Z"})

    def post(self, url, **kw):
        if isinstance(self.osv, Exception):
            raise self.osv
        return FakeResponse(200, {"vulns": self.osv})


def test_collect_version_summarises_advisories():
    vulns = [{"id": "A", "aliases": ["CVE-1"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
              "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.9.0"}]}]}]},
             {"id": "B", "aliases": [], "database_specific": {"severity": "MODERATE"},
              "affected": [{"ranges": [{"events": [{"fixed": "2.10.1"}]}]}]}]
    audit = {"ok": True, "status": 200, "error": None, "report": M.AUDIT}
    out = nc.collect_version(VersionSession(vulns), FakeApi(audit))
    s = out["advisory_summary"]
    assert (s["count"], s["max_cvss"], s["max_band"], s["cves"]) == (2, 9.8, "critical", ["CVE-1"])
    assert s["min_safe_version"] == "2.10.1"
    assert [a["cvss_band"] for a in out["advisories"]] == ["critical", "medium"]
    assert out["version"]["age_days"] > 0 and out["coverage"]["advisories"] == "full"


def test_unreachable_advisory_source_is_not_zero_advisories():
    audit = {"ok": True, "status": 200, "error": None, "report": M.AUDIT}
    out = nc.collect_version(VersionSession(requests.ConnectionError("offline")), FakeApi(audit))
    assert out["coverage"]["advisories"] == "none" and out["advisory_summary"]["count"] == 0


# --------------------------------------------------------------------------- n8n API
class PagedSession:
    request_timeout = 5

    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def get(self, url, params=None, **kw):
        self.calls.append(params)
        p = self.pages[len(self.calls) - 1]
        if isinstance(p, Exception):
            raise p
        return p


def page(rows, cursor=None):
    return FakeResponse(200, {"data": rows, "nextCursor": cursor})


def test_list_follows_cursors():
    s = PagedSession([page([1, 2], "c1"), page([3])])
    r = nc.N8nApi(s, "https://n8n.example.com/", "k").list("/users")
    assert (r["ok"], r["rows"], r["pages"], r["truncated"]) == (True, [1, 2, 3], 2, False)
    assert s.calls[1]["cursor"] == "c1"


def test_list_truncates_at_max_pages_and_stops_early():
    r = nc.N8nApi(PagedSession([page([1], "a"), page([2], "b")]), "https://x", "k").list("/e", max_pages=1)
    assert r["truncated"] and r["rows"] == [1]
    r = nc.N8nApi(PagedSession([page([1], "a"), page([2], "b")]), "https://x", "k").list("/e", stop=lambda d: True)
    assert not r["truncated"] and r["rows"] == [1]


@pytest.mark.parametrize("resp,status", [(FakeResponse(403, text="forbidden"), 403),
                                         (requests.ConnectionError("down"), None)])
def test_list_failures_are_data_not_exceptions(resp, status):
    r = nc.N8nApi(PagedSession([resp]), "https://x/api/v1", "k").list("/variables")
    assert not r["ok"] and r["status"] == status and r["error"]


def refused(msg):
    return {"ok": False, "rows": [], "status": 403, "error": msg, "truncated": False}


def inventory(**lists):
    base = {"/users": [{"id": 1, "email": "o@x", "role": "global:owner"}], "/workflows": []}
    return nc.collect_inventory(FakeApi(**{**base, **lists}))


@pytest.mark.parametrize("projects,variables,edition", [
    ([], [], "enterprise"),
    (refused("Your license does not allow for feat:projects"), refused("feature not enabled"), "community"),
    (refused("missing scope"), refused("missing scope"), "unknown"),
])
def test_edition_detection(projects, variables, edition):
    assert inventory(**{"/projects": projects, "/variables": variables})["meta"]["edition"] == edition


def test_users_and_workflows_are_mandatory():
    with pytest.raises(SystemExit, match="users"):
        nc.collect_inventory(FakeApi(**{"/users": refused("no")}))
    with pytest.raises(SystemExit, match="workflows"):
        nc.collect_inventory(FakeApi(**{"/users": [], "/workflows": refused("no")}))


def test_inventory_derives_ownership_stats_and_credential_usage():
    now = datetime.now(timezone.utc)
    execs = [{"workflowId": "w1", "status": "error", "startedAt": (now - timedelta(days=1)).isoformat()},
             {"workflowId": "w1", "status": "success", "startedAt": (now - timedelta(days=2)).isoformat()},
             {"workflowId": "w1", "status": "success", "startedAt": (now - timedelta(days=30)).isoformat()}]
    inv = inventory(**{
        "/projects": [{"id": "p", "name": "Ops", "type": "team", "relations": [{"userId": "u9", "role": "project:admin"}]}],
        "/workflows": [{"id": "w1", "name": "W", "active": True, "shared": [{"projectId": "p"}],
                        "nodes": [{"credentials": {"x": {"id": "c1"}}}]}],
        "/credentials": [{"id": "c1", "name": "used"}, {"id": "c2", "name": "unused"}],
        "/executions": execs})
    w = inv["workflows"][0]
    assert (w["owner_user_id"], w["project_name"]) == ("u9", "Ops")
    assert (w["exec_stats"]["total_window"], w["exec_stats"]["error_window"], w["exec_stats"]["error_rate_pct"]) == (2, 1, 50.0)
    creds = {c["name"]: c for c in inv["credentials"]}
    assert creds["used"]["used_by_workflow_ids"] == ["w1"] and creds["used"]["used_by_active_workflow"]
    assert creds["unused"]["used_by_workflow_ids"] == []
    assert inv["coverage"]["exec_stats"] == "full"


def test_workflow_owner_from_the_personal_project_name():
    # today's /projects lists no members; a personal project is named "First Last <email>" or "<email>"
    users = [{"id": "u1", "email": "Alice.Martin@x.example", "role": "global:owner"}, {"id": "u2", "email": "bob@x.example"}]

    def owned(pid, name, type_, role="workflow:owner"):
        return [{"projectId": pid, "role": role, "project": {"id": pid, "name": name, "type": type_}}]
    inv = inventory(**{"/users": users, "/projects": [], "/workflows": [
        {"id": "w1", "shared": owned("p1", "Alice Martin <alice.martin@x.example>", "personal")},  # email case differs
        {"id": "w2", "shared": owned("p2", "<bob@x.example>", "personal")},
        {"id": "w3", "shared": owned("p3", "Operations <ops@x.example>", "team")},                 # a team is not a person
        {"id": "w4", "shared": owned("p4", "Ghost <ghost@x.example>", "personal")},                # no such user
        {"id": "w5", "shared": owned("p9", "<bob@x.example>", "personal", "workflow:editor")
                               + owned("p1", "Alice Martin <alice.martin@x.example>", "personal")}]})
    got = {w["id"]: (w["owner_user_id"], w["project_name"], w["project_type"]) for w in inv["workflows"]}
    assert got == {"w1": ("u1", "Alice Martin <alice.martin@x.example>", "personal"),
                   "w2": ("u2", "<bob@x.example>", "personal"),
                   "w3": (None, "Operations <ops@x.example>", "team"),
                   "w4": (None, "Ghost <ghost@x.example>", "personal"),
                   "w5": ("u1", "Alice Martin <alice.martin@x.example>", "personal")}  # the owner share, not the first


def test_project_members_still_win_when_the_listing_has_them():
    inv = inventory(**{"/users": [{"id": "u1", "email": "a@x"}, {"id": "u2", "email": "b@x"}],
                       "/projects": [{"id": "p1", "name": "<a@x>", "type": "personal", "relations": [{"userId": "u2", "role": "project:personalOwner"}]}],
                       "/workflows": [{"id": "w1", "shared": [{"projectId": "p1", "role": "workflow:owner",
                                                               "project": {"id": "p1", "name": "<a@x>", "type": "personal"}}]}]})
    assert inv["workflows"][0]["owner_user_id"] == "u2"


# --------------------------------------------------------------------------- probes
@pytest.fixture(scope="module")
def mock_n8n():
    n8n_url, _, servers = M.start()
    yield n8n_url
    for s in servers:
        s.shutdown()


def test_probe_against_the_mock_instance(mock_n8n):
    p = nc.probe(requests.Session(), mock_n8n + "/api/v1")
    assert p["metrics"]["unauthenticated_access"] is True
    assert p["swagger"]["reachable"] is True
    assert p["api_root"]["api_enabled"] is True and p["api_root"]["unauthenticated_read"] is False
    assert p["tls"]["plaintext_listener"] and p["tls"]["redirects_to_https"] is False


class ProbeSession:
    request_timeout = 5

    def __init__(self, routes):
        self.routes = routes

    def get(self, url, **kw):
        r = self.routes.get(url, requests.ConnectionError("refused"))
        if isinstance(r, Exception):
            raise r
        return r


def test_probe_https_redirect_and_hsts():
    s = ProbeSession({"http://n8n.example.com/": FakeResponse(301, headers={"location": "https://n8n.example.com/"}),
                      "https://n8n.example.com/": FakeResponse(200, headers={"Strict-Transport-Security": "max-age=1"})})
    tls = nc.probe(s, "https://n8n.example.com")["tls"]
    assert tls["redirects_to_https"] and tls["hsts"]


def test_probe_https_without_plaintext_listener():
    tls = nc.probe(ProbeSession({}), "https://n8n.example.com")["tls"]
    assert tls["plaintext_listener"] is False


# --------------------------------------------------------------------------- platform sources
def test_env_file_forms(tmp_path):
    assert azure.parse_env_file(FIX / "docker.env") == {
        "DB_TYPE": "postgresdb", "DB_POSTGRESDB_PASSWORD": "s3cr3t-value-inline",
        "N8N_ENCRYPTION_KEY_FILE": "/run/secrets/n8n_key", "N8N_SECURE_COOKIE": "true",
        "N8N_PROTOCOL": "https", "N8N_RUNNERS_MODE": "external"}
    f = tmp_path / "e"
    f.write_text("- A=1\nB: two\nnot a line\n", encoding="utf-8")
    assert azure.parse_env_file(f) == {"A": "1", "B": "two"}
    f.write_text(json.dumps([{"Config": {"Env": ["A=1=2", "B="]}}]), encoding="utf-8")
    assert azure.parse_env_file(f) == {"A": "1=2", "B": ""}
    f.write_text(json.dumps({"A": 1, "B": None}), encoding="utf-8")
    assert azure.parse_env_file(f) == {"A": "1", "B": ""}
    f.write_text("[1]", encoding="utf-8")
    with pytest.raises(SystemExit):
        azure.parse_env_file(f)


def test_env_file_envelope():
    p = azure.collect_env_file(FIX / "docker.env")
    assert p["env"]["N8N_ENCRYPTION_KEY"]["via_secret_ref"] is True   # *_FILE is a mounted secret
    assert p["inline_secret_vars"] == ["DB_POSTGRESDB_PASSWORD"]
    assert p["coverage"]["env"] == "full" and p["exposure"]["status"] == "unknown"
    assert azure.empty()["coverage"]["env"] == "none"


def test_azure_export_envelope():
    p = azure.collect_export(FIX / "az-containerapp-main.json", FIX / "az-containerapp-worker.json")
    assert p["env"]["N8N_ENCRYPTION_KEY"]["via_secret_ref"] and p["env"]["DB_TYPE"]["value"] == "postgresdb"
    assert p["inline_secret_vars"] == ["QUEUE_BULL_REDIS_PASSWORD"]
    assert p["exposure"]["internet_reachable"] and not p["exposure"]["client_cert_required"]
    assert p["azure"]["worker_present"]
    assert p["azure"]["worker_drift"] == [{"variable": "N8N_BLOCK_ENV_ACCESS_IN_NODE", "main": "false", "worker": "true"}]
    assert azure.container_image(p) == "docker.n8n.io/n8nio/n8n:2.10.0"


def test_azure_export_accepts_a_list_and_rejects_other_json(tmp_path):
    f = tmp_path / "list.json"
    f.write_text(json.dumps([json.loads((FIX / "az-containerapp-main.json").read_text())]), encoding="utf-8")
    assert azure.collect_export(f)["azure"]["worker_present"] is False
    f.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit, match="properties"):
        azure.collect_export(f)


class ArmSession:
    request_timeout = 5

    def __init__(self, apps):
        self.apps, self.urls = apps, []

    def get(self, url, **kw):
        self.urls.append(url)
        name = url.rsplit("/", 1)[1]
        return FakeResponse(*self.apps[name]) if name in self.apps else FakeResponse(404, None)


def test_collect_arm(monkeypatch):
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", "t")
    main = json.loads((FIX / "az-containerapp-main.json").read_text())
    p = azure.collect_arm(ArmSession({"main": (200, main)}), "sub", "rg", "main", "gone")
    assert p["meta"]["source"] == "ARM (live, AZURE_ACCESS_TOKEN)" and not p["azure"]["worker_present"]
    with pytest.raises(SystemExit, match="Reader"):
        azure.collect_arm(ArmSession({"main": (403, None)}), "sub", "rg", "main")
    with pytest.raises(SystemExit, match="could not read"):
        azure.collect_arm(ArmSession({}), "sub", "rg", "main")
