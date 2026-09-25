import re

import pytest

import n8n_audit
from helpers import env_platform, n8n_inventory, workflow
from n8naudit import analyzer
from n8naudit.report import builder

XSS = '<img src=x onerror="alert(1)">'


@pytest.fixture(scope="module")
def result(catalog, policy):
    w = workflow([(XSS, "n8n-nodes-base.webhook", {"path": XSS})], name=f"Flow {XSS}")
    users = [{"id": "1", "email": "owner@x", "role": "global:owner"}]
    return analyzer.analyze(n8n_inventory(users=users, workflows=[w]), env_platform(N8N_SECURE_COOKIE="false"),
                            {}, {}, catalog, policy, instance_id="prod", client_name=f"Client {XSS}", ai_requested=False)


def test_report_escapes_everything_from_the_instance(result, catalog):
    html = builder.render(result, catalog)
    assert XSS not in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html


def test_report_is_self_contained(result, catalog):
    html = builder.render(result, catalog)
    assert not re.search(r'(src|href)="https?://(?!docs\.n8n\.io)', html)
    assert "@font-face" in html and "data:font/woff2;base64," in html


def test_report_sections(result, catalog):
    html = builder.render(result, catalog)
    for anchor in ('id="summary"', 'id="platform"', 'id="workflows"', 'id="scope"', 'id="wf-w1"'):
        assert anchor in html
    assert "AI review disabled" in html or "disabled with --no-ai" in html


def test_spreadsheet(result, tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    assert builder.write_xlsx(result, tmp_path / "f.xlsx")
    wb = openpyxl.load_workbook(tmp_path / "f.xlsx")
    assert wb.sheetnames == ["Platform", "Workflows"]
    plat = [r for r in wb["Platform"].iter_rows(min_row=2, values_only=True)]
    assert any(r[4] == "PLT-NET-005" and r[6] == "owner@x" and r[7] == "To do" for r in plat)
    wf = [r for r in wb["Workflows"].iter_rows(min_row=2, values_only=True)]
    assert any(r[4] == "WF-EXP-001" and r[2] == f"Flow {XSS}" for r in wf)


def test_charts_handle_empty_input():
    assert "No control could be scored" in builder.donut(0, 0, 0)
    assert "No open finding" in builder.hbars([])
    assert builder.minibar(None) == '<span class="muted">n/a</span>'


# --------------------------------------------------------------------------- CLI
def test_slug():
    assert n8n_audit.slug("Client SA / Prod!") == "client-sa-prod"
    assert n8n_audit.slug("") == "client"


def test_analyze_and_report_need_a_directory(tmp_path):
    with pytest.raises(SystemExit, match="--dir is required"):
        n8n_audit.main(["analyze", "--out", str(tmp_path)])
    with pytest.raises(SystemExit, match="no collection"):
        n8n_audit.main(["analyze", "--dir", str(tmp_path / "empty")])


def test_azure_app_needs_subscription_and_group(tmp_path):
    with pytest.raises(SystemExit, match="--azure-subscription"):
        n8n_audit.main(["collect", "--dir", str(tmp_path), "--url", "https://x", "--azure-app", "ca"])


def test_vantage_is_accepted_by_every_analysing_command():
    p = n8n_audit.parser()
    assert p.parse_args(["analyze", "--dir", "d", "--vantage", "internet"]).vantage == "internet"
    assert p.parse_args(["run", "--url", "u", "--vantage", "internal"]).vantage == "internal"
    with pytest.raises(SystemExit):
        p.parse_args(["report", "--dir", "d", "--vantage", "internet"])
