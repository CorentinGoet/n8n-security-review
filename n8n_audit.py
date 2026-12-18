#!/usr/bin/env python3
"""n8n security configuration review — one-shot edition.

  run      collect + analyze + report in one go
  collect  query the n8n instance (and optionally Azure / an env file); writes collected/*.json
  analyze  run the controls on a collection; writes results.json
  report   render report.html (and findings.xlsx) from results.json

The n8n API key is read from N8N_API_KEY or prompted for — never passed as an argument,
so it does not end up in shell history or process listings.
"""
from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import time
from pathlib import Path

from n8naudit import __version__
from n8naudit.common import (load_catalog, load_json, load_policy, log, restrict, session, setup_logging,
                             write_json)


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-") or "client"


# --------------------------------------------------------------------------- stages
def do_collect(a: argparse.Namespace, out: Path) -> None:
    from n8naudit.collectors import azure as az
    from n8naudit.collectors import n8n as nc

    col = out / "collected"
    col.mkdir(parents=True, exist_ok=True)
    restrict(col)
    sess = session(a.ca_bundle, a.timeout)

    # platform configuration first: its container image helps pin the n8n version
    if a.azure_export:
        log.info("platform: reading offline az export %s", a.azure_export)
        plat = az.collect_export(a.azure_export, a.azure_export_worker)
    elif a.azure_app:
        if not (a.azure_subscription and a.azure_resource_group):
            raise SystemExit("--azure-app needs --azure-subscription and --azure-resource-group")
        log.info("platform: reading container app %s from Azure Resource Manager", a.azure_app)
        plat = az.collect_arm(sess, a.azure_subscription, a.azure_resource_group, a.azure_app,
                              a.azure_worker_app, a.arm_api_version)
    elif a.env_file:
        plat = az.collect_env_file(a.env_file)
    else:
        log.warning("platform: no Azure access, az export or env file given — environment-dependent "
                    "controls will be not_assessed")
        plat = az.empty()
    write_json(col / "platform.json", plat)

    key = os.environ.get("N8N_API_KEY") or getpass.getpass("n8n API key: ")
    if not key:
        raise SystemExit("an n8n API key is required (N8N_API_KEY or prompt)")
    api = nc.N8nApi(sess, a.url, key)
    pol = load_policy(a.policy)
    th = pol["thresholds"]
    inv = nc.collect_inventory(api, window_days=int(th["workflow_health_window_days"]["value"]),
                               abandon_days=int(th["workflow_abandonment_days"]["value"]),
                               max_exec_pages=a.max_execution_pages)
    write_json(col / "n8n.json", inv)
    ver = nc.collect_version(sess, api, image=az.container_image(plat), override=a.n8n_version,
                             abandon_days=int(th["workflow_abandonment_days"]["value"]))
    write_json(col / "version.json", ver)
    if a.no_probes:
        probes = {}
        log.info("probes: skipped (--no-probes)")
    else:
        log.info("probes: unauthenticated checks from this workstation")
        probes = nc.probe(sess, a.url)
    write_json(col / "probes.json", probes)
    write_json(col / "meta.json", {"tool_version": __version__, "collected_at": inv["meta"]["collected_at"],
                                   "client": a.client, "instance_id": a.instance_id, "url": a.url,
                                   "vantage": a.vantage})
    log.info("collection complete: %d workflows, %d users, %d credentials",
             len(inv["workflows"]), len(inv["users"]), len(inv["credentials"]))


def do_analyze(a: argparse.Namespace, out: Path) -> dict:
    from n8naudit.analyzer import analyze
    from n8naudit.analyzer.ai import AzureOpenAI

    col = out / "collected"
    if not (col / "n8n.json").exists():
        raise SystemExit(f"no collection in {col} — run `collect` first")
    meta = load_json(col / "meta.json")
    cat, pol = load_catalog(a.catalog), load_policy(a.policy)
    ai_client = None if a.no_ai else AzureOpenAI.from_env(session(a.ca_bundle, 90))
    domains = [d for d in (a.internal_domains or "").split(",") if d.strip()]
    result = analyze(load_json(col / "n8n.json"), load_json(col / "platform.json"), load_json(col / "version.json"),
                     load_json(col / "probes.json"), cat, pol,
                     instance_id=a.instance_id or meta.get("instance_id") or "instance",
                     client_name=a.client or meta.get("client") or "Client",
                     ai_client=ai_client, ai_requested=not a.no_ai, internal_domains=domains,
                     edition=None if a.edition == "auto" else a.edition,
                     vantage=a.vantage or meta.get("vantage") or "unspecified",
                     exceptions=load_json(a.exceptions) if a.exceptions else [], adm_pattern=a.adm_pattern,
                     ignore=a.ignore)
    write_json(out / "results.json", result)
    return result


def do_report(a: argparse.Namespace, out: Path) -> None:
    from n8naudit.report.builder import render, write_xlsx
    result = load_json(out / "results.json")
    html = render(result, load_catalog(a.catalog))
    (out / "report.html").write_text(html, encoding="utf-8")
    restrict(out / "report.html")
    log.info("report: %s (%.0f KB)", out / "report.html", len(html) / 1024)
    if write_xlsx(result, out / "findings.xlsx"):
        restrict(out / "findings.xlsx")
        log.info("spreadsheet: %s", out / "findings.xlsx")
    else:
        log.info("spreadsheet skipped (pip install openpyxl to enable it)")


def summary(result: dict) -> None:
    s = result["scores"]
    g = s["global"]
    sev = result["stats"]["open_by_severity"]
    print("\n" + "─" * 64)
    print(f"  {result['meta']['client']} — overall {g['score']}/100, {g['band_label']}"
          + (f"  (held: {g['cap_reason']})" if g.get("cap_reason") else ""))
    print(f"  platform {s['platform']['score']} · workflows {s['workflows']['score']}")
    print(f"  open: {sev['critical']} critical, {sev['high']} high, {sev['medium']} medium, {sev['low']} low")
    print(f"  not assessed: {g['not_assessed']} control point(s)"
          + ("" if result["meta"]["ai"]["enabled"] else " — AI review off"))
    print("─" * 64)


# --------------------------------------------------------------------------- CLI
def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="n8n_audit", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--out", default="reviews", help="output root directory (default: ./reviews)")
        sp.add_argument("--dir", help="an existing review directory (analyze/report)")
        sp.add_argument("--client", help="client name shown in the report")
        sp.add_argument("--instance-id", help="short instance label, e.g. prod")
        sp.add_argument("--catalog", help="alternative catalog.json")
        sp.add_argument("--policy", help="alternative policy.json")
        sp.add_argument("--ca-bundle", help="CA bundle for instances behind a private CA (TLS is never disabled)")
        sp.add_argument("--timeout", type=int, default=30)
        sp.add_argument("-v", "--verbose", action="store_true")

    def collect_args(sp):
        sp.add_argument("--url", required=True, help="n8n instance URL, e.g. https://n8n.client.com")
        g = sp.add_argument_group("platform configuration (pick one)")
        g.add_argument("--azure-subscription")
        g.add_argument("--azure-resource-group")
        g.add_argument("--azure-app", help="main container app name (live ARM, needs Reader)")
        g.add_argument("--azure-worker-app", help="worker container app name, for drift checks")
        g.add_argument("--arm-api-version", default="2024-03-01")
        g.add_argument("--azure-export", help="JSON from `az containerapp show -o json` (offline)")
        g.add_argument("--azure-export-worker", help="same, for the worker app")
        g.add_argument("--env-file", help=".env / printenv / docker inspect output, for non-Azure hosting")
        sp.add_argument("--vantage", choices=["internet", "internal", "unspecified"], default="unspecified",
                        help="where this workstation sits relative to the instance; 'internet' lets probes "
                             "stand in for ingress configuration")
        sp.add_argument("--no-probes", action="store_true", help="skip unauthenticated HTTP probes")
        sp.add_argument("--n8n-version", help="installed version, if /audit cannot report it")
        sp.add_argument("--max-execution-pages", type=int, default=20)

    def analyze_args(sp):
        sp.add_argument("--no-ai", action="store_true", help="skip the AI-assisted review")
        sp.add_argument("--internal-domains", help="comma-separated domains to redact, e.g. corp.fr,client.local")
        sp.add_argument("--edition", choices=["auto", "community", "enterprise"], default="auto")
        sp.add_argument("--exceptions", help="JSON list of accepted risks")
        sp.add_argument("--ignore", help="control points to leave out of the review, e.g. PLT-IAM-003,PLT-IAM-004 "
                                         "(MFA enforced by an external identity provider)")
        sp.add_argument("--adm-pattern", help="regex on the email local part identifying dedicated admin "
                                              "accounts (default: uppercase ADM anywhere, or an adm- prefix)")

    sp = sub.add_parser("run", help="collect, analyze and report");     common(sp); collect_args(sp); analyze_args(sp)
    sp = sub.add_parser("collect", help="collect only");                common(sp); collect_args(sp)
    sp = sub.add_parser("analyze", help="analyze an existing collection"); common(sp); analyze_args(sp)
    sp.add_argument("--vantage", choices=["internet", "internal", "unspecified"])
    sp = sub.add_parser("report", help="render the report");            common(sp)
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # a cp1252 console cannot print the summary's box and dash characters
        stream.reconfigure(errors="replace")
    a = parser().parse_args(argv)
    if a.dir:
        out = Path(a.dir)
    elif a.cmd in ("run", "collect"):
        out = Path(a.out) / f"{slug(a.client or 'client')}-{slug(a.instance_id or 'n8n')}-{time.strftime('%Y%m%d-%H%M')}"
    else:
        raise SystemExit("--dir is required for analyze and report")
    out.mkdir(parents=True, exist_ok=True)
    restrict(out)
    setup_logging(a.verbose, out / "review.log")
    log.info("n8n security review %s — output in %s", __version__, out)
    if a.cmd in ("run", "collect"):
        do_collect(a, out)
    result = None
    if a.cmd in ("run", "analyze"):
        result = do_analyze(a, out)
    if a.cmd in ("run", "report"):
        do_report(a, out)
    if result:
        summary(result)
    print(f"\nOutput: {out.resolve()}")
    print("The collected/ folder holds full workflow definitions, which may contain live secrets. "
          "Handle and delete it according to the engagement's data-handling terms.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
