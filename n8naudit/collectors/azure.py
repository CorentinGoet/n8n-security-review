"""Platform configuration collector.

The n8n public API does not expose the instance's environment variables, and half the
platform controls depend on them. This module gets them from wherever the client can
provide them, all normalised into one envelope:

  1. Live Azure Resource Manager — Reader on the container app(s). Secret *values* stay
     hidden (that needs listSecrets, which is deliberately not requested); what matters is
     whether each secret arrives as a secretRef or as a plaintext value, and ARM tells us.
  2. Offline Azure export — the JSON of `az containerapp show -g RG -n APP -o json`, which
     a client can run and send without granting the auditor any access.
  3. A generic environment file — for instances not hosted on Azure Container Apps:
     KEY=VALUE lines (.env, `printenv`, `docker exec <c> env`), a JSON object, or the
     output of `docker inspect <container>`.

Without any of these, every environment-dependent control resolves to not_assessed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import requests

from ..common import log, now_iso

ARM = "https://management.azure.com"
DEFAULT_API_VERSION = "2024-03-01"
SECRETISH = re.compile(r"(KEY|PASSWORD|PASSWD|SECRET|TOKEN|JWT|CREDENTIAL|CONNECTION_STRING)", re.I)
# Variables whose value must match across main and workers, or the platform is only as
# hardened as its weakest replica.
DRIFT_SENSITIVE = [
    "N8N_ENCRYPTION_KEY", "N8N_BLOCK_ENV_ACCESS_IN_NODE", "N8N_RUNNERS_ENABLED", "N8N_RUNNERS_MODE",
    "N8N_BLOCK_FILE_ACCESS_TO_N8N_FILES", "N8N_RESTRICT_FILE_ACCESS_TO", "NODE_FUNCTION_ALLOW_EXTERNAL",
    "NODE_FUNCTION_ALLOW_BUILTIN", "NODES_EXCLUDE", "DB_TYPE", "DB_POSTGRESDB_SSL_ENABLED",
    "DB_POSTGRESDB_SSL_REJECT_UNAUTHORIZED",
]


# --------------------------------------------------------------------------- auth
def arm_token() -> tuple[str | None, str]:
    """Token for ARM, trying in order: an explicit token, azure-identity, the az CLI.
    Returns (token, how) — `how` is recorded so the report says how access was obtained."""
    tok = os.environ.get("AZURE_ACCESS_TOKEN")
    if tok:
        return tok, "AZURE_ACCESS_TOKEN"
    try:
        from azure.identity import DefaultAzureCredential  # optional dependency
        t = DefaultAzureCredential(exclude_interactive_browser_credential=True).get_token(ARM + "/.default")
        return t.token, "azure-identity DefaultAzureCredential"
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001 — azure-identity raises a family of auth errors
        log.debug("azure-identity could not obtain a token: %s", exc)
    az = shutil.which("az")
    if az:
        try:
            out = subprocess.run([az, "account", "get-access-token", "--resource", ARM + "/", "-o", "json"],
                                 capture_output=True, text=True, timeout=60, check=True)
            return json.loads(out.stdout)["accessToken"], "az CLI"
        except (subprocess.SubprocessError, KeyError, json.JSONDecodeError) as exc:
            log.debug("az CLI token failed: %s", exc)
    return None, "none"


# --------------------------------------------------------------------------- normalise
def _read_app(app: dict | None, label: str) -> dict | None:
    if not app or "properties" not in app:
        return None
    props = app["properties"]
    tpl = props.get("template") or {}
    cfg = props.get("configuration") or {}
    ing = cfg.get("ingress")
    containers = tpl.get("containers") or []
    env: dict[str, dict] = {}
    inline_secrets = []
    for c in containers:
        for e in c.get("env") or []:
            via = bool(e.get("secretRef"))
            env[e["name"]] = {"value": None if via else e.get("value"), "secret_ref": e.get("secretRef"),
                              "via_secret_ref": via, "container": c.get("name") or label}
            if not via and SECRETISH.search(e["name"]) and e.get("value") not in (None, ""):
                inline_secrets.append(e["name"])
    restr = (ing or {}).get("ipSecurityRestrictions") or []
    return {
        "resource_id": app.get("id"), "name": app.get("name"), "location": app.get("location"),
        "identity_type": (app.get("identity") or {}).get("type", "None"),
        "args": [a for c in containers for a in (c.get("args") or [])],
        "command": [a for c in containers for a in (c.get("command") or [])],
        "image": [c.get("image") for c in containers if c.get("image")],
        "env": env, "env_names": sorted(env), "inline_secret_vars": inline_secrets,
        "secret_names": [s.get("name") for s in cfg.get("secrets") or []],
        "secrets_from_keyvault": [s.get("name") for s in cfg.get("secrets") or [] if s.get("keyVaultUrl")],
        "ingress": None if not ing else {
            "external": ing.get("external") is True, "fqdn": ing.get("fqdn"),
            "allow_insecure": ing.get("allowInsecure") is True,
            "client_certificate_mode": ing.get("clientCertificateMode"),
            "ip_restriction_count": len(restr),
            "ip_restrictions": [{"name": r.get("name"), "action": r.get("action"),
                                 "cidr": r.get("ipAddressRange")} for r in restr],
            "cors_allowed_origins": (ing.get("corsPolicy") or {}).get("allowedOrigins"),
        },
    }


def _drift(main: dict, worker: dict | None) -> list[dict]:
    if not worker:
        return []

    def rep(e):
        if not e:
            return None
        return ("secretref:" + str(e["secret_ref"])) if e["via_secret_ref"] else e["value"]
    return [{"variable": k, "main": rep(main["env"].get(k)), "worker": rep(worker["env"].get(k))}
            for k in DRIFT_SENSITIVE if rep(main["env"].get(k)) != rep(worker["env"].get(k))]


def _envelope(main_raw: dict, worker_raw: dict | None, revisions: dict | None, source: str) -> dict:
    main = _read_app(main_raw, "main")
    if not main:
        raise SystemExit("Azure: the main container app definition has no 'properties' block — "
                         "is this really the output of `az containerapp show -o json`?")
    worker = _read_app(worker_raw, "worker")
    live = None
    if revisions and isinstance(revisions.get("value"), list):
        live = [{"name": r.get("name"), "active": (r.get("properties") or {}).get("active") is True,
                 "traffic_weight": (r.get("properties") or {}).get("trafficWeight")}
                for r in revisions["value"]
                if (r.get("properties") or {}).get("active") or ((r.get("properties") or {}).get("trafficWeight") or 0) > 0]
    env = {k: {**v, "scope": "main"} for k, v in main["env"].items()}
    if worker:
        for k, v in worker["env"].items():
            env.setdefault(k, {**v, "scope": "worker-only"})
    ing = main["ingress"]
    exposure = ({"status": "unknown", "reason": "the container app has no ingress block"} if not ing else {
        "status": "ok", "source": "arm", "external": ing["external"], "allow_insecure": ing["allow_insecure"],
        "ip_restricted": ing["ip_restriction_count"] > 0,
        "client_cert_required": bool(ing["client_certificate_mode"]) and ing["client_certificate_mode"] != "ignore",
        "cors_allowed_origins": ing["cors_allowed_origins"],
        "internet_reachable": ing["external"] and ing["ip_restriction_count"] == 0,
        "evidence": "Azure ingress configuration"})
    return {
        "meta": {"collected_at": now_iso(), "source": source, "reader_scope": "container apps"},
        "azure": {"main": main, "worker": worker, "worker_present": worker is not None,
                  "worker_drift": _drift(main, worker), "active_revisions": live,
                  "multiple_active_revisions": bool(live and len(live) > 1)},
        "env": env,
        "inline_secret_vars": sorted(set(main["inline_secret_vars"] + (worker["inline_secret_vars"] if worker else []))),
        "exposure": exposure,
        "coverage": {"env": "full", "container_app_main": "full",
                     "container_app_worker": "full" if worker else "none",
                     "ingress": "full" if ing else "none", "secrets_values": "none",
                     "postgres_server": "none", "redis_server": "none", "diagnostic_settings": "none"},
    }


# --------------------------------------------------------------------------- sources
def collect_arm(sess: requests.Session, subscription: str, resource_group: str, app: str,
                worker_app: str | None = None, api_version: str = DEFAULT_API_VERSION) -> dict:
    token, how = arm_token()
    if not token:
        raise SystemExit("Azure: no credential available. Run `az login`, install azure-identity with "
                         "a service principal in the environment, set AZURE_ACCESS_TOKEN, or use "
                         "--azure-export with a file the client produced.")
    log.info("Azure: authenticated via %s", how)
    h = {"Authorization": f"Bearer {token}"}
    base = f"{ARM}/subscriptions/{subscription}/resourceGroups/{resource_group}/providers/Microsoft.App/containerApps"
    t = getattr(sess, "request_timeout", 30)

    def get(path):
        r = sess.get(f"{base}/{path}", params={"api-version": api_version}, headers=h, timeout=t)
        if r.status_code == 403:
            raise SystemExit(f"Azure: 403 on {path}. The identity needs Reader on the container app.")
        return r.json() if r.ok else None

    main = get(app)
    if not main:
        raise SystemExit(f"Azure: could not read container app '{app}'. Check names and api-version.")
    worker = get(worker_app) if worker_app else None
    if worker_app and not worker:
        log.warning("Azure: worker app '%s' not readable; drift controls will be not_assessed", worker_app)
    revisions = get(f"{app}/revisions")
    env = _envelope(main, worker, revisions, f"ARM (live, {how})")
    env["meta"]["auth"] = how
    return env


def collect_export(main_path: str, worker_path: str | None = None) -> dict:
    def load(p):
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        # `az containerapp list` returns an array; accept a single-element list too
        return data[0] if isinstance(data, list) and data else data
    return _envelope(load(main_path), load(worker_path) if worker_path else None, None,
                     f"offline az export ({Path(main_path).name})")


def parse_env_file(path: str) -> dict[str, str]:
    text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        if isinstance(data, list):  # docker inspect
            data = data[0] if data else {}
        if isinstance(data, dict) and "Config" in data:
            return dict(line.split("=", 1) for line in data["Config"].get("Env") or [] if "=" in line)
        if isinstance(data, dict):
            return {str(k): "" if v is None else str(v) for k, v in data.items()}
        raise SystemExit(f"{path}: unsupported JSON shape")
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line)
        line = re.sub(r"^-\s*", "", line)          # docker-compose list form: - KEY=value
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line:                            # docker-compose map form: KEY: value
            k, v = line.split(":", 1)
        else:
            continue
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def collect_env_file(path: str) -> dict:
    """A generic environment source for instances not hosted on Azure. There is no concept
    of a secret reference here: every value in the file is, by definition, plaintext."""
    raw = parse_env_file(path)
    env = {k: {"value": v, "secret_ref": None, "via_secret_ref": False, "scope": "main",
               "container": "env-file"} for k, v in raw.items()}
    # a *_FILE variable points at a mounted secret, which is the non-Azure equivalent of a secretRef
    for k in list(env):
        if k.endswith("_FILE") and k[:-5] not in env:
            env[k[:-5]] = {"value": None, "secret_ref": raw[k], "via_secret_ref": True,
                           "scope": "main", "container": "env-file"}
    inline = sorted(k for k, v in env.items()
                    if not v["via_secret_ref"] and SECRETISH.search(k) and v["value"]
                    and not k.endswith("_FILE"))
    log.info("env file: %d variables read from %s", len(env), Path(path).name)
    return {
        "meta": {"collected_at": now_iso(), "source": f"environment file ({Path(path).name})"},
        "azure": {"main": {"args": [], "command": [], "image": [], "env": env},
                  "worker": None, "worker_present": False, "worker_drift": [],
                  "active_revisions": None, "multiple_active_revisions": False},
        "env": env,
        "inline_secret_vars": inline,
        "exposure": {"status": "unknown", "reason": "no ingress configuration in an environment file"},
        "coverage": {"env": "full", "container_app_main": "none", "container_app_worker": "none",
                     "ingress": "none", "secrets_values": "full" if inline else "none",
                     "postgres_server": "none", "redis_server": "none", "diagnostic_settings": "none"},
    }


def empty() -> dict:
    """No platform source at all. Every environment-dependent control becomes not_assessed."""
    return {
        "meta": {"collected_at": now_iso(), "source": "none"},
        "azure": {"main": {"args": [], "command": [], "image": [], "env": {}}, "worker": None,
                  "worker_present": False, "worker_drift": [], "active_revisions": None,
                  "multiple_active_revisions": False},
        "env": {}, "inline_secret_vars": [],
        "exposure": {"status": "unknown", "reason": "no platform configuration source was provided"},
        "coverage": {"env": "none", "container_app_main": "none", "container_app_worker": "none",
                     "ingress": "none", "secrets_values": "none", "postgres_server": "none",
                     "redis_server": "none", "diagnostic_settings": "none"},
    }


def container_image(envelope: dict) -> str | None:
    imgs = ((envelope.get("azure") or {}).get("main") or {}).get("image") or []
    return imgs[0] if imgs else None
