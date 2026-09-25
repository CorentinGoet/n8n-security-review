"""Shared plumbing: HTTP session, logging, file helpers, catalog/policy loading."""
from __future__ import annotations

import json
import logging
import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

DATA_DIR = Path(__file__).parent / "data"
USER_AGENT = "n8n-security-review/1.0 (+configuration audit)"

log = logging.getLogger("n8naudit")


def setup_logging(verbose: bool = False, logfile: Path | None = None) -> None:
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S")
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    log.handlers = [logging.StreamHandler()] + ([logging.FileHandler(logfile, encoding="utf-8")] if logfile else [])
    for h in log.handlers:
        h.setFormatter(fmt)


def session(ca_bundle: str | None = None, timeout: int = 30) -> requests.Session:
    """A session with bounded retries on transient failures only.

    TLS verification is never disabled. For an instance behind a private CA, pass the
    CA bundle instead — the tool audits TLS hygiene and should not practise the opposite.
    """
    s = requests.Session()
    retry = Retry(total=3, backoff_factor=1.0, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=frozenset({"GET", "POST", "PUT", "PATCH"}),
                  respect_retry_after_header=True, raise_on_status=False)
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.mount("http://", HTTPAdapter(max_retries=retry))
    s.headers["User-Agent"] = USER_AGENT
    if ca_bundle:
        s.verify = ca_bundle
    s.request_timeout = timeout  # type: ignore[attr-defined]
    return s


def load_json(path: Path | str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: Path | str, data: Any) -> None:
    """Owner-only, atomic. Collected data and results may hold live secrets."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False, default=str)
    os.replace(tmp, path)
    restrict(path)


def restrict(path: Path | str) -> None:
    """Owner-only permissions. Collected data holds full workflow definitions, which may
    contain live secrets, so it must not be readable by other local users."""
    try:
        p = Path(path)
        os.chmod(p, stat.S_IRWXU if p.is_dir() else (stat.S_IRUSR | stat.S_IWUSR))
    except OSError:
        pass  # best effort on filesystems without POSIX modes


def load_catalog(path: str | None = None) -> dict:
    cat = load_json(path or DATA_DIR / "catalog.json")
    if not cat.get("controls"):
        raise SystemExit("catalog has no controls — refusing to run, an empty catalog scores 100%")
    return cat


def load_policy(path: str | None = None) -> dict:
    pol = load_json(path or DATA_DIR / "policy.json")
    for k in ("severity", "scoring", "thresholds"):
        if k not in pol:
            raise SystemExit(f"policy is missing '{k}'")
    return pol


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def days_since(value: Any) -> int | None:
    ts = parse_ts(value)
    return None if ts is None else (datetime.now(timezone.utc) - ts).days
