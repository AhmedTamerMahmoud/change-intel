"""Where the dependency check gets its public data (roadmap item D3: mirrors and offline mode).

Defaults are the public services. A client that cannot reach them sets mirrors (environment variables, so they pass
into the engine container with `docker run -e`):

    CHANGE_INTEL_OSV_URL        an OSV-compatible API (`/v1/query`, `/v1/querybatch`)    default https://api.osv.dev
    CHANGE_INTEL_PYPI_URL       a mirror serving PyPI's JSON API (`/pypi/<name>/json`)   default https://pypi.org
    CHANGE_INTEL_NPM_REGISTRY   an npm registry (`/<name>`, `/<name>/<version>`)          default https://registry.npmjs.org
    CHANGE_INTEL_GITHUB_URL     where advisories' fix commits are fetched (git)          default https://github.com
    CHANGE_INTEL_ADVISORY_PACK  an offline advisory pack (advisory_pack.py): OSV queries are answered from it and
                                nothing is sent to an OSV service

Only the base address changes: what is sent (a package name and version) and how answers are read stay the same, so
the verdict rules do not change. A source that cannot be reached is an error, as before (`lookup_failed`, `unknown`).
"""

from __future__ import annotations

import os
import re

DEFAULTS = {
    "CHANGE_INTEL_OSV_URL": "https://api.osv.dev",
    "CHANGE_INTEL_PYPI_URL": "https://pypi.org",
    "CHANGE_INTEL_NPM_REGISTRY": "https://registry.npmjs.org",
    "CHANGE_INTEL_GITHUB_URL": "https://github.com",
}
_URL = re.compile(r"^https?://[^\s/?#]+(/[^\s?#]*)?$")


def base(name: str) -> str:
    """The configured base address (no trailing slash). A malformed value is an error, never silently ignored."""
    value = (os.environ.get(name) or "").strip() or DEFAULTS[name]
    if not _URL.match(value):
        raise ValueError(f"{name} is not an http(s) URL: {value[:80]!r}")
    return value.rstrip("/")


def osv(path: str) -> str:
    """`/v1/query` -> the OSV API address."""
    return base("CHANGE_INTEL_OSV_URL") + path


def pypi_json(name: str, version: str | None = None) -> str:
    return base("CHANGE_INTEL_PYPI_URL") + (f"/pypi/{name}/{version}/json" if version else f"/pypi/{name}/json")


def npm_meta(name: str, version: str | None = None) -> str:
    return base("CHANGE_INTEL_NPM_REGISTRY") + (f"/{name}/{version}" if version else f"/{name}")


def github_repo(owner_repo: str) -> str:
    return f"{base('CHANGE_INTEL_GITHUB_URL')}/{owner_repo}"


def advisory_pack_dir() -> str | None:
    return (os.environ.get("CHANGE_INTEL_ADVISORY_PACK") or "").strip() or None


def redact(url: str) -> str:
    """The address without a user name or password (`https://user:token@host` -> `https://***@host`): reports and
    PR comments must not carry a mirror's credentials."""
    return re.sub(r"^(https?://)[^/@]*@", r"\g<1>***@", url)


def describe() -> list[str]:
    """Notes for a report: every source that is not the default (credentials hidden)."""
    out = [f"{k} = {redact(base(k))}" for k in DEFAULTS if (os.environ.get(k) or "").strip()]
    if advisory_pack_dir():
        out.append(f"CHANGE_INTEL_ADVISORY_PACK = {advisory_pack_dir()}")
    return out
