"""Dependencies of dependencies, from lockfiles (plan step 3.4).

The manifest lists what the project asks for; the lockfile lists everything that gets installed, including the
packages those pull in. Most vulnerable code in a real project arrives that way. Read here, without any extra
library (the engine only depends on httpx):

  npm     package-lock.json / npm-shrinkwrap.json (lockfile v1, v2, v3), yarn.lock (classic and berry),
          pnpm-lock.yaml (v5 to v9)
  PyPI    poetry.lock, uv.lock, Pipfile.lock

Each package: {name, ecosystem, version, file, dev, parents}. `parents` are the names of the packages that require it
(as far as the lockfile says), so the report can show the chain from a direct dependency: `express > body-parser > qs`.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from pathlib import PurePosixPath

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
LOCK_NAMES = (*NPM_LOCKS, "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _pkg(name: str, eco: str, version: str, file: str, dev: bool, parents=()) -> dict:
    return {"name": name, "ecosystem": eco, "version": str(version).lstrip("=v").strip(), "file": file, "dev": dev,
            "parents": sorted(set(parents))}


# =========================================================================== npm

def _npm_lock(text: str, file: str) -> list[dict]:
    data = json.loads(text)
    out: dict[tuple[str, str], dict] = {}
    parents: dict[str, set[str]] = {}
    exact: dict[tuple[str, str], set[str]] = {}       # (name, version) -> parents, resolved like Node does
    if isinstance(data.get("packages"), dict):        # lockfile v2 / v3
        pk = data["packages"]

        def name_of(path: str) -> str | None:
            m = re.search(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)$", path)
            return m.group(1) if m else None

        def resolve(path: str, dep: str) -> str | None:
            """Where `require(dep)` from the package at `path` lands: its own node_modules, then each one above."""
            cur = path
            while True:
                cand = (cur + "/" if cur else "") + "node_modules/" + dep
                if cand in pk:
                    return cand
                if not cur:
                    return None
                cur = cur.rsplit("/node_modules/", 1)[0] if "/node_modules/" in cur else ""

        for path, info in pk.items():
            if not isinstance(info, dict):
                continue
            name = name_of(path)
            if path and (info.get("link") or not info.get("version") or not name):
                continue
            if name:
                out.setdefault((name, info["version"]), _pkg(name, "npm", info["version"], file,
                                                             bool(info.get("dev") or info.get("devOptional"))))
            for sect in ("dependencies", "optionalDependencies", "peerDependencies"):
                for child in (info.get(sect) or {}):
                    if name:
                        parents.setdefault(child, set()).add(name)
                    target = resolve(path, child)
                    if target and isinstance(pk.get(target), dict) and pk[target].get("version") and name:
                        exact.setdefault((child, pk[target]["version"]), set()).add(name)
    else:                                             # lockfile v1: nested "dependencies"
        def walk(deps: dict, parent: str | None) -> None:
            for name, info in (deps or {}).items():
                if not isinstance(info, dict) or not info.get("version"):
                    continue
                out.setdefault((name, info["version"]), _pkg(name, "npm", info["version"], file, bool(info.get("dev"))))
                for child in (info.get("requires") or {}):
                    parents.setdefault(child, set()).add(name)
                if parent:
                    parents.setdefault(name, set()).add(parent)
                walk(info.get("dependencies"), name)
        walk(data.get("dependencies"), None)
    for (n, v), p in out.items():
        p["parents"] = sorted(exact[(n, v)] if (n, v) in exact else parents.get(n, ()))
    return list(out.values())


_YARN_HEAD = re.compile(r'^(?!\s)("?)(.+?)\1:\s*$')


def _yarn_lock(text: str, file: str) -> list[dict]:
    out: list[dict] = []
    parents: dict[str, set[str]] = {}
    block_names: list[str] = []
    version = None
    in_deps = False

    def flush() -> None:
        if block_names and version:
            for n in sorted(set(block_names)):
                out.append(_pkg(n, "npm", version, file, False))

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        h = _YARN_HEAD.match(line)
        if h:
            flush()
            block_names, version, in_deps = [], None, False
            for spec in h.group(2).split(","):
                spec = spec.strip().strip('"')
                m = re.match(r"^(@?[^@\s]+)@", spec)
                if m and m.group(1) != "__metadata":
                    block_names.append(m.group(1))
            continue
        s = line.strip()
        v = re.match(r'^version:?\s+"?([^"\s]+)"?', s)
        if v and line.startswith("  ") and not line.startswith("    "):
            version = v.group(1)
            in_deps = False
            continue
        if re.match(r"^(dependencies|optionalDependencies|peerDependencies):\s*$", s):
            in_deps = True
            continue
        if in_deps and line.startswith("    "):
            m = re.match(r'^"?(@?[^"\s:]+)"?:?\s', s + " ")
            if m:
                for n in block_names:
                    parents.setdefault(m.group(1), set()).add(n)
        elif not line.startswith("    "):
            in_deps = False
    flush()
    for p in out:
        p["parents"] = sorted(parents.get(p["name"], ()))
    return out


def _pnpm_lock(text: str, file: str) -> list[dict]:
    """pnpm-lock.yaml without a YAML parser: package keys under `packages:` / `snapshots:` and their dependencies."""
    out: dict[tuple[str, str], dict] = {}
    parents: dict[str, set[str]] = {}
    section = None
    current: list[str] = []
    in_deps = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            section = line.rstrip(":").strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        if re.match(r"^  \S", line):           # a package key: /a@1.0.0, a@1.0.0(peer@2), /a/1.0.0, '@s/b@2.0.0'
            km = re.match(r"""^\s*(['"]?)(.+?)\1:(?:\s|$)""", line)
            key = (km.group(2) if km else line.strip()).lstrip("/")
            key = re.sub(r"\(.*$", "", key)
            m = re.match(r"^(@?[^@/]+(?:/[^@/]+)?)[@/](\d[^/@()_]*)", key)
            current = []
            in_deps = False
            if m:
                name, version = m.group(1), m.group(2)
                dev = False
                out.setdefault((name, version), _pkg(name, "npm", version, file, dev))
                current = [name]
            continue
        s = line.strip()
        if re.match(r"^(dependencies|optionalDependencies):\s*$", s):
            in_deps = True
            continue
        if line.startswith("      ") and in_deps:
            m = re.match(r"^'?(@?[^':\s]+)'?:", s)
            if m:
                for n in current:
                    parents.setdefault(m.group(1), set()).add(n)
        elif re.match(r"^    \S", line):
            in_deps = False
            if s.startswith("dev: true"):
                for (n, v), p in out.items():
                    if n in current:
                        p["dev"] = True
    for p in out.values():
        p["parents"] = sorted(parents.get(p["name"], ()))
    return list(out.values())


# =========================================================================== PyPI

def _poetry_lock(text: str, file: str) -> list[dict]:
    data = tomllib.loads(text)
    out, parents = [], {}
    for p in data.get("package") or []:
        if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
            continue
        for child in (p.get("dependencies") or {}):
            parents.setdefault(norm(child), set()).add(p["name"])
        out.append(_pkg(p["name"], "pypi", p["version"], file, p.get("category") == "dev"))
    for p in out:
        p["parents"] = sorted(parents.get(norm(p["name"]), ()))
    return out


def _uv_lock(text: str, file: str) -> list[dict]:
    data = tomllib.loads(text)
    out, parents = [], {}
    for p in data.get("package") or []:
        if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
            continue
        src = p.get("source") or {}
        if isinstance(src, dict) and (src.get("editable") or src.get("virtual") or src.get("directory")):
            continue                     # the project itself or a local path, not a published package
        for d in p.get("dependencies") or []:
            if isinstance(d, dict) and d.get("name"):
                parents.setdefault(norm(d["name"]), set()).add(p["name"])
        out.append(_pkg(p["name"], "pypi", p["version"], file, False))
    # the project's own entry names its direct dependencies: they are parents of nothing but count as roots
    for p in data.get("package") or []:
        src = (p or {}).get("source") or {}
        if isinstance(src, dict) and (src.get("editable") or src.get("virtual")):
            for d in p.get("dependencies") or []:
                if isinstance(d, dict) and d.get("name"):
                    parents.setdefault(norm(d["name"]), set()).add("(project)")
    for p in out:
        p["parents"] = sorted(set(parents.get(norm(p["name"]), ())) - {"(project)"})
    return out


def _pipfile_lock(text: str, file: str) -> list[dict]:
    data = json.loads(text)
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            v = (info or {}).get("version", "") if isinstance(info, dict) else ""
            if v.startswith("=="):
                out.append(_pkg(name, "pypi", v[2:], file, dev))
    return out


PARSERS = {"package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
           "pnpm-lock.yaml": _pnpm_lock, "poetry.lock": _poetry_lock, "uv.lock": _uv_lock,
           "Pipfile.lock": _pipfile_lock}


def parse(name: str, text: str, file: str) -> tuple[list[dict], str | None]:
    """(packages, problem). A lockfile that does not parse is reported, never guessed."""
    try:
        return PARSERS[name](text, file), None
    except (ValueError, KeyError, TypeError, AttributeError, tomllib.TOMLDecodeError) as exc:
        return [], f"{file}: could not read the lockfile ({type(exc).__name__})"


def via(entry: dict | str, packages: list[dict], direct: set[str], limit: int = 6) -> str | None:
    """The shortest chain from a direct dependency to a package (`express > body-parser > qs`), or None. `entry` is
    the package (its own `parents` are the first step: npm lockfiles know the exact parent of each copy), or a name."""
    parents: dict[str, set[str]] = {}
    for p in packages:
        parents.setdefault(norm(p["name"]), set()).update(norm(x) for x in p.get("parents", []))
    display = {norm(p["name"]): p["name"] for p in packages}
    name = entry if isinstance(entry, str) else entry["name"]
    first = None if isinstance(entry, str) else {norm(x) for x in entry.get("parents", [])}
    start = norm(name)
    queue: deque[list[str]] = deque([[start]])
    seen = {start}
    while queue:
        chain = queue.popleft()
        if len(chain) > limit:
            break
        step = first if len(chain) == 1 and first is not None else parents.get(chain[-1], ())
        for par in sorted(step):
            if par in seen:
                continue
            if par in direct:
                return " > ".join(display.get(x, x) for x in reversed([*chain, par]))
            seen.add(par)
            queue.append([*chain, par])
    return None


def is_lockfile(path: str) -> bool:
    return PurePosixPath(path).name in LOCK_NAMES
