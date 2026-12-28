"""Offline advisory pack (roadmap item D3): OSV's advisory data on disk, for clients that cannot reach api.osv.dev.

    change-intel advisory-pack build --out pack/ [--ecosystem PyPI --ecosystem npm]   # on a connected machine
    change-intel advisory-pack verify --pack pack/
    CHANGE_INTEL_ADVISORY_PACK=pack/ change-intel reach --all ...                    # in the client's pipeline

A pack is a folder: `manifest.json` and, per ecosystem, OSV's own export (`<ecosystem>.zip`, the `all.zip` OSV
publishes at https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip) with an index written at build
time (`<ecosystem>.index.json`: package name -> the export's entries that name it), so a query reads only the
advisories of its package (npm's export is over 200 MB). The manifest records when it was built, where from, and the
SHA-256 of every file; loading checks every hash, and a pack that does not match is an
error (so `reach` reports `lookup_failed`, as when the API cannot be reached). To ship a pack, sign the manifest
(`cosign sign-blob manifest.json`) and verify the signature before copying it in: the hashes then cover the rest.

The pack answers the two OSV API calls the engine makes, `/v1/query` (advisories for one package version) and
`/v1/querybatch` (ids per package version), the way the API does. Matching a version to an advisory reuses
depfix.is_affected (listed versions, ECOSYSTEM / SEMVER ranges), which counts a version it cannot order as affected:
where the pack and the API could disagree, the pack errs towards an advisory, never away from one. An ecosystem the
pack does not hold is an error, not "no advisories". Withdrawn advisories are left out, as the API does.

The pack's age is reported with every answer (`reach` adds it to its notes); how old a pack may be before its answers
stop counting is not decided here (that would change the review rule: an accuracy-plan step).
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .depfix import is_affected, norm

FORMAT = 1
EXPORT_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
ECOSYSTEMS = ("PyPI", "npm")          # what the dependency check reads today (depfix.REGISTRY)
MANIFEST = "manifest.json"


class PackError(Exception):
    """The pack is missing, damaged or cannot answer the question."""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _key(ecosystem: str, name: str) -> tuple[str, str]:
    return ecosystem.lower(), norm(name) if ecosystem.lower() == "pypi" else name


@dataclass
class Pack:
    path: Path
    built: str
    source: str
    ecosystems: list[str]
    index: dict[str, dict[str, list[str]]] = field(default_factory=dict)     # ecosystem (lower) -> name -> entries
    zips: dict[str, zipfile.ZipFile] = field(default_factory=dict)          # ecosystem (lower) -> the export

    def records(self, ecosystem: str, name: str) -> list[dict]:
        eco = ecosystem.lower()
        out = []
        for entry in self.index[eco].get(_key(ecosystem, name)[1], []):
            try:
                rec = json.loads(self.zips[eco].read(entry))
            except (KeyError, ValueError, zipfile.BadZipFile) as exc:
                raise PackError(f"{ecosystem}: cannot read {entry}: {exc}") from None
            if isinstance(rec, dict) and not rec.get("withdrawn"):
                out.append(rec)
        return out

    def age_days(self, now: datetime | None = None) -> float | None:
        try:
            t = datetime.fromisoformat(self.built.replace("Z", "+00:00"))
        except (ValueError, TypeError, AttributeError):
            return None
        if t.tzinfo is None:                 # a time without a zone: the pack writes UTC
            t = t.replace(tzinfo=timezone.utc)
        return ((now or datetime.now(timezone.utc)) - t).total_seconds() / 86400

    def describe(self) -> str:
        age = self.age_days()
        return (f"advisory data from the offline pack built {self.built} ({'?' if age is None else f'{age:.0f}'} days "
                f"old; {', '.join(self.ecosystems)})")

    def _vulns(self, ecosystem: str, name: str, version: str) -> list[dict]:
        if ecosystem.lower() not in {e.lower() for e in self.ecosystems}:
            raise PackError(f"the advisory pack has no {ecosystem} data")
        out = []
        for rec in self.records(ecosystem, name):
            affected = [a for a in rec.get("affected", [])
                        if (a.get("package") or {}).get("ecosystem", "").lower() == ecosystem.lower()
                        and _key(ecosystem, (a.get("package") or {}).get("name", "")) == _key(ecosystem, name)]
            for a in affected:
                ranges = [r.get("events", []) for r in a.get("ranges", []) or []
                          if r.get("type", "ECOSYSTEM") in ("ECOSYSTEM", "SEMVER")]
                versions = set(a.get("versions", []) or [])
                if not ranges and not versions:      # nothing to rule the version out: count it (fail closed)
                    out.append(rec)
                    break
                if is_affected(version, {"ranges": ranges, "versions": versions}):
                    out.append(rec)
                    break
        return out

    def answer(self, path: str, payload: dict | None) -> dict:
        """The OSV API's answer to `path` (`/v1/query` or `/v1/querybatch`) with `payload`."""
        if path == "/v1/query" and isinstance(payload, dict):
            pkg = payload.get("package") or {}
            return {"vulns": self._vulns(str(pkg.get("ecosystem", "")), str(pkg.get("name", "")),
                                         str(payload.get("version", "")))}
        if path == "/v1/querybatch" and isinstance(payload, dict):
            results = []
            for q in payload.get("queries", []):
                pkg = q.get("package") or {}
                vulns = self._vulns(str(pkg.get("ecosystem", "")), str(pkg.get("name", "")), str(q.get("version", "")))
                results.append({"vulns": [{"id": v.get("id"), "modified": v.get("modified")} for v in vulns]}
                               if vulns else {})
            return {"results": results}
        raise PackError(f"the advisory pack cannot answer {path}")


_CACHE: dict[tuple[str, str], Pack] = {}


def read_manifest(folder: str | Path) -> dict:
    folder = Path(folder)
    try:
        m = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackError(f"no readable {MANIFEST} in {folder}: {exc}") from None
    if not isinstance(m, dict) or m.get("format") != FORMAT or not isinstance(m.get("files"), dict) \
            or not m["files"]:
        raise PackError(f"{folder / MANIFEST} is not an advisory pack manifest (format {FORMAT})")
    return m


def verify(folder: str | Path) -> dict:
    """The manifest, after checking every file's SHA-256; PackError when anything is missing or different."""
    folder = Path(folder)
    m = read_manifest(folder)
    for eco, info in m["files"].items():
        info = info if isinstance(info, dict) else {}
        for fkey, hkey in (("file", "sha256"), ("index", "index_sha256")):
            name = str(info.get(fkey, ""))
            if not name or "/" in name or "\\" in name or name.startswith("."):
                raise PackError(f"{eco}: bad {fkey} name in the manifest")
            f = folder / name
            if not f.is_file():
                raise PackError(f"{eco}: {name} is missing")
            if _sha256(f) != str(info.get(hkey, "")).lower():
                raise PackError(f"{eco}: {name} does not match the manifest's SHA-256")
    return m


def load(folder: str | Path) -> Pack:
    """Verify and read a pack (cached per folder and manifest)."""
    folder = Path(folder)
    m = verify(folder)
    key = (str(folder.resolve()), json.dumps(m, sort_keys=True))
    if key in _CACHE:
        return _CACHE[key]
    pack = Pack(path=folder, built=str(m.get("built", "")), source=str(m.get("source", "")),
                ecosystems=sorted(m["files"]))
    for eco, info in m["files"].items():
        try:
            index = json.loads((folder / info["index"]).read_text(encoding="utf-8"))
            if not isinstance(index, dict):
                raise ValueError("not a mapping")
            pack.index[eco.lower()] = index
            pack.zips[eco.lower()] = zipfile.ZipFile(folder / info["file"])
        except (OSError, zipfile.BadZipFile, ValueError, KeyError) as exc:
            raise PackError(f"{eco}: cannot read the pack: {exc}") from None
    _CACHE.clear()
    _CACHE[key] = pack
    return pack


def build(out: str | Path, ecosystems: tuple[str, ...] | list[str] = ECOSYSTEMS, *, download=None,
          now: datetime | None = None) -> dict:
    """Download OSV's export of each ecosystem into `out` and write the manifest. `download(url) -> bytes` (tests)."""
    if download is None:
        import httpx

        def download(url: str) -> bytes:
            r = httpx.get(url, timeout=600, follow_redirects=True)
            r.raise_for_status()
            return r.content
    folder = Path(out)
    folder.mkdir(parents=True, exist_ok=True)
    files = {}
    for eco in ecosystems:
        url = EXPORT_URL.format(ecosystem=eco)
        data = download(url)
        index: dict[str, list[str]] = {}
        count = 0
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for entry in z.infolist():
                    if not entry.filename.endswith(".json"):
                        continue
                    count += 1
                    try:
                        rec = json.loads(z.read(entry))
                    except ValueError:
                        continue
                    affected = rec.get("affected", []) if isinstance(rec, dict) else []
                    for n in sorted({(a.get("package") or {}).get("name", "") for a in affected or []
                                     if (a.get("package") or {}).get("ecosystem", "").lower() == eco.lower()}):
                        if n:
                            index.setdefault(_key(eco, n)[1], []).append(entry.filename)
        except zipfile.BadZipFile:
            raise PackError(f"{eco}: {url} did not return a zip file") from None
        name, iname = f"{eco}.zip", f"{eco}.index.json"
        (folder / name).write_bytes(data)
        itext = json.dumps(index, sort_keys=True, separators=(",", ":"))
        (folder / iname).write_text(itext, encoding="utf-8")
        files[eco] = {"file": name, "sha256": hashlib.sha256(data).hexdigest(), "advisories": count, "url": url,
                      "index": iname, "index_sha256": hashlib.sha256(itext.encode("utf-8")).hexdigest(),
                      "packages": len(index)}
    manifest = {"format": FORMAT, "built": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "OSV ecosystem exports", "files": files}
    (folder / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="change-intel advisory-pack", description="offline advisory pack (OSV data)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="download OSV's exports into a pack folder (needs the internet)")
    b.add_argument("--out", required=True)
    b.add_argument("--ecosystem", action="append", choices=list(ECOSYSTEMS))
    v = sub.add_parser("verify", help="check a pack's files against its manifest and print its age")
    v.add_argument("--pack", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            m = build(args.out, tuple(args.ecosystem or ECOSYSTEMS))
            print(f"built {args.out}: " + ", ".join(f"{e} {i['advisories']} advisories" for e, i in m["files"].items()))
            return 0
        pack = load(args.pack)
        print(f"ok: {pack.describe()}; {sum(len(v) for v in pack.index.values())} packages with advisories")
        return 0
    except PackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
