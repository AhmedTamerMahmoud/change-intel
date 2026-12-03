"""Roadmap item D3: mirrors (sources.py) and the offline advisory pack (advisory_pack.py)."""

from __future__ import annotations

import io
import json
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from change_intel import advisory_pack, cli, depfix, sources
from change_intel.advisory_pack import PackError
from change_intel.reachability import analyze_all

YAML = {"id": "GHSA-8q59-q68h-6hv4", "modified": "2024-01-01T00:00:00Z", "summary": "Improper Input Validation in PyYAML",
        "details": "PyYAML before 5.4 runs arbitrary code when it processes untrusted YAML through the full_load "
                   "method or with the FullLoader loader.",
        "affected": [{"package": {"name": "PyYAML", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]}
LISTED = {"id": "PYSEC-listed", "affected": [{"package": {"name": "flask", "ecosystem": "PyPI"},
                                              "versions": ["2.2.0", "2.2.1"]}]}
BARE = {"id": "PYSEC-bare", "affected": [{"package": {"name": "bare-lib", "ecosystem": "PyPI"}}]}
WITHDRAWN = {"id": "PYSEC-gone", "withdrawn": "2024-02-01T00:00:00Z",
             "affected": [{"package": {"name": "flask", "ecosystem": "PyPI"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
LODASH = {"id": "GHSA-lodash", "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                                             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"},
                                                                                      {"fixed": "4.17.21"}]}]}]}
BUILT = datetime(2026, 12, 1, tzinfo=timezone.utc)


def export(*records) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
        z.writestr("README.txt", "not an advisory")
    return buf.getvalue()


EXPORTS = {"PyPI": export(YAML, LISTED, BARE, WITHDRAWN), "npm": export(LODASH)}


def fake_download(url: str) -> bytes:
    eco = url.split("/")[-2]
    return EXPORTS[eco]


@pytest.fixture
def pack(tmp_path):
    folder = tmp_path / "pack"
    advisory_pack.build(folder, download=fake_download, now=BUILT)
    return folder


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in (*sources.DEFAULTS, "CHANGE_INTEL_ADVISORY_PACK"):
        monkeypatch.delenv(k, raising=False)
    advisory_pack._CACHE.clear()


def query(p, eco, name, version):
    return [v["id"] for v in advisory_pack.load(p).answer(
        "/v1/query", {"version": version, "package": {"name": name, "ecosystem": eco}})["vulns"]]


# --------------------------------------------------------------------------- the pack

def test_build_writes_a_manifest_with_hashes(pack):
    m = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    assert m["format"] == 1 and m["built"] == "2026-12-01T00:00:00Z"
    assert m["files"]["PyPI"]["advisories"] == 4 and m["files"]["npm"]["advisories"] == 1   # README not counted
    assert m["files"]["PyPI"]["url"] == "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
    assert advisory_pack.verify(pack) == m


def test_query_answers_like_the_api(pack):
    assert query(pack, "PyPI", "pyyaml", "5.3.1") == ["GHSA-8q59-q68h-6hv4"]     # name normalised (PyYAML)
    assert query(pack, "PyPI", "PyYAML", "5.4") == []                            # fixed
    assert query(pack, "PyPI", "flask", "2.2.1") == ["PYSEC-listed"]             # listed version; withdrawn left out
    assert query(pack, "PyPI", "flask", "2.3.0") == []
    assert query(pack, "PyPI", "bare-lib", "1.0") == ["PYSEC-bare"]              # nothing rules it out: counted
    assert query(pack, "npm", "lodash", "4.17.20") == ["GHSA-lodash"]
    assert query(pack, "npm", "Lodash", "4.17.20") == []                        # npm names are not normalised
    assert query(pack, "PyPI", "pyyaml", "6.0b1") == ["GHSA-8q59-q68h-6hv4"]     # cannot order it: fail closed


def test_querybatch_shape(pack):
    r = advisory_pack.load(pack).answer("/v1/querybatch", {"queries": [
        {"package": {"name": "pyyaml", "ecosystem": "PyPI"}, "version": "5.3.1"},
        {"package": {"name": "pyyaml", "ecosystem": "PyPI"}, "version": "6.0.1"}]})
    assert r == {"results": [{"vulns": [{"id": "GHSA-8q59-q68h-6hv4", "modified": "2024-01-01T00:00:00Z"}]}, {}]}


def test_an_ecosystem_the_pack_lacks_is_an_error_not_no_advisories(tmp_path):
    folder = tmp_path / "pypi-only"
    advisory_pack.build(folder, ["PyPI"], download=fake_download, now=BUILT)
    with pytest.raises(PackError, match="no npm data"):
        query(folder, "npm", "lodash", "4.17.20")
    with pytest.raises(PackError, match="cannot answer"):
        advisory_pack.load(folder).answer("/v1/vulns/X", None)


@pytest.mark.parametrize("damage", ["tamper", "delete", "manifest", "path", "index"])
def test_a_damaged_pack_is_refused(pack, damage):
    if damage == "tamper":
        (pack / "PyPI.zip").write_bytes(export(LISTED))          # an export without the PyYAML advisory
    elif damage == "delete":
        (pack / "npm.zip").unlink()
    elif damage == "index":                                      # hide PyYAML's advisory from the index
        (pack / "PyPI.index.json").write_text(json.dumps({"flask": ["PYSEC-listed.json"]}), encoding="utf-8")
    elif damage == "manifest":
        (pack / "manifest.json").write_text("{}", encoding="utf-8")
    else:
        m = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
        m["files"]["PyPI"]["file"] = "../PyPI.zip"
        (pack / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    with pytest.raises(PackError):
        advisory_pack.load(pack)


def test_age(pack):
    p = advisory_pack.load(pack)
    assert round(p.age_days(datetime(2026, 12, 11, tzinfo=timezone.utc))) == 10
    assert "offline pack built 2026-12-01T00:00:00Z" in p.describe() and "PyPI, npm" in p.describe()


def test_build_refuses_a_non_zip(tmp_path):
    with pytest.raises(PackError, match="did not return a zip"):
        advisory_pack.build(tmp_path / "p", ["PyPI"], download=lambda url: b"<html>", now=BUILT)


# --------------------------------------------------------------------------- the engine uses it

def test_http_answers_osv_from_the_pack_and_sends_nothing(pack, monkeypatch):
    import httpx

    def no_network(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(httpx, "post", no_network)
    monkeypatch.setattr(httpx, "get", no_network)
    monkeypatch.setenv("CHANGE_INTEL_ADVISORY_PACK", str(pack))
    r = depfix._http("https://api.osv.dev/v1/query", {"version": "5.3.1", "package": {"name": "pyyaml",
                                                                                      "ecosystem": "PyPI"}})
    assert [v["id"] for v in r["vulns"]] == ["GHSA-8q59-q68h-6hv4"]
    with pytest.raises(AssertionError, match="network used"):      # anything else is not the pack's
        depfix._http("https://pypi.org/pypi/pyyaml/json")


def make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    return tmp_path


def test_reach_all_offline_with_the_pack(pack, tmp_path, monkeypatch):
    monkeypatch.setenv("CHANGE_INTEL_ADVISORY_PACK", str(pack))
    repo = make_repo(tmp_path / "repo", {
        "requirements.txt": "PyYAML==5.3.1\nflask==3.1.3\n",
        "app.py": "import yaml\n\ndef cfg(t):\n    return yaml.load(t, Loader=yaml.FullLoader)\n"})
    r = analyze_all(repo, fix_commits=False)
    assert r["status"] == "ok" and [(p["package"], p["verdict"]) for p in r["packages"]] == [("PyYAML", "reachable")]
    assert any("offline pack built 2026-12-01" in n for n in r["notes"])
    assert any("CHANGE_INTEL_ADVISORY_PACK" in n for n in r["notes"])


def test_reach_all_with_a_damaged_pack_is_lookup_failed(pack, tmp_path, monkeypatch):
    (pack / "PyPI.zip").write_bytes(b"x")
    monkeypatch.setenv("CHANGE_INTEL_ADVISORY_PACK", str(pack))
    repo = make_repo(tmp_path / "repo", {"requirements.txt": "PyYAML==5.3.1\n"})
    r = analyze_all(repo, fix_commits=False)
    assert r["status"] == "lookup_failed" and any("offline advisory pack" in n and "SHA-256" in n for n in r["notes"])


# --------------------------------------------------------------------------- mirrors

def test_mirror_addresses(monkeypatch):
    assert sources.osv("/v1/query") == "https://api.osv.dev/v1/query"
    assert sources.pypi_json("pyyaml", "5.3.1") == "https://pypi.org/pypi/pyyaml/5.3.1/json"
    assert sources.npm_meta("@scope/x") == "https://registry.npmjs.org/@scope/x"
    assert sources.github_repo("yaml/pyyaml") == "https://github.com/yaml/pyyaml"
    assert sources.describe() == []
    monkeypatch.setenv("CHANGE_INTEL_OSV_URL", "https://osv.mirror.example/")
    monkeypatch.setenv("CHANGE_INTEL_PYPI_URL", "https://art.example/artifactory/api/pypi/pypi-remote")
    monkeypatch.setenv("CHANGE_INTEL_NPM_REGISTRY", "https://art.example/artifactory/api/npm/npm-remote")
    monkeypatch.setenv("CHANGE_INTEL_GITHUB_URL", "https://git.example/github-mirror")
    assert sources.osv("/v1/querybatch") == "https://osv.mirror.example/v1/querybatch"
    assert sources.pypi_json("pyyaml") == "https://art.example/artifactory/api/pypi/pypi-remote/pypi/pyyaml/json"
    assert sources.npm_meta("lodash", "4.17.20") == "https://art.example/artifactory/api/npm/npm-remote/lodash/4.17.20"
    assert sources.github_repo("a/b") == "https://git.example/github-mirror/a/b"
    assert len(sources.describe()) == 4


def test_reports_never_show_mirror_credentials(monkeypatch):
    monkeypatch.setenv("CHANGE_INTEL_PYPI_URL", "https://ci-bot:s3cr3t-token@art.example/api/pypi/remote")
    assert sources.pypi_json("x") == "https://ci-bot:s3cr3t-token@art.example/api/pypi/remote/pypi/x/json"
    notes = " ".join(sources.describe())
    assert "s3cr3t" not in notes and "ci-bot" not in notes and "https://***@art.example/api/pypi/remote" in notes


@pytest.mark.parametrize("bad", ["ftp://x", "osv.example", "https://x y", "https://x/?q=1"])
def test_a_malformed_mirror_is_an_error(monkeypatch, bad):
    monkeypatch.setenv("CHANGE_INTEL_OSV_URL", bad)
    with pytest.raises(ValueError, match="CHANGE_INTEL_OSV_URL"):
        sources.osv("/v1/query")


def test_engine_calls_go_to_the_mirror(monkeypatch):
    monkeypatch.setenv("CHANGE_INTEL_OSV_URL", "https://osv.mirror.example")
    monkeypatch.setenv("CHANGE_INTEL_PYPI_URL", "https://pypi.mirror.example")
    seen = []

    def fetch(url, payload=None):
        seen.append(url)
        return {"vulns": []} if "osv" in url else {"releases": {}}
    depfix.osv_advisories("pypi", "pyyaml", "5.3.1", fetch)
    depfix.candidate_versions("pypi", "pyyaml", "5.3.1", fetch=fetch)
    assert seen[0] == "https://osv.mirror.example/v1/query"
    assert seen[-1] == "https://pypi.mirror.example/pypi/pyyaml/json"


# --------------------------------------------------------------------------- CLI

def test_cli_verify(pack, capsys):
    assert cli.main(["advisory-pack", "verify", "--pack", str(pack)]) == 0
    assert "ok: advisory data from the offline pack" in capsys.readouterr().out
    (pack / "npm.zip").write_bytes(b"x")
    assert cli.main(["advisory-pack", "verify", "--pack", str(pack)]) == 2
    assert "does not match" in capsys.readouterr().err
