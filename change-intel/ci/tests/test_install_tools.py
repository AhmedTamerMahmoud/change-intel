"""ci/install_tools.py and ci/tools.lock.toml: pinned, verified, nothing runs before the hash matches."""

from __future__ import annotations

import hashlib
import io
import re
import tarfile

import pytest

import install_tools as it


def file_url(p) -> str:
    return p.resolve().as_uri()


def test_lock_entries_are_pinned():
    lock = it.load_lock()
    assert {"gitleaks", "trivy", "actionlint", "osv-scanner", "hadolint", "semgrep", "checkov", "zizmor", "zap", "bandit"} <= set(lock)
    for name, spec in lock.items():
        kind = spec["kind"]
        if kind == "binary":
            assert spec["url"].startswith("https://github.com/"), name
            assert re.fullmatch(r"[0-9a-f]{64}", spec["sha256"]), name
            assert spec["version"] in spec["url"], name
        elif kind == "pypi":
            assert re.fullmatch(r"\d+\.\d+\.\d+", spec["version"]), name
        elif kind == "docker":
            assert re.search(r"@sha256:[0-9a-f]{64}$", spec["image"]), name
        else:
            pytest.fail(f"{name}: unknown kind {kind}")


def test_binary_install_verifies_hash(tmp_path):
    src = tmp_path / "tool-bin"
    src.write_bytes(b"#!/bin/sh\necho hi\n")
    dest = tmp_path / "bin"
    dest.mkdir()
    spec = {"url": file_url(src), "sha256": hashlib.sha256(src.read_bytes()).hexdigest()}
    path = it.install_binary("tool", spec, dest)
    assert path.read_bytes() == src.read_bytes()


def test_hash_mismatch_installs_nothing(tmp_path):
    src = tmp_path / "tool-bin"
    src.write_bytes(b"evil")
    dest = tmp_path / "bin"
    dest.mkdir()
    with pytest.raises(it.InstallError, match="SHA-256 mismatch"):
        it.install_binary("tool", {"url": file_url(src), "sha256": "0" * 64}, dest)
    assert list(dest.iterdir()) == []


def make_tar(tmp_path, members: dict[str, bytes], symlink: str | None = None):
    p = tmp_path / "t.tar.gz"
    with tarfile.open(p, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo(symlink)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
    return p


def test_tar_member_extracted(tmp_path):
    arc = make_tar(tmp_path, {"README.md": b"x", "trivy": b"BIN", "../../escape": b"no"})
    dest = tmp_path / "bin"
    dest.mkdir()
    spec = {"url": file_url(arc), "sha256": hashlib.sha256(arc.read_bytes()).hexdigest(), "archive": "tar.gz",
            "member": "trivy"}
    assert it.install_binary("trivy", spec, dest).read_bytes() == b"BIN"
    assert sorted(p.name for p in dest.iterdir()) == ["trivy"]


def test_tar_symlink_member_refused(tmp_path):
    arc = make_tar(tmp_path, {}, symlink="trivy")
    dest = tmp_path / "bin"
    dest.mkdir()
    spec = {"url": file_url(arc), "sha256": hashlib.sha256(arc.read_bytes()).hexdigest(), "archive": "tar.gz"}
    with pytest.raises(it.InstallError, match="not a regular file"):
        it.install_binary("trivy", spec, dest)


def test_missing_member(tmp_path):
    arc = make_tar(tmp_path, {"other": b"x"})
    spec = {"url": file_url(arc), "sha256": hashlib.sha256(arc.read_bytes()).hexdigest(), "archive": "tar.gz"}
    with pytest.raises(it.InstallError, match="not found"):
        it.install_binary("trivy", spec, tmp_path)


def test_plain_http_refused(tmp_path):
    with pytest.raises(it.InstallError, match="non-https"):
        it.download("http://example.com/x", tmp_path / "x")


def test_pypi_and_docker_commands():
    calls = []
    it.install_pypi("semgrep", {"package": "semgrep", "version": "1.2.3"}, runner=lambda c, check: calls.append(c))
    it.install_docker("zap", {"image": "img@sha256:" + "a" * 64}, runner=lambda c, check: calls.append(c))
    assert calls == [["uv", "tool", "install", "--force", "semgrep==1.2.3"],
                     ["docker", "pull", "--quiet", "img@sha256:" + "a" * 64]]
    with pytest.raises(it.InstallError):
        it.install_docker("zap", {"image": "img:latest"}, runner=lambda c, check: None)
    with pytest.raises(it.InstallError):
        it.install_pypi("x", {}, runner=lambda c, check: None)


def test_tools_for_tests():
    assert it.tools_for_tests(["ci_actionlint_zizmor", "sca_trivy", "sca_trivy_all"]) == ["actionlint", "zizmor", "trivy"]
    assert it.tools_for_tests(["authz_two_user_tests"]) == []
    with pytest.raises(it.InstallError):
        it.tools_for_tests(["nope"])


def test_cli_unknown_tool(tmp_path, capsys):
    assert it.main(["--dest", str(tmp_path), "not-a-tool"]) == 1
    assert "not in tools.lock.toml" in capsys.readouterr().err


def test_cli_nothing_to_install_writes_path(tmp_path, capsys):
    gh_path = tmp_path / "gh_path"
    assert it.main(["--dest", str(tmp_path / "d"), "--for-test", "authz_two_user_tests", "--github-path", str(gh_path)]) == 0
    assert gh_path.read_text().strip().endswith("d")


def test_named_tools_need_no_catalogue(tmp_path, capsys):
    # engine-image.yml publish job: sparse checkout of ci/ only, so policy/tests.toml is absent
    missing = str(tmp_path / "no-such-catalogue.toml")
    assert it.tools_for_tests([], missing) == []
    assert it.main(["--dest", str(tmp_path / "d"), "--catalogue", missing, "not-a-tool"]) == 1
    assert "not in tools.lock.toml" in capsys.readouterr().err


def test_cli_list(capsys):
    assert it.main(["--list"]) == 0
    assert "trivy" in capsys.readouterr().out


def test_bandit_is_pinned_with_the_sarif_extra():
    spec = it.load_lock()["bandit"]
    assert spec["kind"] == "pypi" and spec["package"] == "bandit[sarif]"
    calls = []
    it.install_pypi("bandit", spec, runner=lambda c, check: calls.append(c))
    assert calls == [["uv", "tool", "install", "--force", f"bandit[sarif]=={spec['version']}"]]
    assert it.tools_for_tests(["sast_bandit"]) == ["bandit"]
