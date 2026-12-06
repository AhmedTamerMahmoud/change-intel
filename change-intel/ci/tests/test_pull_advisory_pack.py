"""ci/pull_advisory_pack.py with docker / cosign replaced by a fake: what it runs, and every refusal."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import pull_advisory_pack as pap

ENGINE = "ghcr.io/ahmedtamermahmoud/change-intel@sha256:" + "a" * 64
PACK = "ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack"
DIGEST = PACK + "@sha256:" + "b" * 64


def manifest(folder: Path, built: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_text(json.dumps({"format": 1, "built": built, "files": {}}), encoding="utf-8")
    (folder / "PyPI.zip").write_text(built, encoding="utf-8")


class Fake:
    """docker / cosign: `docker cp` writes a pack built at `built`; `fail` names a step that fails."""

    def __init__(self, built: str = "2026-12-07T03:20:00Z", fail: str = "", digests: str | None = None,
                 has_manifest: bool = True):
        self.built, self.fail, self.has_manifest = built, fail, has_manifest
        self.digests = DIGEST + "\n" if digests is None else digests
        self.calls: list[list[str]] = []

    def __call__(self, cmd, *, capture=False):
        self.calls.append(cmd)
        step = " ".join(cmd[:2])
        if self.fail and step == self.fail:
            raise pap.PullError(f"{step} failed")
        if step == "docker inspect":
            return self.digests
        if step == "docker cp":
            dest = Path(cmd[3])
            if not dest.parent.is_dir():                         # what docker cp does
                raise pap.PullError(f'invalid output path: directory "{dest.parent}" does not exist')
            if self.has_manifest:
                manifest(dest, self.built)
            else:
                dest.mkdir(parents=True)
        return ""


@pytest.fixture
def fake(monkeypatch):
    def make(**kw):
        f = Fake(**kw)
        monkeypatch.setattr(pap, "run", f)
        return f
    return make


def pull(dest, **kw):
    return pap.pull(dest, image=kw.pop("image", PACK + ":latest"), engine_image=kw.pop("engine_image", ENGINE),
                    identity=pap.IDENTITY, **kw)


def test_first_pull_verifies_then_swaps_in(tmp_path, fake):
    f = fake()
    dest = tmp_path / "pack"
    msg = pull(dest)
    assert pap.built(dest).isoformat().startswith("2026-12-07T03:20")
    assert not (tmp_path / "pack.new").exists() and not (tmp_path / "pack.old").exists()
    steps = [" ".join(c[:2]) for c in f.calls]
    assert steps == ["docker pull", "docker inspect", "cosign verify", "docker create", "docker cp", "docker rm",
                     "docker run"]
    verify = f.calls[2]
    assert verify[2] == DIGEST                                   # the signature is checked on the digest, not the tag
    assert verify[verify.index("--certificate-identity") + 1] == pap.IDENTITY
    assert f.calls[3][-2] == DIGEST                              # and the files come from that same digest
    run = f.calls[-1]
    assert ENGINE in run and run[run.index(ENGINE) + 1:] == ["advisory-pack", "verify", "--pack", "/pack"]
    assert any(a.endswith("pack.new:/pack:ro") for a in run)
    assert DIGEST in msg


def test_dest_in_a_folder_that_does_not_exist_yet(tmp_path, fake):
    """A fresh runner: neither the pack folder nor its parent exists (the 5 Dec publish run failed here)."""
    fake()
    dest = tmp_path / "client" / "advisory-pack"
    pull(dest)
    assert (dest / "manifest.json").is_file()


def test_newer_pack_replaces_the_old_one(tmp_path, fake):
    dest = tmp_path / "pack"
    manifest(dest, "2026-11-30T03:20:00Z")
    fake(built="2026-12-07T03:20:00Z")
    pull(dest)
    assert (dest / "PyPI.zip").read_text(encoding="utf-8") == "2026-12-07T03:20:00Z"


def test_older_pack_is_refused_unless_allowed(tmp_path, fake):
    dest = tmp_path / "pack"
    manifest(dest, "2026-12-07T03:20:00Z")
    fake(built="2026-11-30T03:20:00Z")
    with pytest.raises(pap.PullError, match="older than the one in place"):
        pull(dest)
    assert (dest / "PyPI.zip").read_text(encoding="utf-8") == "2026-12-07T03:20:00Z"
    assert not (tmp_path / "pack.new").exists()
    pull(dest, allow_older=True)
    assert (dest / "PyPI.zip").read_text(encoding="utf-8") == "2026-11-30T03:20:00Z"


@pytest.mark.parametrize("step", ["docker pull", "cosign verify", "docker cp", "docker run"])
def test_any_failed_step_leaves_the_pack_in_place(tmp_path, fake, step):
    dest = tmp_path / "pack"
    manifest(dest, "2026-11-30T03:20:00Z")
    f = fake(fail=step)
    with pytest.raises(pap.PullError):
        pull(dest)
    assert pap.built(dest).isoformat().startswith("2026-11-30")
    assert not (tmp_path / "pack.new").exists()
    if step == "cosign verify":                                 # nothing is copied out before the signature checks
        assert not any(c[:2] == ["docker", "create"] for c in f.calls)
    if step == "docker cp":
        assert any(c[:2] == ["docker", "rm"] for c in f.calls)   # the container is removed anyway


def test_no_digest_or_another_repositorys_digest_is_refused(tmp_path, fake):
    fake(digests="")
    with pytest.raises(pap.PullError, match="no registry digest"):
        pull(tmp_path / "pack")
    fake(digests="evil.example/change-intel-advisory-pack@sha256:" + "c" * 64 + "\n")
    with pytest.raises(pap.PullError, match="no registry digest"):
        pull(tmp_path / "pack")


def test_registry_port_is_not_taken_for_a_tag(tmp_path, fake):
    mirror = "registry.local:5000/change-intel-advisory-pack"
    f = fake(digests=mirror + "@sha256:" + "d" * 64 + "\n")
    pull(tmp_path / "pack", image=mirror)
    assert f.calls[2][2] == mirror + "@sha256:" + "d" * 64


def test_image_without_a_pack_is_refused(tmp_path, fake):
    fake(has_manifest=False)
    with pytest.raises(pap.PullError, match="no /pack/manifest.json"):
        pull(tmp_path / "pack")
    assert not (tmp_path / "pack").exists() and not (tmp_path / "pack.new").exists()


def test_engine_image_must_be_pinned(tmp_path, fake):
    fake()
    with pytest.raises(pap.PullError, match="pinned by digest"):
        pull(tmp_path / "pack", engine_image="ghcr.io/ahmedtamermahmoud/change-intel:latest")


def test_cli_wants_an_absolute_dest(capsys):
    assert pap.main(["--dest", "relative/pack", "--engine-image", ENGINE]) == 2
    assert "absolute" in capsys.readouterr().err


def test_pack_workflow_publishes_only_from_main_and_signs():
    import yaml
    wf_path = Path(__file__).resolve().parents[3] / ".github" / "workflows" / "advisory-pack.yml"
    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert wf["permissions"] == {}
    build, publish = wf["jobs"]["build"], wf["jobs"]["publish"]
    assert build["permissions"] == {"contents": "read"}          # builds and runs our code: no write, no OIDC
    assert publish["permissions"] == {"contents": "read", "packages": "write", "id-token": "write"}
    assert "refs/heads/main" in publish["if"] and "pull_request" in publish["if"]
    run = "\n".join(s.get("run", "") for s in publish["steps"])
    assert "FROM scratch" in run and "COPY pack /pack" in run     # the published image holds data only
    assert 'cosign sign --yes "$ref"' in run
    # then it pulls its own image back, logged out, with the client script and the engine the client example pins
    back = publish["steps"][-1]["run"]
    assert "python3 change-intel/ci/pull_advisory_pack.py" in back and '--image "$REF"' in back
    assert "client-pipeline-example.yml" in back and "docker image rm" in back
    assert run.index("docker logout") < run.index('echo "ref=$ref"')
    # the identity clients verify is the one this workflow signs with
    assert pap.IDENTITY.endswith("/.github/workflows/advisory-pack.yml@refs/heads/main")
    for job in wf["jobs"].values():
        for s in job["steps"]:
            if "uses" in s:
                assert "@" in s["uses"] and len(s["uses"].split("@")[1].split()[0]) == 40, s["uses"]
