# change-intel engine as a container image: the target repository needs no copy of the engine.
#
#   docker build -t change-intel change-intel/                     # engine + Semgrep for its AST rules (default)
#   docker build -t change-intel:full --target full change-intel/  # + the pinned scanners of ci/tools.lock.toml
#
#   docker run --rm -v "$PWD:/src" -w /src change-intel assess --repo . --base main --head HEAD --text
#
# The engine reads rules/ and policy/ next to its source (config.PROJECT_DIR), so the source tree is kept as it
# is under /opt/change-intel and installed editable into /opt/change-intel/.venv (same path in every stage, the
# venv is not relocatable); ci/ (the pipeline scripts) is included so a pipeline can take everything from the
# image. Base images are pinned by digest: update them on purpose (docker buildx imagetools inspect <image>:<tag>)
# and let .github/workflows/engine-image.yml rebuild, test and scan.

ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f

FROM ${UV_IMAGE} AS uv

# ------------------------------------------------------------------------------------------------ build
FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /opt/change-intel
# dependencies first (cached while only the source changes); anthropic extra so every --model works
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra anthropic --no-install-project
COPY src ./src
COPY rules ./rules
COPY policy ./policy
COPY ci ./ci
RUN uv sync --frozen --no-dev --extra anthropic

# ------------------------------------------------------------------------------------------------ semgrep
# Semgrep for the engine's AST rules (rules/semgrep/), at the version of ci/tools.lock.toml, in its own stage so a
# source change does not reinstall it. Without Semgrep the engine skips those rules (assessment `ast_rules`).
FROM ${PYTHON_IMAGE} AS semgrep
COPY --from=uv /uv /usr/local/bin/
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/opt/tools UV_PYTHON_DOWNLOADS=never
COPY ci/install_tools.py ci/ci_common.py ci/tools.lock.toml /tmp/ci/
RUN mkdir -p /opt/tools \
 && python /tmp/ci/install_tools.py --dest /opt/tools semgrep \
 && rm -rf /root/.cache /tmp/ci

# ------------------------------------------------------------------------------------------------ engine
FROM ${PYTHON_IMAGE} AS engine
# git: diffs, merge-tree and worktrees; ca-certificates: model API, OSV, registries, GitHub
# upgrade: the base image's Debian security fixes as of the build (the scan below fails on any fixable HIGH / CRITICAL)
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 # no global safe.directory: git refuses a checkout owned by another user. Run the container as the checkout's owner
 # (-u "$(id -u):$(id -g)", the GitHub examples) or trust that one path (the GitLab example's before_script)
 && useradd --uid 10001 --home-dir /home/change-intel --create-home change-intel
COPY --from=build /opt/change-intel /opt/change-intel
COPY --from=semgrep /opt/uv-tools /opt/uv-tools
COPY --from=semgrep /opt/tools /opt/tools
ENV PATH=/opt/change-intel/.venv/bin:/opt/tools:$PATH \
    PYTHONUNBUFFERED=1 \
    CHANGE_INTEL_ENGINE_DIR=/opt/change-intel
WORKDIR /opt/change-intel
USER 10001
ENTRYPOINT ["change-intel"]
CMD ["--help"]

# ------------------------------------------------------------------------------------------------ full
# + the scanners the catalogue runs, at the versions (and SHA-256) of ci/tools.lock.toml. ZAP is a container of
# its own (kind = "docker"): run it next to this one.
FROM engine AS full
USER root
COPY --from=uv /uv /usr/local/bin/
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/opt/tools UV_PYTHON_DOWNLOADS=never
RUN mkdir -p /opt/tools \
 && python ci/install_tools.py --dest /opt/tools \
      gitleaks trivy osv-scanner hadolint kube-linter actionlint checkov bandit zizmor \
 && rm -rf /root/.cache
USER 10001

# ------------------------------------------------------------------------------------------------ default
# a plain `docker build` builds the last stage: keep it the engine (with Semgrep, without the other scanners)
FROM engine AS default
