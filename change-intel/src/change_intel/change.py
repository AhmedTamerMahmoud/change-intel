"""A code change: the unified diff, the files it touches, and read-only access to the head revision.

Two ways in (SPEC "Input"):
  Change.from_git(repo, base, head)   diff computed with `git diff base...head`, files read with `git show head:path`
  Change.from_diff(patch, repo=None)  a stored diff; files read from the repo checkout on disk if given

Everything read from the change (diff text, file contents, PR description) is untrusted data.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    text: str                      # this file's part of the diff, headers included
    added: int = 0
    removed: int = 0
    added_lines: set[int] = field(default_factory=set)   # line numbers in the new file
    binary: bool = False

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    @property
    def status(self) -> str:
        if self.old_path is None:
            return "added"
        if self.new_path is None:
            return "deleted"
        if self.old_path != self.new_path:
            return "renamed"
        return "modified"


def _unquote(p: str) -> str:
    """git C-quotes unusual paths ("vues_\\303\\251.py"); decode them back to the real UTF-8 name (same rule as
    rules/check.py, so the rules, Semgrep, the facts and the model all see one path)."""
    if len(p) >= 2 and p[0] == p[-1] == '"':
        p = p[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        p = p.encode("latin-1", "ignore").decode("utf-8", "replace")
    return p


def _strip(p: str) -> str | None:
    p = _unquote(p.split("\t")[0].strip())
    if p == "/dev/null":
        return None
    return p[2:] if p[:2] in ("a/", "b/") else p


_PRIVATE = re.compile(
    r"(^|/)\.git(/|$)|(^|/)(\.env(\.[^/]*)?|\.netrc|\.npmrc|\.pypirc|\.htpasswd|\.git-credentials|\.dockercfg|"
    r"id_(rsa|dsa|ecdsa|ed25519)[^/]*|credentials(\.[^/]*)?|[^/]*\.(pem|key|p12|pfx|jks|keystore|kdbx))$", re.IGNORECASE)


def private_path(path: str) -> bool:
    return bool(_PRIVATE.search(path.replace("\\", "/").lstrip("/")))


def _via_symlink(root: Path, rel: str) -> bool:
    """Whether any part of `rel` under `root` is a symbolic link."""
    p = root
    for part in [x for x in rel.split("/") if x and x != "."]:
        p = p / part
        if p.is_symlink():
            return True
    return False


def split_diff(text: str) -> list[FilePatch]:
    """Split a unified diff (git or plain) into per-file patches with line bookkeeping."""
    text = text.replace("\r\n", "\n")
    lines = text.split("\n")
    starts = [i for i, ln in enumerate(lines) if ln.startswith("diff --git ")]
    if not starts:  # plain diff: files start at "--- " followed by "+++ "
        starts = [i for i, ln in enumerate(lines)
                  if ln.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ")]
    out: list[FilePatch] = []
    for n, s in enumerate(starts):
        chunk = lines[s: starts[n + 1] if n + 1 < len(starts) else len(lines)]
        fp = FilePatch(None, None, "\n".join(chunk).rstrip("\n") + "\n")
        m = re.match(r'^diff --git ("?a/.*?"?) ("?b/.*"?)$', chunk[0])
        if m:
            fp.old_path, fp.new_path = _strip(m.group(1)), _strip(m.group(2))
        new_no = 0
        old_left = new_left = 0
        for i, ln in enumerate(chunk):
            if old_left > 0 or new_left > 0:
                tag = ln[:1]
                if tag == "+":
                    fp.added += 1
                    fp.added_lines.add(new_no)
                    new_no += 1
                    new_left -= 1
                elif tag == "-":
                    fp.removed += 1
                    old_left -= 1
                elif tag == "\\":
                    pass
                else:
                    new_no += 1
                    old_left -= 1
                    new_left -= 1
                continue
            if ln.startswith("--- ") and i + 1 < len(chunk) and chunk[i + 1].startswith("+++ "):
                fp.old_path = _strip(ln[4:])
                fp.new_path = _strip(chunk[i + 1][4:])
            elif ln.startswith("new file mode"):
                fp.old_path = None
            elif ln.startswith("deleted file mode"):
                fp.new_path = None
            elif ln.startswith("rename from "):
                fp.old_path = _unquote(ln[len("rename from "):].strip())
            elif ln.startswith("rename to "):
                fp.new_path = _unquote(ln[len("rename to "):].strip())
            elif ln.startswith("Binary files ") or ln == "GIT binary patch":
                fp.binary = True
            elif (h := _HUNK.match(ln)):
                new_no = int(h.group(3))
                old_left = int(h.group(2)) if h.group(2) is not None else 1
                new_left = int(h.group(4)) if h.group(4) is not None else 1
        if fp.old_path or fp.new_path:
            out.append(fp)
    return out


def _git(repo: str | Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=check)


@dataclass
class Change:
    id: str
    diff: str
    files: list[FilePatch]
    repo: Path | None = None
    head: str | None = None          # git ref to read files from; None = read the checkout on disk
    description: str = ""            # PR title/body (untrusted)
    qa_description: str = ""         # the same for the manual QA question only (plan step 25.1): never in the security question
    # NEW-side files (the benchmark's fetched files): the model's code context (plan step 10) and, where there is no
    # repository, the AST rules (plan step 16.1, `ast_source`). Text rules never read them.
    context_dir: Path | None = None
    base: str | None = None          # the revision the diff starts from (the merge base); None = not known

    # ------------------------------------------------------------------ constructors
    @classmethod
    def from_git(cls, repo: str | Path, base: str, head: str, change_id: str | None = None,
                 description: str = "") -> "Change":
        # quotepath off: real UTF-8 names; no textconv: the bytes in the repo, not a converted view
        r = _git(repo, "-c", "core.quotepath=off", "diff", "--no-color", "--no-ext-diff", "--no-textconv", "-M",
                 f"{base}...{head}")
        text = r.stdout.decode("utf-8", "replace")
        mb = _git(repo, "merge-base", base, head, check=False).stdout.decode("ascii", "replace").strip()
        return cls(change_id or f"{base[:12]}..{head[:12]}", text, split_diff(text), Path(repo), head, description,
                   base=mb or None)

    @classmethod
    def from_diff(cls, patch: str | Path, repo: str | Path | None = None, change_id: str | None = None,
                  description: str = "") -> "Change":
        p = Path(patch)
        text = p.read_text(encoding="utf-8", errors="replace")
        return cls(change_id or p.stem, text, split_diff(text), Path(repo) if repo else None, None, description)

    @classmethod
    def from_text(cls, text: str, change_id: str = "change", description: str = "") -> "Change":
        return cls(change_id, text, split_diff(text), None, None, description)

    # ------------------------------------------------------------------ read-only access
    def file(self, path: str) -> FilePatch | None:
        for f in self.files:
            if path in (f.new_path, f.old_path):
                return f
        return None

    def read_head(self, path: str) -> str | None:
        """The file's text at the head revision (None if unavailable)."""
        if self.repo is None:
            return None
        path = path.replace("\\", "/").lstrip("/")
        if self.head:
            if path.startswith("-") or ".." in path.split("/"):
                return None
            r = _git(self.repo, "show", f"{self.head}:{path}", check=False)
            return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
        root = self.repo.resolve()
        target = (root / path).resolve()
        if not target.is_relative_to(root) or not target.is_file() or _via_symlink(root, path) \
                or private_path(target.relative_to(root).as_posix()):
            return None      # a symlink (`docs/x -> ../.git/config`) or a private file is never read
        try:
            return target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def read_base(self, path: str) -> str | None:
        """The file's text before the change (None if unavailable). For comparisons in code, never shown to a model."""
        if self.repo is None or not self.base or path.startswith("-") or ".." in path.split("/"):
            return None
        r = _git(self.repo, "show", f"{self.base}:{path}", check=False)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None

    def read_context(self, path: str) -> str | None:
        """The NEW version of a changed file for the model's code context: from `context_dir` when set, else the
        repository's head revision. Same safety as read_head: no symlinks, nothing outside the folder, no private
        files."""
        if self.context_dir is None:
            return self.read_head(path)
        path = path.replace("\\", "/").lstrip("/")
        root = self.context_dir.resolve()
        target = (root / path).resolve()
        if ".." in path.split("/") or not target.is_relative_to(root) or not target.is_file() \
                or _via_symlink(root, path) or private_path(target.relative_to(root).as_posix()):
            return None
        try:
            return target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def ast_source(self, f: FilePatch) -> str | None:
        """The NEW file for the AST rules (plan step 16.1): the repository's head, else the benchmark's fetched file
        (`context_dir`, checked against the patch when it was fetched), else a file the change adds whole (every
        line is in the diff). None when no complete version of the file is available."""
        if not f.new_path:
            return None
        if self.repo is not None:
            return self.read_head(f.new_path)
        if self.context_dir is not None:
            t = self.read_context(f.new_path)
            if t is not None:
                return t
        if f.status == "added":
            body = f.text.split("\n")
            if any(ln.startswith("@@") for ln in body):
                return "\n".join(ln[1:] for ln in body if ln.startswith("+") and not ln.startswith("+++ ")) + "\n"
        return None

    def new_side(self, f: FilePatch) -> str:
        """Best available text of the file after the change: the head file, else the diff's + and context lines."""
        if f.new_path:
            t = self.read_head(f.new_path)
            if t is not None:
                return t
        return "\n".join(ln[1:] for ln in f.text.split("\n")[1:]
                         if ln[:1] in ("+", " ") and not ln.startswith("+++ "))

    def search(self, query: str, limit: int = 40) -> list[str]:
        """Plain-text search in the head revision (or the diff when no repo). Returns 'path:line: text'."""
        hits: list[str] = []
        if not query:
            return hits
        if self.repo is not None and self.head:
            r = _git(self.repo, "-c", "core.quotepath=off", "grep", "-n", "-I", "-F", "-i", "-e", query, self.head,
                     "--", check=False)
            for ln in r.stdout.decode("utf-8", "replace").splitlines():
                ln = ln.split(":", 1)[1] if ln.startswith(self.head + ":") else ln
                hits.append(ln[:240])
                if len(hits) >= limit:
                    break
            return hits
        if self.repo is not None:
            root = self.repo.resolve()
            q = query.lower()
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", ".venv", "vendor", "dist", "build"}]
                for name in filenames:
                    fp = Path(dirpath, name)
                    if fp.is_symlink() or private_path(fp.relative_to(root).as_posix()):
                        continue      # symlinks can point at .git/config or outside the repo; private files stay out
                    try:
                        if fp.stat().st_size > 1_000_000:
                            continue
                        text = fp.read_text(encoding="utf-8", errors="strict")
                    except (OSError, UnicodeDecodeError):
                        continue
                    for no, line in enumerate(text.splitlines(), 1):
                        if q in line.lower():
                            hits.append(f"{fp.relative_to(root).as_posix()}:{no}: {line.strip()[:200]}")
                            if len(hits) >= limit:
                                return hits
            return hits
        q = query.lower()
        for f in self.files:
            for line in f.text.split("\n"):
                if q in line.lower():
                    hits.append(f"{f.path} (diff): {line[:200]}")
                    if len(hits) >= limit:
                        return hits
        return hits
