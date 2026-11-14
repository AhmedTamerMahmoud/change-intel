"""Shared helpers for the rule tests: load rules/check.py by path (no package needed).

A uniquely named module (not conftest.py) so that `from rules_helpers import ...` can't pick up
another workstream's tests/conftest.py.
"""

import importlib.util
import sys
from pathlib import Path

CHANGE_INTEL = Path(__file__).resolve().parents[2]
RULES_DIR = CHANGE_INTEL / "rules"
DATA_DIR = Path(__file__).resolve().parent / "data"


def _load_check():
    name = "change_intel_rules_check"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, RULES_DIR / "check.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


check_module = _load_check()


# Default file path for a rule's examples, by its first language (rules can override with
# example_path).
EXAMPLE_PATHS = {
    "python": "app/views.py",
    "javascript": "src/routes/users.js",
    "java": "src/main/java/com/acme/web/UserController.java",
    "go": "internal/api/handler.go",
    "csharp": "src/Api/Controllers/UsersController.cs",
    "php": "app/Http/Controllers/UserController.php",
    "ruby": "app/controllers/users_controller.rb",
    "templates": "templates/page.html",
    "terraform": "infra/main.tf",
    "cloudformation": "infra/template.yaml",
    "kubernetes": "k8s/deployment.yaml",
    "compose": "docker-compose.yml",
    "dockerfile": "Dockerfile",
    "github_actions": ".github/workflows/ci.yml",
    "gitlab_ci": ".gitlab-ci.yml",
    "ci_other": "Jenkinsfile",
    "shell": "scripts/deploy.sh",
    "config": "config/app.yml",
    "xml": "config/app.xml",
    "package_json": "package.json",
    "npm_lock": "package-lock.json",
    "python_reqs": "requirements.txt",
    "gemfile": "Gemfile",
    "gomod": "go.mod",
    "maven": "pom.xml",
    "composer": "composer.json",
    "registry_config": ".npmrc",
    "any": "config/app.env",
}


def example_path(rule) -> str:
    if rule.example_path:
        return rule.example_path
    if rule.languages:
        return EXAMPLE_PATHS[rule.languages[0]]
    raise AssertionError(f"{rule.id}: paths-only rule needs example_path")


def example_diff(check, rule, text: str):
    """A one-file diff where `text` (may be several lines) is added or removed, after the
    rule's example_context as unchanged lines."""
    path = example_path(rule)
    f = check.FileDiff(path, path)
    old = new = 1
    for ln in rule.example_context.splitlines() if rule.example_context else []:
        f.lines.append(check.Line(" ", ln, old, new))
        old += 1
        new += 1
    for ln in text.split("\n"):
        if rule.on == "added":
            f.lines.append(check.Line("+", ln, None, new))
            new += 1
        else:
            f.lines.append(check.Line("-", ln, old, None))
            old += 1
    # example_other: lines on the OTHER side of the same change (e.g. the line that replaced it)
    for ln in rule.example_other.splitlines() if rule.example_other else []:
        if rule.on == "added":
            f.lines.append(check.Line("-", ln, old, None))
            old += 1
        else:
            f.lines.append(check.Line("+", ln, None, new))
            new += 1
    return f
