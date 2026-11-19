"""Command splitting must work on the Windows CI runner as well as on Linux."""

from __future__ import annotations

from change_intel import proc


def test_split_posix(monkeypatch):
    monkeypatch.setattr(proc.os, "name", "posix")
    assert proc.split_cmd('"/usr/bin/python3" -c "print(1)"') == ["/usr/bin/python3", "-c", "print(1)"]


def test_split_windows_keeps_backslashes(monkeypatch):
    monkeypatch.setattr(proc.os, "name", "nt")
    assert proc.split_cmd(r'"C:\Program Files\py\python.exe" -c "print(1)" run.py') == [
        r"C:\Program Files\py\python.exe", "-c", "print(1)", "run.py"]
    assert proc.split_cmd(r"C:\py\python.exe run.py") == [r"C:\py\python.exe", "run.py"]


def test_run_cmd_reports_missing_program(tmp_path):
    rc, out = proc.run_cmd(["definitely-not-a-program-xyz"], tmp_path, 5)
    assert rc == 127 and out


def test_project_commands_never_see_keys_or_tokens(tmp_path, monkeypatch):
    """depfix / mitigate / merge-check run the project's own commands: no model key or token may reach them."""
    import sys
    from change_intel.proc import project_env, run_cmd
    for name in ("OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "GH_TOKEN", "GITHUB_TOKEN", "DB_PASSWORD", "my_secret"):
        monkeypatch.setenv(name, "leak-me")
    monkeypatch.setenv("HARMLESS_SETTING", "ok")
    env = project_env({"PYTHONDONTWRITEBYTECODE": "1"})
    assert "leak-me" not in env.values() and env["HARMLESS_SETTING"] == "ok" and env["PYTHONDONTWRITEBYTECODE"] == "1"
    rc, out = run_cmd([sys.executable, "-c", "import os; print(sorted(k for k, v in os.environ.items() if v == 'leak-me'))"],
                      tmp_path, 30)
    assert rc == 0 and out.strip() == "[]"
