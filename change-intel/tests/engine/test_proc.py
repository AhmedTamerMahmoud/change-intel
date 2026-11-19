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
