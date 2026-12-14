"""Plan step 21.3: the 14 Dec client simulation as a suite, rules only (deterministic expectations)."""

import importlib.util
from pathlib import Path


def test_client_simulation_suite_rules_only(tmp_path):
    path = Path(__file__).resolve().parents[2] / "live_suite" / "client_sim" / "run.py"
    spec = importlib.util.spec_from_file_location("client_sim_run", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = tmp_path / "r.json"
    assert mod.main(["--json", str(out)]) == 0, out.read_text(encoding="utf-8")
