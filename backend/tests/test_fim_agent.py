"""The agent's real file-integrity loop on a temporary tree (no false deletions, a truthful scan report), and how the processor stores that report."""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "services", "common"), os.path.join(ROOT, "services", "processor")]
spec = importlib.util.spec_from_file_location("siem_agent_fim", os.path.join(ROOT, "agent", "siem_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
import agent_status  # noqa: E402


def scan(tmp_path, change, **cfg):
    """one baseline pass, then `change`, then a second pass -> (what the agent emits in the second pass, its scan report)"""
    root = tmp_path / "watched"
    (root / "sub").mkdir(parents=True)
    for name in ("a", "b", "c", "sub/s"):
        (root / name).write_text(name)
    agent = A.Agent.__new__(A.Agent)
    c = {"enabled": True, "paths": [str(root)], "exclude": [], "interval_s": 300, "max_files": 20000, "max_hash_bytes": 10 ** 6, "emit_baseline": True}
    c.update(cfg)
    agent.cfg, agent.state_dir = {"collectors": {"fim": c}}, str(tmp_path)
    out, passes = [], []
    agent.emit = lambda kind, payload, src=None, **kw: out.append((payload["change_type"], os.path.relpath(payload["path"], str(root))))

    class Stop(object):
        def wait(self, seconds):
            passes.append(1)
            if len(passes) == 1:
                out[:] = []
                change(root, c)
                return False
            return True
    agent.stop = Stop()
    try:
        agent.fim_collector()
    finally:
        if (root / "sub").exists():
            os.chmod(str(root / "sub"), 0o755)
    return sorted(out), agent.fim_health


def test_a_real_deletion_is_reported(tmp_path):
    changes, health = scan(tmp_path, lambda root, c: os.remove(str(root / "a")))
    assert changes == [("deleted", "a")] and health["roots"][0]["state"] == "ok" and not health["truncated"] and health["last_scan_ts"] > 0


def test_reaching_the_file_limit_is_not_a_deletion(tmp_path):
    changes, health = scan(tmp_path, lambda root, c: c.update(max_files=2))
    assert changes == [] and health["truncated"] and health["files"] == 2


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a normal user: root can read everything")
def test_an_unreadable_folder_is_not_a_deletion_and_is_reported(tmp_path):
    changes, health = scan(tmp_path, lambda root, c: os.chmod(str(root / "sub"), 0))
    assert changes == [] and health["unreadable"] >= 1 and health["roots"][0]["state"] == "partly_unreadable"


def test_an_excluded_file_is_not_a_deletion_and_a_missing_path_is_named(tmp_path):
    def change(root, c):
        c["exclude"].append("b")
        c["paths"].append(str(root / "not-there"))
    changes, health = scan(tmp_path, change)
    assert changes == [] and [r["state"] for r in health["roots"]] == ["ok", "missing"]


def test_the_processor_keeps_only_a_well_formed_report():
    clean = agent_status.clean_fim({"last_scan_ts": 1790000000, "interval_s": 300, "files": 5, "truncated": "yes", "unreadable_examples": ["/x password=hunter2"] * 9,
                                    "roots": [{"path": "/etc", "state": "ok", "files": 5}, {"path": "/y", "state": "verified"}, "junk"], "extra": {"a": 1}}, lambda t: (t.replace("hunter2", "[x]"), 0))
    assert clean["truncated"] is False and len(clean["unreadable_examples"]) == 5 and "hunter2" not in str(clean) and [r["state"] for r in clean["roots"]] == ["ok"] and "extra" not in clean
    for bad in (None, "x", {}, {"files": 3}):
        assert agent_status.clean_fim(bad, lambda t: (t, 0)) == {}
