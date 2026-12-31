"""scripts/build-mitre-map.py with a MADE-UP bundle in the STIX layout (no real MITRE release is used here), and the rule-switch cases the API also checks."""
import hashlib
import importlib.util
import json
import os
import shutil
import sys

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
spec = importlib.util.spec_from_file_location("build_mitre_map", os.path.join(ROOT, "scripts", "build-mitre-map.py"))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
sys.path.insert(0, os.path.join(ROOT, "backend", "services", "processor"))
import detect_mode  # noqa: E402


def technique(tid, name, tactics=("execution",), **extra):
    o = {"type": "attack-pattern", "name": name, "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics] + [{"kill_chain_name": "other", "phase_name": "x"}]}
    o.update(extra)
    return o


def tree(tmp_path):
    (tmp_path / "backend" / "ruleset").mkdir(parents=True)
    (tmp_path / "backend" / "api" / "src" / "attack").mkdir(parents=True)
    (tmp_path / "backend" / "ruleset" / "mitre_map.json").write_text(json.dumps({"T1059": {"name": "Old name", "tactics": []}, "T9998": {"name": "Gone", "tactics": []}}))
    (tmp_path / "backend" / "api" / "src" / "attack" / "detections.json").write_text(json.dumps({"native": [{"id": "sx-a", "mitre": ["T1059"]}], "ueba": []}))
    return tmp_path


def bundle(tmp_path, objects, version="99.1", name="Enterprise ATT&CK"):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"type": "bundle", "objects": [{"type": "x-mitre-collection", "name": name, "x_mitre_version": version}] + objects}))
    return str(path)


GOOD = [technique("T1059", "Command and Scripting Interpreter"), technique("T1059.001", "PowerShell"), technique("T1110", "Brute Force", ("credential-access",)),
        technique("T1000", "Old", revoked=True), technique("T1001", "Older", x_mitre_deprecated=True)]


def test_a_dry_run_writes_nothing_and_a_write_records_the_version_of_the_exact_map(tmp_path):
    root = tree(tmp_path)
    before = (root / "backend" / "ruleset" / "mitre_map.json").read_bytes()
    said = []
    version, new = B.build(bundle(tmp_path, GOOD), root=str(root), minimum=1, out=said.append)
    assert version == "v99.1" and sorted(new) == ["T1059", "T1059.001", "T1110"] and new["T1110"]["tactics"] == ["credential-access"]
    assert (root / "backend" / "ruleset" / "mitre_map.json").read_bytes() == before and not (root / "backend" / "ruleset" / "mitre_map.meta.json").exists() and "Nothing written" in said[-1]
    B.build(bundle(tmp_path, GOOD), root=str(root), write=True, minimum=1, out=said.append)
    data = (root / "backend" / "ruleset" / "mitre_map.json").read_bytes()
    meta = json.loads((root / "backend" / "ruleset" / "mitre_map.meta.json").read_text())
    assert json.loads(data) == new and meta["attack_version"] == "v99.1" and meta["map_sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("objects,kw,why", [
    (GOOD, {"version": "latest"}, "does not state"),
    (GOOD, {"name": "Mobile ATT&CK"}, "does not state"),
    ([], {}, "no techniques"),
    ([technique("T1110", "Brute Force")], {}, "update those detections"),
])
def test_a_bundle_that_cannot_be_trusted_changes_nothing(tmp_path, objects, kw, why):
    root = tree(tmp_path)
    before = (root / "backend" / "ruleset" / "mitre_map.json").read_bytes()
    with pytest.raises(B.Refused, match=why):
        B.build(bundle(tmp_path, objects, **kw), root=str(root), write=True, minimum=1, out=lambda s: None)
    assert (root / "backend" / "ruleset" / "mitre_map.json").read_bytes() == before


def test_a_partial_file_and_a_broken_file_are_refused(tmp_path):
    with pytest.raises(B.Refused, match="complete"):
        B.build(bundle(tmp_path, GOOD), root=str(tree(tmp_path)), out=lambda s: None)
    (tmp_path / "x.json").write_text("{not json")
    with pytest.raises(B.Refused, match="valid JSON"):
        B.build(str(tmp_path / "x.json"), root=str(tmp_path), out=lambda s: None)


def test_the_processor_agrees_with_the_shared_rule_switch_cases():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "wazuh_switch_cases.json")) as f:
        for env, on in json.load(f):
            assert detect_mode.rules_enabled(env)[0] is on, env
