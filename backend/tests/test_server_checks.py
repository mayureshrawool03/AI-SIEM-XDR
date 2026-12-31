"""Server configuration assessment: what the real agent code reads, what the event schema accepts, and what the processor decides. No network and no real system files."""
import importlib.util
import json
import os
import sys

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "services", "common"), os.path.join(ROOT, "services", "processor")]
os.environ.setdefault("SCHEMA_DIR", os.path.join(ROOT, "schemas"))
spec = importlib.util.spec_from_file_location("siem_agent_cfg", os.path.join(ROOT, "agent", "siem_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
import server_checks as C          # noqa: E402
from siemcommon import schema      # noqa: E402

UBUNTU = {"id": "ubuntu", "version_id": "22.04", "name": "Ubuntu 22.04 LTS"}
WIN = {"id": "windows", "version_id": "20348", "name": "Windows Server 2022", "installation": "Server"}


def s(key, value=None, state="read"):
    return dict({"key": key, "state": state}, **({"value": value} if value is not None else {}))


def results(os_info, settings):
    return {r["check_id"]: r for r in C.evaluate({"os": os_info, "settings": settings})["results"]}


def test_only_supported_servers_are_assessed():
    assert C.platform_of(UBUNTU)[0] == "linux" and C.platform_of({"id": "rocky", "version_id": "9.4"})[0] == "linux"
    assert C.platform_of(WIN) == ("windows", "Windows Server 2022")
    for bad in ({"id": "ubuntu", "version_id": "16.04"}, {"id": "arch", "version_id": ""}, {"id": "darwin", "version_id": "15"}, dict(WIN, installation="Client"), dict(WIN, version_id="19045"), {}, None):
        assert C.platform_of(bad)[0] is None and C.evaluate({"os": bad, "settings": []})["results"] == []


def test_linux_and_windows_checks_never_mix():
    assert all(k.startswith("LNX-") for k in results(UBUNTU, [])) and all(k.startswith("WIN-") for k in results(WIN, []))


def test_nothing_unread_is_ever_a_pass_or_a_fail():
    got = results(UBUNTU, [s("sshd.permitrootlogin", state="denied"), s("fs.protected_symlinks", state="absent"), s("file.shadow_mode", state="error")])
    assert {r["status"] for r in got.values()} == {"not_evaluated"}
    assert "not allowed to read" in got["LNX-SSH-002"]["observed"]


def test_values_defaults_and_expected():
    got = results(UBUNTU, [s("kernel.randomize_va_space", "0"), s("net.ipv4.tcp_syncookies", "2"), s("sshd.permitrootlogin", "yes"), s("sshd.permitemptypasswords", state="absent"), s("file.shadow_mode", "0644"),
                           s("net.ipv4.conf.all.accept_redirects", "1"), s("net.ipv4.ip_forward", "1")])
    assert [got[k]["status"] for k in ("LNX-SYS-001", "LNX-SYS-004", "LNX-SSH-002", "LNX-SSH-001", "LNX-PERM-001")] == ["fail", "pass", "fail", "pass", "fail"]
    assert "default is no" in got["LNX-SSH-001"]["observed"] and "forwards IPv4" in got["LNX-SYS-005"]["observed"]
    assert results(UBUNTU, [s("file.shadow_mode", "0640")])["LNX-PERM-001"]["status"] == "pass"


def test_windows_missing_smb1_value_is_not_guessed_and_nla_needs_rdp():
    got = results(WIN, [s("win.smb1_server", state="absent"), s("win.rdp_enabled_deny", "1"), s("win.rdp_nla", "0"), s("win.firewall_public", "0")])
    assert got["WIN-CFG-001"]["status"] == "not_evaluated" and got["WIN-CFG-002"]["status"] == "not_evaluated" and "turned off" in got["WIN-CFG-002"]["observed"]
    assert got["WIN-CFG-006"]["status"] == "fail"


def test_the_agent_reads_sshd_files_like_openssh_first_value_wins(tmp_path):
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (d / "10-a.conf").write_text("PermitRootLogin no\n")
    main = tmp_path / "sshd_config"
    main.write_text("# PermitRootLogin yes\nInclude %s/*.conf\nPermitRootLogin yes\nMatch User bob\n  PermitEmptyPasswords yes\n" % d)
    got = {x["key"]: x for x in A.read_sshd(str(main))}
    assert got["sshd.permitrootlogin"]["value"] == "no" and got["sshd.permitrootlogin"]["source"].endswith("10-a.conf")
    assert got["sshd.permitemptypasswords"]["state"] == "absent" and "Match blocks" in got["sshd.permitemptypasswords"]["note"]
    assert {x["state"] for x in A.read_sshd(str(tmp_path / "nope"))} == {"absent"}


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a normal user")
def test_an_unreadable_included_file_makes_ssh_values_unknown(tmp_path):
    inner = tmp_path / "secret.conf"
    inner.write_text("PermitRootLogin no\n")
    os.chmod(str(inner), 0)
    main = tmp_path / "sshd_config"
    main.write_text("Include %s\nPermitRootLogin yes\n" % inner)
    assert {x["state"] for x in A.read_sshd(str(main))} == {"denied"}


def test_the_agent_reads_sysctl_and_windows_registry_without_running_anything(tmp_path, monkeypatch):
    monkeypatch.setattr(A.subprocess, "Popen", lambda *a, **k: pytest.fail("no command may be run"))
    p = tmp_path / "kernel"
    p.mkdir()
    (p / "randomize_va_space").write_text("2\n")
    got = {x["key"]: x for x in A.read_sysctl(str(tmp_path))}
    assert got["kernel.randomize_va_space"]["value"] == "2" and got["fs.protected_symlinks"]["state"] == "absent"

    class Reg(object):
        HKEY_LOCAL_MACHINE, KEY_READ = 1, 1
        values = {("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallationType"): "Server",
                  ("SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", "EnableFirewall"): 0,
                  ("SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile", "EnableFirewall"): 1}

        def OpenKey(self, _root, key, *_):
            return key

        def QueryValueEx(self, key, name):
            if (key, name) not in self.values:
                raise OSError(2, "missing")
            return self.values[(key, name)], 4

        def CloseKey(self, _):
            pass
    meta, settings = A.read_windows_config(Reg())
    by = {x["key"]: x for x in settings}
    assert meta["installation"] == "Server" and by["win.firewall_public"]["value"] == "0", "the group policy value is the one in force"
    assert by["win.smb1_server"]["state"] == "absent"


def event(payload):
    return {"schema_version": "1.0", "event_id": "cfg-00000001", "family": "inventory.config", "timestamp": "2026-11-26T10:00:00Z", "agent": {"id": "a1", "version": "1.5.0"},
            "asset": {"id": "a1", "hostname": "web-01", "kind": "host", "os": {"family": "linux", "name": "Ubuntu", "version": "22.04"}}, "provenance": {"collector": "configuration", "source": "configuration"}, "payload": payload}


def test_the_schema_accepts_the_report_and_refuses_a_malformed_one(monkeypatch):
    # another test may have loaded the schema module first, with its own folder
    monkeypatch.setattr(schema, "SCHEMA_DIR", os.path.join(ROOT, "schemas"))
    monkeypatch.setattr(schema, "_validator", None)
    good = {"scan_id": "cfg-1", "os": UBUNTU, "settings": [s("kernel.randomize_va_space", "2")]}
    assert schema.validate(event(good))[1] is None, schema.validate(event(good))[1]
    assert schema.validate(event(dict(good, settings=[{"key": "x", "state": "pwned"}])))[1]
    assert schema.validate(event({"os": UBUNTU, "settings": []}))[1]


def test_macos_agents_have_no_configuration_collector_and_profiles_may_only_toggle_it():
    assert "configuration" not in A.platform_defaults("Darwin")["collectors"] and A.platform_defaults("Linux")["collectors"]["configuration"]["enabled"]
    assert A.validate_profile({"collectors": {"configuration": {"enabled": False}}})[1] == []
    assert A.validate_profile({"collectors": {"configuration": {"command": "x"}}})[1]
