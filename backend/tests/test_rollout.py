"""scripts/rollout.py: the token never reaches a command line or the output, is limited to the ready hosts, and is cancelled however the rollout ends."""
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import rollout  # noqa: E402

TOKEN = "enr_unit_test_secret_token"


class FakeConsole(object):
    def __init__(self):
        self.calls = []

    def create_token(self, devices, hours, label):
        self.calls.append(("create", devices, hours))
        return {"token": TOKEN, "id": "t-1a2b3c4d", "max_uses": devices}

    def revoke(self, tid):
        self.calls.append(("revoke", tid))
        return {"uses": 1}

    def sign_out(self):
        self.calls.append(("sign_out",))


class FakeSsh(rollout.Ssh):
    """records every ssh command line and what was piped to it. check codes and enroll codes per host"""

    def __init__(self, check=None, enroll=None, sudo=None, boom=None):
        rollout.Ssh.__init__(self)
        self.check_codes, self.enroll_codes, self.sudo_codes, self.boom = check or {}, enroll or {}, sudo or {}, boom
        self.log = []
        self._run = self.fake

    def fake(self, argv, input=b"", **kw):
        host, command = argv[-2], argv[-1]
        self.log.append((argv, input))
        out, code = "", 0
        if command.startswith("d=$(mktemp"):
            out = "/tmp/tmp.abc123"
        elif command.endswith("--check"):
            code = self.check_codes.get(host, 0)
        elif command == "sudo -n true":
            code = self.sudo_codes.get(host, 0)
        elif "read -r SIEM_ENROLL_TOKEN" in command:
            if self.boom == host:
                raise KeyboardInterrupt()
            code = self.enroll_codes.get(host, 0)
            out = "installer said %s" % TOKEN if code else "ok"
        return type("P", (), {"returncode": code, "stdout": out.encode()})()


def run(ssh, console, hosts, **kw):
    made = []

    def factory():
        made.append(1)
        return console
    return rollout.roll_out(factory, ssh, hosts, b"kit", 2, "t", parallel=1, assume_yes=kw.pop("yes", True), **kw), made


def test_token_is_sized_to_ready_hosts_piped_not_passed_and_cancelled(capsys):
    ssh = FakeSsh(check={"b": 3, "c": 1}, sudo={"d": 1})
    console = FakeConsole()
    results, _ = run(ssh, console, ["a", "b", "c", "d", "e"])
    assert [results[h][0] for h in "abcde"] == ["installed", "enrolled", "failed", "failed", "installed"]
    assert console.calls == [("create", 2, 2), ("revoke", "t-1a2b3c4d"), ("sign_out",)]
    for argv, _ in ssh.log:
        assert TOKEN not in " ".join(argv), argv
        assert argv[:2] == ["ssh", "-o"] and argv[-3] == "--"
    piped = [data for argv, data in ssh.log if "read -r SIEM_ENROLL_TOKEN" in argv[-1]]
    assert piped == [(TOKEN + "\n").encode()] * 2
    assert sum(1 for argv, _ in ssh.log if argv[-1].startswith("rm -rf")) == 5, "temporary folders are removed on every host"
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err


def test_a_failed_host_never_shows_the_token_and_the_token_is_still_cancelled(capsys):
    console = FakeConsole()
    results, _ = run(FakeSsh(enroll={"a": 1}), console, ["a"])
    assert results["a"][0] == "failed" and TOKEN not in results["a"][1] and "[token]" in results["a"][1]
    assert ("revoke", "t-1a2b3c4d") in console.calls and TOKEN not in capsys.readouterr().err


def test_interrupting_the_install_still_cancels_the_token():
    console = FakeConsole()
    with pytest.raises(KeyboardInterrupt):
        run(FakeSsh(boom="a"), console, ["a"])
    assert ("revoke", "t-1a2b3c4d") in console.calls


def test_check_only_or_saying_no_never_signs_in():
    _, made = run(FakeSsh(), FakeConsole(), ["a"], check_only=True)
    assert made == []
    ssh = FakeSsh()
    results, made = run(ssh, FakeConsole(), ["a"], yes=False, ask=lambda _: "no")
    assert made == [] and results["a"][0] == "ready" and not any("read -r" in a[-1] for a, _ in ssh.log)


def test_more_than_100_ready_hosts_is_refused():
    with pytest.raises(rollout.Problem, match="Split"):
        run(FakeSsh(), FakeConsole(), ["h%d" % i for i in range(101)])


def test_host_list_refuses_options_and_shell_characters(tmp_path):
    for bad in ["-oProxyCommand=touch /tmp/x", "a b", "a;reboot", "$(id)", "host`id`"]:
        p = tmp_path / "h.txt"
        p.write_text(bad + "\n")
        with pytest.raises(rollout.Problem):
            rollout.read_hosts(str(p))
    p = tmp_path / "ok.txt"
    p.write_text("# fleet\nweb-01\nops@10.0.0.5   # db\nweb-01\n\n")
    assert rollout.read_hosts(str(p)) == ["web-01", "ops@10.0.0.5"]


def test_remote_folder_names_from_macos_and_linux_are_accepted_but_shell_text_is_not():
    for ok in ["/tmp/tmp.Ab12", "/var/folders/x1/ab_cd+ef0000gn/T/tmp.QwErTy", "/home/ops@corp/tmp/tmp.1"]:
        assert rollout.REMOTE_DIR.match(ok), ok
    for bad in ["relative/path", "/tmp/a b", "/tmp/$(id)", "/tmp/a;b", "/tmp/'x'", "/tmp/a`b`"]:
        assert not rollout.REMOTE_DIR.match(bad), bad


def test_console_requires_https_limits_and_an_admin():
    with pytest.raises(rollout.Problem, match="https"):
        rollout.Console("http://siem.example.com")
    c = rollout.Console("https://siem.example.com")
    for devices, hours in ((0, 1), (101, 1), (1, 0), (1, 169)):
        with pytest.raises(rollout.Problem):
            c.create_token(devices, hours, "x")
    c.call = lambda path, body=None, method=None: {"permissions": ["read"]}
    with pytest.raises(rollout.Problem, match="not an administrator"):
        c.sign_in("v", "p")
    c.call = lambda path, body=None, method=None: {"token": "enr_x", "max_uses": 1}
    with pytest.raises(rollout.Problem, match="update"):
        c.create_token(5, 1, "x")
