"""The hosts entry in agent/enroll.sh and scripts/make-enroll-kit.sh. The real /etc/hosts is never touched: the helpers are run on test files, and the whole script runs from a
copy whose hosts file, root check and installed-agent paths point into a temporary folder, against a local TLS server whose name resolves nowhere."""
import os
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
ENROLL = open(os.path.join(ROOT, "backend", "agent", "enroll.sh")).read()
HELPERS = re.search(r"# >>> hosts file helpers\n(.*?)# <<< hosts file helpers", ENROLL, re.S).group(1)
NAME, IP = "agents.kavach.test.invalid", "10.40.100.171"
MARK = "# added by KAVACH enrollment"
BASE = "##\n# Host Database\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n"
pytestmark = pytest.mark.skipif(not shutil.which("sh") or os.name == "nt", reason="needs a POSIX shell")


def helper(call, tmp_path):
    return subprocess.run(["sh", "-c", 'set -eu\ndie() { echo "ERROR: $*" >&2; exit 1; }\n' + HELPERS + "\n" + call], capture_output=True, text=True, cwd=str(tmp_path))


def apply(path, tmp_path, ip=IP, name=NAME):
    return helper('hosts_apply "%s" %s %s' % (path, ip, name), tmp_path)


def hosts(tmp_path, text):
    p = tmp_path / "hosts"
    p.write_text(text)
    os.chmod(p, 0o644)
    return p


def test_adds_once_backs_up_and_keeps_everything_else(tmp_path):
    p = hosts(tmp_path, BASE)
    inode = os.stat(p).st_ino
    first = apply(p, tmp_path)
    assert first.returncode == 0 and "Hosts entry added: %s %s" % (IP, NAME) in first.stdout, first.stderr
    assert p.read_text() == BASE + "%s %s %s\n" % (IP, NAME, MARK)
    assert (tmp_path / "hosts.kavach-backup").read_text() == BASE
    assert os.stat(p).st_ino == inode and os.stat(p).st_mode & 0o777 == 0o644, "written in place"
    again = apply(p, tmp_path)
    assert "already there" in again.stdout and p.read_text().count(NAME) == 1


def test_a_file_without_a_final_newline_stays_intact(tmp_path):
    p = hosts(tmp_path, "127.0.0.1 localhost")
    assert apply(p, tmp_path).returncode == 0
    assert p.read_text() == "127.0.0.1 localhost\n%s %s %s\n" % (IP, NAME, MARK)


def test_a_new_ip_replaces_only_our_own_line(tmp_path):
    p = hosts(tmp_path, BASE + "10.9.9.9 %s %s\n10.1.1.1 other.example # mine\n" % (NAME, MARK))
    assert apply(p, tmp_path).returncode == 0
    text = p.read_text()
    assert "10.9.9.9" not in text and "10.1.1.1 other.example # mine" in text and text.count(NAME) == 1 and IP in text


@pytest.mark.parametrize("line", ["10.0.0.1 %s", "10.0.0.1   other-name   %s", "  10.0.0.1\t%s  # set by IT", "10.0.0.1 AGENTS.KAVACH.TEST.INVALID"])
def test_someone_elses_line_for_the_name_is_never_changed(tmp_path, line):
    original = BASE + (line % NAME if "%s" in line else line) + "\n"
    p = hosts(tmp_path, original)
    r = apply(p, tmp_path)
    assert r.returncode == 1 and "was not added by this script" in r.stderr and "10.0.0.1" in r.stderr
    assert p.read_text() == original


def test_comments_and_similar_names_do_not_count(tmp_path):
    p = hosts(tmp_path, BASE + "# 10.0.0.1 %s\n10.0.0.2 x%s %s.evil.example\n" % (NAME, NAME, NAME))
    assert helper('hosts_state "%s" %s %s' % (p, IP, NAME), tmp_path).stdout.strip() == "absent"
    p2 = hosts(tmp_path, BASE + "%s %s www.example\n" % (IP, NAME))
    assert helper('hosts_state "%s" %s %s' % (p2, IP, NAME), tmp_path).stdout.strip() == "present"


def test_ip_validation(tmp_path):
    for ok in ["10.40.100.171", "192.168.1.1", "fd00::5"]:
        assert helper("valid_ip %s" % ok, tmp_path).returncode == 0, ok
    for bad in ["256.1.1.1", "10.1.1", "10.1.1.1.1", "'10.1.1.1 evil.example'", "abc", "'1.1.1.1;id'"]:
        assert helper("valid_ip %s" % bad, tmp_path).returncode != 0, bad


def build_kit(tmp_path, *extra, server="https://%s:8482" % NAME):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    return subprocess.run(["sh", os.path.join(ROOT, "scripts", "make-enroll-kit.sh"), "--server", server, "--ca", str(ca), "--out", str(tmp_path / "out")] + list(extra), capture_output=True, text=True)


def test_kit_builder_writes_the_ip_and_refuses_bad_values(tmp_path):
    r = build_kit(tmp_path, "--server-ip", IP)
    assert r.returncode == 0, r.stderr
    assert "adds '%s %s' to each device" % (IP, NAME) in r.stdout
    with tarfile.open(str(tmp_path / "out" / "siem-enroll-kit.tar.gz")) as t:
        conf = t.extractfile("siem-enroll-kit/server.conf").read().decode()
    assert conf == "SERVER_URL=https://%s:8482\nSERVER_IP=%s\n" % (NAME, IP)
    for bad in ["127.0.0.1", "0.0.0.0", "not-an-ip", "10.0.0.1 evil", "999.1.1.1"]:
        assert build_kit(tmp_path, "--server-ip", bad).returncode != 0, bad
    assert build_kit(tmp_path, "--server-ip", IP, server="https://10.0.0.9:8482").returncode != 0


@pytest.fixture()
def tls_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")

    def ssl_cmd(*args):
        subprocess.run(["openssl"] + list(args), check=True, capture_output=True, cwd=str(tmp_path))
    (tmp_path / "ext.cnf").write_text("subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n" % NAME)
    (tmp_path / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    ssl_cmd("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA", "-config", "ca.cnf", "-keyout", "ca.key", "-out", "testca.pem")
    ssl_cmd("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=%s" % NAME, "-keyout", "srv.key", "-out", "srv.csr")
    ssl_cmd("x509", "-req", "-in", "srv.csr", "-CA", "testca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "ext.cnf", "-out", "srv.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "srv.pem"), str(tmp_path / "srv.key"))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)

    def serve():
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except Exception:
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    yield sock.getsockname()[1], str(tmp_path / "testca.pem")
    sock.close()


def script_kit(tmp_path, port, ca, ip="127.0.0.1"):
    """a kit folder with a copy of enroll.sh that works on test paths, and stand-ins for the installer and service tools"""
    kit, bindir = tmp_path / "kit", tmp_path / "bin"
    kit.mkdir()
    bindir.mkdir()
    hosts_file = tmp_path / "etc-hosts"
    hosts_file.write_text(BASE)
    s = ENROLL
    for old, new in [("HOSTS_FILE=/etc/hosts\n", "HOSTS_FILE=%s\n" % hosts_file), ('[ "$(id -u)" != 0 ]', "false"), ('[ "$(id -u)" = 0 ] ||', "true ||"),
                     ("for p in /etc/siem-agent /var/lib/siem-agent /opt/siem-agent /Library/LaunchDaemons/com.siem.agent.plist /etc/systemd/system/siem-agent.service /etc/init.d/siem-agent; do",
                      "for p in %s; do" % (tmp_path / "installed-marker"))]:
        assert s.count(old) >= 1, old
        s = s.replace(old, new)
    (kit / "enroll.sh").write_text(s)
    shutil.copy(os.path.join(ROOT, "backend", "agent", "siem_agent.py"), str(kit / "siem_agent.py"))
    shutil.copy(ca, str(kit / "ca.pem"))
    (kit / "server.conf").write_text("SERVER_URL=https://%s:%d\nSERVER_IP=%s\n" % (NAME, port, ip))
    installer = 'grep -q "%s %s" "%s" && echo "INSTALLER saw the hosts entry" || { echo "INSTALLER ran without the hosts entry"; exit 9; }\n' % (ip, NAME, hosts_file)
    for n in ("install.sh", "install-macos.sh"):
        (kit / n).write_text(installer)
    for n in ("config.example.json", "config.macos.example.json", "siem-agent.service", "siem-agent.initd"):
        (kit / n).write_text("{}")
    for tool, body in {"launchctl": "echo 'state = running'", "systemctl": "exit 0", "dscacheutil": "exit 0", "killall": "exit 0", "sleep": "exit 0"}.items():
        (bindir / tool).write_text("#!/bin/sh\n%s\n" % body)
        os.chmod(str(bindir / tool), 0o755)

    def run(*args, token="enr_test"):
        env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]), SIEM_ENROLL_TOKEN=token)
        return subprocess.run(["sh", str(kit / "enroll.sh")] + list(args), capture_output=True, text=True, env=env, timeout=60)
    return run, hosts_file, kit


def test_check_verifies_the_certificate_through_the_ip_and_changes_nothing(tmp_path, tls_server):
    run, hosts_file, _ = script_kit(tmp_path, *tls_server)
    r = run("--check")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "tested at 127.0.0.1" in r.stdout and "will be added during enrollment" in r.stdout and hosts_file.read_text() == BASE


def test_one_script_adds_the_entry_before_installing(tmp_path, tls_server):
    run, hosts_file, _ = script_kit(tmp_path, *tls_server)
    r = run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Hosts entry added" in r.stdout and "INSTALLER saw the hosts entry" in r.stdout
    assert hosts_file.read_text() == BASE + "127.0.0.1 %s %s\n" % (NAME, MARK)


def test_a_wrong_certificate_or_a_conflicting_line_changes_nothing(tmp_path, tls_server):
    port, ca = tls_server
    run, hosts_file, kit = script_kit(tmp_path, port, ca)
    (kit / "server.conf").write_text("SERVER_URL=https://wrong-name.test.invalid:%d\nSERVER_IP=127.0.0.1\n" % port)
    r = run()
    assert r.returncode != 0 and "cannot make a verified TLS connection" in r.stderr and hosts_file.read_text() == BASE
    (kit / "server.conf").write_text("SERVER_URL=https://%s:%d\nSERVER_IP=127.0.0.1\n" % (NAME, port))
    hosts_file.write_text(BASE + "10.0.0.1 %s\n" % NAME)
    r = run()
    assert r.returncode != 0 and "already points" in r.stderr and "INSTALLER" not in r.stdout and hosts_file.read_text() == BASE + "10.0.0.1 %s\n" % NAME


def test_hosts_only_repairs_an_enrolled_machine_without_server_or_token(tmp_path, tls_server):
    run, hosts_file, _ = script_kit(tmp_path, 1, tls_server[1], ip=IP)
    (tmp_path / "installed-marker").write_text("")
    r = run("--hosts-only", token="")
    assert r.returncode == 0 and "Hosts entry added: %s %s" % (IP, NAME) in r.stdout, r.stderr
    assert run().returncode == 3, "a normal run on an enrolled machine still stops"


def test_the_ip_from_the_kit_is_not_used_for_another_server(tmp_path, tls_server):
    run, hosts_file, _ = script_kit(tmp_path, *tls_server)
    r = run("--server", "https://other.test.invalid:9", "--check")
    assert r.returncode != 0 and "tested at" not in r.stdout and hosts_file.read_text() == BASE


def test_windows_script_has_the_same_rules():
    ps = open(os.path.join(ROOT, "backend", "agent", "enroll.ps1")).read()
    for must in ["System32\\drivers\\etc\\hosts", "added by KAVACH enrollment", "kavach-backup", "was not added by this script", "$HostsOnly", "Set-HostsEntry }      # before the installer"]:
        assert must in ps, must
