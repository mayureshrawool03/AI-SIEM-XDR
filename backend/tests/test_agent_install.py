"""Agent reliability and packaging (agent 1.6.1). Run: python3 -m pytest backend/tests/test_agent_install.py   (needs openssl for the TLS tests; no Docker, no network)

Part 1 runs the real agent code against a stand-in ingest server over real TLS: enrollment, health check (--status), refusal to re-enroll over a damaged identity, retry without loss or duplicates,
a full disk. Part 2 builds the packages and checks what is inside them. The installers themselves are exercised in containers (scripts/test-agent-packages-docker.sh, -systemd.sh), not here.
"""
import ast
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AGENT_DIR = os.path.join(ROOT, "backend", "agent")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


A = load("siem_agent_under_test", os.path.join(AGENT_DIR, "siem_agent.py"))
FI = load("fake_ingest", os.path.join(ROOT, "backend", "tests", "fake_ingest.py"))
BUILD = load("build_agent_packages", os.path.join(ROOT, "scripts", "build_agent_packages.py"))


# ----------------------------------------------------------------------------- fixtures
_CA_CACHE = {}


def _test_ca(dest):
    """Write a throwaway public CA certificate, so no real CA has to live in the repository."""
    if "pem" in _CA_CACHE:  # the reproducibility test needs the same certificate in both builds
        dest.write_bytes(_CA_CACHE["pem"])
        return
    work = dest.parent / "_testca"
    work.mkdir(exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA",
                    "-keyout", str(work / "ca.key"), "-out", str(dest)], check=True, capture_output=True)
    _CA_CACHE["pem"] = dest.read_bytes()


@pytest.fixture()
def pki(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")

    def ssl_cmd(*args):
        subprocess.run(["openssl"] + list(args), check=True, capture_output=True, cwd=str(tmp_path))
    (tmp_path / "ext.cnf").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n")
    (tmp_path / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    ssl_cmd("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA", "-config", "ca.cnf", "-keyout", "ca.key", "-out", "ca.pem")
    ssl_cmd("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Other CA", "-config", "ca.cnf", "-keyout", "other.key", "-out", "other.pem")
    ssl_cmd("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "srv.key", "-out", "srv.csr")
    ssl_cmd("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "ext.cnf", "-out", "srv.pem")
    return dict(cert=str(tmp_path / "srv.pem"), key=str(tmp_path / "srv.key"), ca=str(tmp_path / "ca.pem"), other=str(tmp_path / "other.pem"))


@pytest.fixture()
def server(pki):
    s = FI.FakeIngest(pki["cert"], pki["key"], tokens={"enr_one", "enr_two"}).start()
    yield s
    s.stop()


def config(tmp_path, pki, server, **extra):
    cfg = {"server_url": "https://localhost:%d" % server.port, "ca_file": pki["ca"], "state_dir": str(tmp_path / "state"), "hostname": "test-host",
           "spool": {"max_mb": 8, "flush_interval_s": 1, "max_events_per_batch": 50},
           "collectors": {"logs": {"enabled": False}, "fim": {"enabled": False}, "inventory": {"enabled": False}}}
    cfg.update(extra)
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg))
    return str(p)


def run_main(*argv, env=None):
    old = dict(os.environ)
    os.environ.pop("SIEM_ENROLL_TOKEN", None)
    os.environ.update(env or {})
    try:
        return A.main(list(argv))
    finally:
        os.environ.clear()
        os.environ.update(old)


# ----------------------------------------------------------------------------- enrollment and identity
def test_enroll_stores_a_private_identity_and_never_the_token(tmp_path, pki, server):
    cfgp = config(tmp_path, pki, server)
    assert run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"}) == 0
    ident = tmp_path / "state" / "identity.json"
    assert ident.exists()
    if os.name == "posix":
        assert oct(ident.stat().st_mode & 0o777) == "0o600"
        assert oct((tmp_path / "state").stat().st_mode & 0o777) == "0o700"
    text = ident.read_text() + (tmp_path / "config.json").read_text()
    assert "enr_one" not in text
    assert "enr_one" not in server.tokens and len(server.agents) == 1       # the single-use token was consumed


def test_a_refused_token_is_one_readable_line_and_no_identity(tmp_path, pki, server, capsys):
    rc = run_main("--config", config(tmp_path, pki, server), "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_wrong"})
    err = capsys.readouterr().err
    assert rc == 6 and "enrollment failed: HTTP 401" in err and "Traceback" not in err
    assert not (tmp_path / "state" / "identity.json").exists()


def test_an_unreachable_server_during_enrollment_is_not_a_stack_trace(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server)
    server.stop()
    rc = run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    err = capsys.readouterr().err
    assert rc == 6 and "enrollment failed: cannot complete the request" in err and "Traceback" not in err


def test_the_wrong_ca_is_refused_and_nothing_is_sent(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server, ca_file=pki["other"])
    rc = run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    assert rc == 6 and "CERTIFICATE_VERIFY_FAILED" in capsys.readouterr().err
    assert server.requests == [] and "enr_one" in server.tokens             # TLS verification failed before any request: the token is still unused


def test_plain_http_is_refused(tmp_path, pki, server):
    cfgp = config(tmp_path, pki, server, server_url="http://localhost:%d" % server.port)
    # Transport refuses a non-https URL: the agent runs spool-only rather than send anything in clear text
    with pytest.raises(A.TLSUnsupported):
        A.Transport(A.load_config(cfgp))


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_an_unreadable_identity_is_never_treated_as_not_enrolled(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server)
    assert run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"}) == 0
    ident = tmp_path / "state" / "identity.json"
    ident.write_text("{ damaged")
    rc = run_main("--config", cfgp, env={"SIEM_ENROLL_TOKEN": "enr_two"})      # a second token is available: it must NOT be used to replace the identity
    assert rc == 2 and "is damaged" in capsys.readouterr().err
    assert "enr_two" in server.tokens and len(server.agents) == 1
    ident.write_text(json.dumps({"agent_id": "x"}))
    with pytest.raises(A.IdentityError):
        A.load_identity({"state_dir": str(tmp_path / "state")})
    ident.unlink()
    assert A.load_identity({"state_dir": str(tmp_path / "state")}) is None   # missing is the only case that means "not enrolled"


def test_an_invalid_config_file_names_the_file(tmp_path, capsys):
    p = tmp_path / "config.json"
    p.write_text('{"server_url": "https://x", ')
    assert A.main(["--config", str(p)]) == 2
    err = capsys.readouterr().err
    assert str(p) in err and "not valid JSON" in err and "Traceback" not in err
    p.write_text("[1, 2]")
    with pytest.raises(A.ConfigError):
        A.load_config(str(p))


def test_check_tls_creates_nothing_on_the_host(tmp_path):
    state = tmp_path / "never-created"
    assert run_main("--config", "/nonexistent.json", "--check-tls", env={"SIEM_STATE_DIR": str(state)}) == 0
    assert not state.exists()


# ----------------------------------------------------------------------------- --status
def status_of(cfgp, capsys):
    rc = run_main("--config", cfgp, "--status")
    return rc, capsys.readouterr().out


def test_status_not_enrolled(tmp_path, pki, server, capsys):
    rc, out = status_of(config(tmp_path, pki, server), capsys)
    assert rc == 2 and "NOT ENROLLED" in out
    assert not (tmp_path / "state").exists()                                  # a health check changes nothing


def test_status_healthy_proves_the_credential_with_an_empty_batch(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server)
    run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    rc, out = status_of(cfgp, capsys)
    assert rc == 0 and "credential accepted" in out and "PROBLEM" not in out
    assert server.events == [] and server.requests[-1] == ("/v1/events", 202, True)       # one empty authenticated request, no data sent


def test_status_reports_a_revoked_credential(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server)
    run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    server.revoked.add(next(iter(server.agents)))
    rc, out = status_of(cfgp, capsys)
    assert rc == 1 and "REJECTED" in out


def test_status_reports_an_unreachable_server_and_a_wrong_ca(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server)
    run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    other = config(tmp_path, pki, server, ca_file=pki["other"])
    rc, out = status_of(other, capsys)
    assert rc == 1 and "TLS verification failed" in out
    server.stop()
    rc, out = status_of(cfgp, capsys)
    assert rc == 1 and "cannot reach" in out


def test_status_warns_when_the_config_points_somewhere_else_than_the_enrollment(tmp_path, pki, server, capsys):
    cfgp = config(tmp_path, pki, server)
    run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    other = config(tmp_path, pki, server, server_url="https://127.0.0.1:%d" % server.port)
    rc, out = status_of(other, capsys)
    assert rc == 1 and "server_url" in out and "enrolled with" in out


# ----------------------------------------------------------------------------- delivery: retry, duplicates, full disk
def enrolled_agent(tmp_path, pki, server):
    cfgp = config(tmp_path, pki, server)
    run_main("--config", cfgp, "--enroll", env={"SIEM_ENROLL_TOKEN": "enr_one"})
    cfg = A.load_config(cfgp)
    cfg["state_dir"] = str(tmp_path / "state")
    ident = A.load_identity(cfg)
    tr = A.Transport(cfg, ident)
    return A.Agent(cfg, ident, tr)


def test_a_batch_survives_server_errors_and_is_delivered_once(tmp_path, pki, server):
    ag = enrolled_agent(tmp_path, pki, server)
    server.fail_next = [503, 503]
    for i in range(5):
        ag.emit("heartbeat", {"n": i}, "test")
    ids = [e["event_id"] for e in ag.buf]
    ag.flush()
    assert ag.spool.pending_files() == 1
    t = threading.Thread(target=ag.sender, daemon=True)
    t.start()
    deadline = time.time() + 20
    while time.time() < deadline and (ag.spool.pending_files() or len(server.events) < 5):
        time.sleep(0.2)
    ag.stop.set()
    t.join(5)
    assert ag.spool.pending_files() == 0
    assert server.event_ids() == ids                                       # all five, in order, each once, with the ids they were created with
    assert ag.stats["send_failures"] == 2 and ag.stats["sent_events"] == 5


def test_a_revoked_agent_keeps_its_data_instead_of_dropping_it(tmp_path, pki, server):
    ag = enrolled_agent(tmp_path, pki, server)
    server.revoked.add(ag.identity["agent_id"])
    ag.emit("heartbeat", {}, "test")
    ag.flush()
    t = threading.Thread(target=ag.sender, daemon=True)
    t.start()
    time.sleep(1.5)
    ag.stop.set()
    t.join(5)
    assert ag.spool.pending_files() == 1 and ag.stats["last_error"] == "HTTP 401"


def test_a_full_disk_is_counted_not_silently_lost(tmp_path, pki, server, monkeypatch):
    ag = enrolled_agent(tmp_path, pki, server)
    ag.emit("heartbeat", {}, "test")
    ag.emit("heartbeat", {}, "test")

    def full(events):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ag.spool, "put", full)
    ag.flush()                                                              # must not raise into the collector thread
    assert ag.stats["dropped_events"] == 2 and "spool write failed" in ag.stats["last_error"]


def test_stale_temp_files_of_a_crashed_write_are_removed_at_start(tmp_path):
    d = tmp_path / "spool"
    d.mkdir()
    (d / "1700000000000-000001.json.tmp").write_text("[")
    (d / "1700000000000-000002.json").write_text("[]")
    A.Spool(str(d), 8, {"dropped_events": 0})
    assert sorted(os.listdir(str(d))) == ["1700000000000-000002.json", "rejected"]


def test_the_agent_stops_cleanly_and_writes_its_buffer_to_disk(tmp_path, pki, server):
    ag = enrolled_agent(tmp_path, pki, server)
    ag.transport = None                                                    # spool-only: nothing is sent, so what is on disk afterwards is what the shutdown wrote
    t = threading.Thread(target=ag.run, daemon=True)
    t.start()
    time.sleep(1)
    ag.emit("heartbeat", {"late": True}, "test")
    ag.stop.set()
    t.join(10)
    assert not t.is_alive() and ag.spool.pending_files() >= 1
    assert any(e["payload"].get("late") for f in ag.spool.files() for e in ag.spool.read(f))


# ----------------------------------------------------------------------------- scripts and packages
SCRIPTS = ["install.sh", "uninstall.sh", "deploy.sh", "siem-agent.initd", "install-macos.sh", "uninstall-macos.sh", "enroll.sh",
           "packaging/siem-agent-enroll", "packaging/deb-postinst", "packaging/deb-prerm", "packaging/deb-postrm", "packaging/mac-postinstall", "packaging/mac-enroll"]


@pytest.mark.parametrize("name", SCRIPTS)
def test_shell_scripts_parse(name):
    r = subprocess.run(["sh", "-n", os.path.join(AGENT_DIR, name)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_the_token_is_never_a_documented_command_line_option_of_the_linux_installer():
    text = open(os.path.join(AGENT_DIR, "install.sh")).read()
    usage = "\n".join(text.splitlines()[1:10])
    assert "SIEM_ENROLL_TOKEN" in usage and "--token" not in usage


def test_the_systemd_unit_only_names_groups_the_installer_filters():
    unit = open(os.path.join(AGENT_DIR, "siem-agent.service")).read()
    inst = open(os.path.join(AGENT_DIR, "install.sh")).read()
    assert "SupplementaryGroups=" in unit and "getent group" in inst        # a missing group would stop systemd from starting the service
    assert "TimeoutStopSec=" in unit and "Restart=always" in unit and "NoNewPrivileges=yes" in unit


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("dist")
    ca = out / "ca.pem"
    _test_ca(ca)
    assert BUILD.main(["--out", str(out), "--ca", str(ca), "--formats", "deb,linux-tar,macos-tar,windows-zip"]) == 0
    return out / ("agent-" + BUILD.agent_version()), BUILD.agent_version()


def read_deb(path):
    raw = open(path, "rb").read()
    assert raw.startswith(b"!<arch>\n")
    members, pos = {}, 8
    while pos < len(raw):
        hdr = raw[pos:pos + 60]
        assert hdr[58:60] == b"`\n"
        name, size = hdr[:16].decode().strip().rstrip("/"), int(hdr[48:58])
        members[name] = raw[pos + 60:pos + 60 + size]
        pos += 60 + size + (size % 2)
    return members


def test_deb_structure_and_content(built):
    d, ver = built
    deb = read_deb(str(d / ("siem-agent_%s_all.deb" % ver)))
    assert list(deb) == ["debian-binary", "control.tar.gz", "data.tar.gz"] and deb["debian-binary"] == b"2.0\n"
    ctl = tarfile.open(fileobj=io.BytesIO(deb["control.tar.gz"]))
    names = [n.lstrip("./") for n in ctl.getnames()]
    assert {"control", "md5sums", "postinst", "prerm", "postrm"} <= set(names)
    control = ctl.extractfile("./control").read().decode()
    assert "Package: siem-agent\n" in control and "Version: %s\n" % ver in control and "Architecture: all\n" in control and "Depends: python3" in control
    for script in ("postinst", "prerm", "postrm"):
        m = ctl.getmember("./" + script)
        assert m.mode == 0o755 and m.uid == 0 and m.gid == 0
    data = tarfile.open(fileobj=io.BytesIO(deb["data.tar.gz"]))
    files = dict((m.name[1:], m) for m in data.getmembers() if m.isfile())
    assert files["/opt/siem-agent/siem_agent.py"].mode == 0o755 and files["/usr/sbin/siem-agent-enroll"].mode == 0o755
    assert all(m.uid == 0 and m.gid == 0 and m.mode & 0o022 == 0 for m in data.getmembers()), "everything is root-owned and not writable by others"
    assert "/etc/siem-agent/config.json" not in files and not any(p.startswith("/var/lib") for p in files)       # no configuration, state or credentials in the package
    sums = dict(reversed(l.split("  ", 1)) for l in ctl.extractfile("./md5sums").read().decode().splitlines())
    for p, m in files.items():
        assert hashlib.md5(data.extractfile(m).read()).hexdigest() == sums[p[1:]]


def test_no_package_carries_a_secret_or_a_private_key(built):
    d, ver = built
    blobs = []
    for f in sorted(os.listdir(str(d))):
        path = str(d / f)
        if f.endswith(".deb"):
            deb = read_deb(path)
            blobs += [tarfile.open(fileobj=io.BytesIO(deb[k])).extractfile(m).read() for k in ("control.tar.gz", "data.tar.gz") for m in tarfile.open(fileobj=io.BytesIO(deb[k])).getmembers() if m.isfile()]
        elif f.endswith(".tar.gz"):
            t = tarfile.open(path)
            blobs += [t.extractfile(m).read() for m in t.getmembers() if m.isfile()]
        elif f.endswith(".zip"):
            z = zipfile.ZipFile(path)
            blobs += [z.read(n) for n in z.namelist()]
    assert blobs
    for b in blobs:
        assert not re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", b) and not re.search(rb"enr_(?!x+\b)[A-Za-z0-9_-]{8,}", b) and not re.search(rb'"api_key"\s*:\s*"[^"]{8,}', b)


def test_archives_hold_the_installer_for_their_platform_with_the_right_modes(built):
    d, ver = built
    top = "siem-agent-%s/" % ver
    lin = tarfile.open(str(d / ("siem-agent-%s-linux.tar.gz" % ver)))
    assert {top + n for n in ("siem_agent.py", "install.sh", "uninstall.sh", "deploy.sh", "siem-agent.service", "siem-agent.initd", "config.example.json", "VERSION", "ca.pem")} <= set(lin.getnames())
    assert lin.getmember(top + "install.sh").mode == 0o755 and lin.getmember(top + "ca.pem").mode == 0o644 and lin.extractfile(top + "VERSION").read().decode().strip() == ver
    mac = tarfile.open(str(d / ("siem-agent-%s-macos.tar.gz" % ver)))
    assert top + "install-macos.sh" in mac.getnames() and top + "install.sh" not in mac.getnames()
    win = zipfile.ZipFile(str(d / ("siem-agent-%s-windows.zip" % ver)))
    assert {top + "install-windows.ps1", top + "uninstall-windows.ps1", top + "deploy.ps1", top + "siem_agent.py"} <= set(win.namelist())


def test_sha256sums_match_the_files(built):
    d, _ = built
    lines = open(str(d / "SHA256SUMS")).read().splitlines()
    assert lines and all(l.split("  ", 1)[0] == hashlib.sha256(open(str(d / l.split("  ", 1)[1]), "rb").read()).hexdigest() for l in lines)


def test_the_archives_and_the_deb_are_reproducible(built, tmp_path):
    d, ver = built
    ca = tmp_path / "ca.pem"
    _test_ca(ca)
    assert BUILD.main(["--out", str(tmp_path), "--ca", str(ca), "--formats", "deb,linux-tar,macos-tar,windows-zip"]) == 0
    for f in ("siem-agent_%s_all.deb" % ver, "siem-agent-%s-linux.tar.gz" % ver, "siem-agent-%s-macos.tar.gz" % ver, "siem-agent-%s-windows.zip" % ver):
        assert open(str(d / f), "rb").read() == open(str(tmp_path / ("agent-" + ver) / f), "rb").read(), f


def test_the_builder_refuses_a_private_key_a_wrong_version_and_unknown_formats(tmp_path):
    key = tmp_path / "ca.pem"
    key.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    with pytest.raises(BUILD.BuildError, match="private key"):
        BUILD.main(["--out", str(tmp_path), "--ca", str(key), "--formats", "linux-tar"])
    with pytest.raises(BUILD.BuildError, match="bump VERSION"):
        BUILD.main(["--out", str(tmp_path), "--version", "0.0.1"])
    with pytest.raises(BUILD.BuildError, match="unknown format"):
        BUILD.main(["--out", str(tmp_path), "--formats", "msi"])
    assert not any(n.startswith("agent-") for n in os.listdir(str(tmp_path)))     # nothing was written


def test_the_package_version_is_the_version_the_agent_reports(built):
    d, ver = built
    assert ver == A.VERSION and ast.literal_eval(re.search(r'^VERSION = (".*")', open(os.path.join(AGENT_DIR, "siem_agent.py")).read(), re.M).group(1)) == ver
