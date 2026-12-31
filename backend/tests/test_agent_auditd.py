"""The agent's auditd reader (backend/agent/siem_agent.py, docs/agent-auditd.md): record parsing, event assembly, conversion to process / network.connection events, command-line
redaction on the host, the file reader (rotation, partial lines, limits), health, the offline self-test and the contract with the server.

IMPORTANT: every audit record below is HAND-WRITTEN from the documented formats (auditd(8), audit.log(5)). No real host has produced them. These tests prove the code follows the format as
documented; they cannot prove that real auditd output matches it. Run `siem_agent.py --auditd-dump /var/log/audit/audit.log` on a lab host to check against real data."""
import ast
import importlib.util
import io
import json
import os
import random
import re
import socket
import struct
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
BACKEND = os.path.join(ROOT, "backend")
AGENT_PATH = os.path.join(BACKEND, "agent", "siem_agent.py")
spec = importlib.util.spec_from_file_location("siem_agent_auditd", AGENT_PATH)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
from siemcommon import redact as server_redact, schema  # noqa: E402

T = 1795000000


# ------------------------------------------------------------------ hand-written records in the documented format
def hx(text):
    return "".join("%02X" % b for b in text.encode("utf-8"))


def saddr4(ip, port):
    return "0200" + "%04X" % port + "".join("%02X" % int(x) for x in ip.split(".")) + "0" * 16


def saddr6(ip, port):
    return "0A00" + "%04X" % port + "00000000" + "".join("%02X" % b for b in socket.inet_pton(socket.AF_INET6, ip)) + "00000000"


def rec(kind, ms, serial, body, sec=T):
    return "type=%s msg=audit(%d.%03d:%d): %s" % (kind, sec, ms, serial, body)


def exec_event(serial, args, pid=4242, ppid=4100, exe="/usr/bin/curl", comm=None, euid=33, auid=1001, ms=100, key="kavach_exec", cwd="/home/alice", success="yes", syscall=59, arch="c000003e",
               proctitle=True, tty="pts0", ses="3"):
    comm = comm or exe.rsplit("/", 1)[-1]
    lines = [rec("SYSCALL", ms, serial, 'arch=%s syscall=%d success=%s exit=0 a0=55d0 a1=55d1 a2=55d2 a3=0 items=2 ppid=%d pid=%d auid=%d uid=%d gid=%d euid=%d suid=%d fsuid=%d egid=%d sgid=%d fsgid=%d '
                                'tty=%s ses=%s comm="%s" exe="%s" subj=unconfined key="%s"' % (arch, syscall, success, ppid, pid, auid, euid, euid, euid, euid, euid, euid, euid, euid, tty, ses, comm, exe, key))]
    enc = lambda a: ('"%s"' % a) if re.match(r"^[A-Za-z0-9_./:=@%+,-]+$", a) else hx(a)  # noqa: E731 (what auditd does: plain when printable without spaces, else hex)
    lines.append(rec("EXECVE", ms, serial, "argc=%d %s" % (len(args), " ".join("a%d=%s" % (i, enc(a)) for i, a in enumerate(args)))))
    if cwd:
        lines.append(rec("CWD", ms, serial, 'cwd="%s"' % cwd))
    lines.append(rec("PATH", ms, serial, 'item=0 name="%s" inode=1234 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL' % exe))
    if proctitle:
        lines.append(rec("PROCTITLE", ms, serial, "proctitle=" + hx("\x00".join(args))))
    lines.append(rec("EOE", ms, serial, ""))
    return lines


def connect_event(serial, ip="198.51.100.4", port=80, pid=4242, exe="/usr/bin/curl", success="no", exit_code=-115, euid=33, ms=200, key="kavach_net", v6=False, raw_saddr=None, auid=1001, sock=True):
    lines = [rec("SYSCALL", ms, serial, 'arch=c000003e syscall=42 success=%s exit=%d a0=3 a1=7ffc a2=10 a3=0 items=0 ppid=4100 pid=%d auid=%d uid=%d gid=%d euid=%d suid=%d fsuid=%d egid=%d sgid=%d fsgid=%d '
                                'tty=(none) ses=3 comm="%s" exe="%s" key="%s"' % (success, exit_code, pid, auid, euid, euid, euid, euid, euid, euid, euid, euid, exe.rsplit("/", 1)[-1], exe, key))]
    if sock:
        lines.append(rec("SOCKADDR", ms, serial, "saddr=" + (raw_saddr or (saddr6(ip, port) if v6 else saddr4(ip, port)))))
    lines.append(rec("EOE", ms, serial, ""))
    return lines


def users(uid):
    return {33: "www-data", 1001: "alice", 0: "root"}.get(uid, str(uid))


def convert(lines, cfg=None, counters=None):
    """lines -> [(family, payload)] through the real assembler and converter"""
    base = dict(A._BASE_DEFAULTS["collectors"]["auditd"], keys=[], _exclude_exe=[], _exclude_regex=[])
    base.update(cfg or {})
    cfg = base
    asm, out = A.AuditAssembler(flush_after=0), []
    counters = {} if counters is None else counters
    for ln in lines:
        done, _ = asm.feed(ln, 0.0)
        for ev in done:
            out += [(f, p) for f, p, _, _ in A.audit_event_payloads(ev, cfg, counters, users)]
    for ev in asm.drain():
        out += [(f, p) for f, p, _, _ in A.audit_event_payloads(ev, cfg, counters, users)]
    return out


# ------------------------------------------------------------------ parsing
def test_a_record_line_is_split_into_type_time_serial_and_body():
    t, ts, key, body = A.audit_parse_line('type=SYSCALL msg=audit(1795000000.123:456): arch=c000003e syscall=59')
    assert (t, key, body) == ("SYSCALL", (1795000000, 123, 456), "arch=c000003e syscall=59") and abs(ts - 1795000000.123) < 1e-6
    assert A.audit_parse_line("Nov 27 10:00:00 host sshd[1]: Accepted") is None and A.audit_parse_line("") is None and A.audit_parse_line("type=SYSCALL msg=audit(x:y): z") is None
    assert A.audit_parse_line("type=EOE msg=audit(1795000000.001:7): ")[3] == ""


def test_key_value_tokenising_keeps_quotes_and_handles_spaces_and_brackets():
    kv = A.audit_kv('a0="ls" a1="two words" a2=2D6C20 a3[0]="part" key=(null) exe="/usr/bin/x y" empty= last=1')
    assert kv["a0"] == '"ls"' and kv["a1"] == '"two words"' and kv["a2"] == "2D6C20" and kv["a3[0]"] == '"part"' and kv["key"] == "(null)" and kv["exe"] == '"/usr/bin/x y"' and kv["empty"] == "" and kv["last"] == "1"


@pytest.mark.parametrize("token,want", [('"plain"', "plain"), ("(null)", ""), (None, ""), ("6C73", "ls"), ("6c73", "ls"), (hx("two words"), "two words"), (hx(u"café ☃"), u"café ☃"),
                                        ("ABC", "ABC"), ("zz", "zz"), ("FF00", "�\x00"), ('"quoted hex 6C73"', "quoted hex 6C73"), ("", "")])
def test_text_fields_are_plain_when_quoted_and_hex_when_not(token, want):
    assert A.audit_text(token) == want


def test_arguments_come_back_in_order_and_long_ones_are_joined():
    kv = A.audit_kv('argc=4 a0="sh" a1=2D63 a2_len=20 a2[0]="echo hel" a2[1]="lo world" a3="x"')
    assert A.audit_args(kv) == [(0, "sh"), (1, "-c"), (2, "echo hello world"), (3, "x")]
    assert A.audit_args({}) == []
    scrambled = A.audit_kv('a3="d" a2[1]="C" a0="a" a2[0]="c" a1="b"')                # token order is not argument order (and dicts are unordered on Python 2.7)
    assert A.audit_args(scrambled) == [(0, "a"), (1, "b"), (2, "cC"), (3, "d")]


def test_socket_addresses_decode_for_ipv4_and_ipv6_and_everything_else_is_ignored():
    assert A.audit_saddr("02000050C63364040000000000000000") == (4, "198.51.100.4", 80), "hand-computed: family 2, port 0x0050, c6.33.64.04"
    assert A.audit_saddr(saddr6("2001:db8::1", 443)) == (6, "2001:db8::1", 443) and A.audit_saddr(saddr6("::1", 22)) == (6, "::1", 22)
    assert A.audit_saddr("01002F7661722F72756E2F6F6F6C") is None, "a unix socket"
    for bad in ("", None, "0200", "ZZ", "0200005", "0A0001BB", "0300000000000000", "02"):
        assert A.audit_saddr(bad) is None
    assert A.audit_saddr(saddr4("0.0.0.0", 0)) == (4, "0.0.0.0", 0) and A.audit_saddr(saddr4("255.255.255.255", 65535)) == (4, "255.255.255.255", 65535)


def test_audit_keys_split_on_the_group_separator_and_may_be_hex_encoded():
    assert A.audit_keys({"key": '"kavach_exec"'}) == ["kavach_exec"] and A.audit_keys({"key": "(null)"}) == [] and A.audit_keys({}) == []
    assert A.audit_keys({"key": hx("kavach_exec\x1dT1059")}) == ["kavach_exec", "T1059"]


# ------------------------------------------------------------------ assembling events
def test_records_are_grouped_by_timestamp_and_serial_and_an_end_marker_completes_them():
    asm, done = A.AuditAssembler(), []
    for ln in exec_event(10, ["ls", "-l"]):
        d, ok = asm.feed(ln, 1.0)
        assert ok
        done += d
    assert len(done) == 1 and set(done[0]["recs"]) == {"SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE"} and not asm.pending


def test_interleaved_events_are_kept_apart():
    a, b = exec_event(1, ["ls"], ms=1), exec_event(2, ["pwd"], ms=2)
    asm, done = A.AuditAssembler(), []
    for ln in [a[0], b[0], a[1], b[1]] + a[2:] + b[2:]:
        done += asm.feed(ln, 1.0)[0]
    assert sorted(A.audit_args(ev["recs"]["EXECVE"][0])[0][1] for ev in done) == ["ls", "pwd"]


def test_an_event_without_an_end_marker_is_completed_by_the_timeout_and_unrelated_records_never_pile_up():
    asm = A.AuditAssembler(flush_after=3.0)
    for ln in exec_event(5, ["ls"])[:-1]:                         # older auditd versions write no EOE
        assert asm.feed(ln, 100.0)[0] == []
    assert asm.expire(101.0) == [] and len(asm.expire(103.5)) == 1 and not asm.pending
    for i in range(50):
        assert asm.feed(rec("USER_LOGIN", 5, 9000 + i, "pid=1 uid=0 msg='op=login'"), 0.0) == ([], True)
    assert not asm.pending, "records the reader does not use must not create pending events"
    assert asm.feed(rec("EOE", 1, 77, ""), 0.0) == ([], True)


def test_pending_events_are_bounded_and_the_overflow_is_counted_not_hidden():
    asm, handed = A.AuditAssembler(max_pending=5), []
    for i in range(12):
        handed += asm.feed(rec("SYSCALL", 1, i, 'arch=c000003e syscall=59 success=yes pid=%d' % i), 0.0)[0]
    assert len(asm.pending) == 5 and len(handed) == 7 and asm.evicted == 7


def test_garbage_lines_never_raise():
    asm = A.AuditAssembler()
    rnd = random.Random(7)
    for _ in range(300):
        junk = "".join(chr(rnd.randint(1, 126)) for _ in range(rnd.randint(0, 120)))
        asm.feed(junk, 0.0)
        asm.feed("type=SYSCALL msg=audit(1.2:3): " + junk, 0.0)
        asm.feed("type=EXECVE msg=audit(1.2:3): argc=9 a0=" + junk, 0.0)
    for ev in asm.drain():
        A.audit_event_payloads(ev, dict(A._BASE_DEFAULTS["collectors"]["auditd"], keys=[], _exclude_exe=[], _exclude_regex=[]), {}, users)


# ------------------------------------------------------------------ conversion
def test_an_exec_becomes_a_process_start_with_everything_the_record_says():
    (fam, p), = convert(exec_event(10, ["curl", "-s", "http://198.51.100.4/x.sh"]))
    assert fam == "process" and p == {"action": "start", "pid": 4242, "ppid": 4100, "exe": "/usr/bin/curl", "name": "curl", "uid": 33, "user": "www-data", "cmdline": "curl -s http://198.51.100.4/x.sh",
                                      "cwd": "/home/alice", "auid": 1001, "login_user": "alice", "tty": "pts0", "session": "3", "source": "auditd", "source_ref": "audit(%d.100:10)" % T}


def test_unset_login_uid_tty_and_session_are_left_out_not_reported_as_values():
    (_, p), = convert(exec_event(11, ["id"], auid=A.AUDIT_UNSET, tty="(none)", ses="4294967295", exe="/usr/bin/id"))
    assert "auid" not in p and "login_user" not in p and "tty" not in p and "session" not in p and p["user"] == "www-data"


def test_arguments_with_spaces_arrive_hex_encoded_and_are_decoded():
    (_, p), = convert(exec_event(12, ["bash", "-c", "echo hello world; ls /tmp"], exe="/bin/bash"))
    assert p["cmdline"] == "bash -c echo hello world; ls /tmp"


def test_without_an_execve_record_the_command_line_comes_from_the_process_title():
    lines = [l for l in exec_event(13, ["python3", "-m", "http.server"], exe="/usr/bin/python3") if "type=EXECVE" not in l]
    (_, p), = convert(lines)
    assert p["cmdline"] == "python3 -m http.server"


def test_secrets_are_removed_on_the_host_before_anything_is_sent():
    (_, p), = convert(exec_event(14, ["mysql", "-u", "root", "-pHunter2", "shop"], exe="/usr/bin/mysql"))
    assert "Hunter2" not in json.dumps(p) and p["cmdline"] == "mysql -u root -p[REDACTED] shop"
    (_, p), = convert(exec_event(15, ["curl", "-u", "admin:s3cret", "http://x/"]))
    assert "s3cret" not in json.dumps(p)
    (_, p), = convert(exec_event(16, ["env", "DB_PASSWORD=hunter2", "./run.sh"], exe="/usr/bin/env"))
    assert "hunter2" not in json.dumps(p)


def test_very_long_command_lines_are_cut_at_the_schema_limit():
    (_, p), = convert(exec_event(17, ["echo", "x" * 6000], exe="/bin/echo"))
    assert len(p["cmdline"]) == 4096


def test_failed_execs_other_keys_other_architectures_and_exclusions_are_skipped_and_counted():
    c = {}
    assert convert(exec_event(20, ["nonexistent"], success="no"), counters=c) == [] and c == {"failed_exec": 1}
    assert convert(exec_event(21, ["ls"], key="some_cis_rule"), {"keys": ["kavach_exec", "kavach_net"]}, c) == [] and c["other_keys"] == 1
    assert len(convert(exec_event(22, ["ls"], key="kavach_exec"), {"keys": ["kavach_exec"]})) == 1
    assert convert(exec_event(23, ["ls"], arch="40000028"), counters=c) == [] and c["unsupported_arch"] == 1
    assert convert(exec_event(24, ["ls"], exe="/usr/sbin/noisy-monitor"), {"_exclude_exe": [re.compile(r"/usr/sbin/noisy-.*")]}, c) == [] and c["excluded"] == 1
    assert convert(exec_event(25, ["backup", "--nightly"], exe="/usr/bin/backup"), {"_exclude_regex": [re.compile(r"--nightly")]}, c) == [] and c["excluded"] == 2
    assert convert(exec_event(26, ["ls"], syscall=2), counters=c) == [], "a syscall that is not an exec / connect / exit is ignored"


def test_aarch64_uses_its_own_syscall_numbers():
    assert len(convert(exec_event(30, ["ls"], arch="c00000b7", syscall=221))) == 1 and convert(exec_event(31, ["ls"], arch="c00000b7", syscall=59)) == []
    assert len(convert(exec_event(32, ["ls"], arch="c000003e", syscall=322))) == 1, "execveat on x86_64"


def test_a_connect_becomes_an_outbound_connection_without_a_guessed_protocol():
    (fam, p), = convert(connect_event(40))
    assert fam == "network.connection" and p == {"action": "connect", "direction": "outbound", "dst_ip": "198.51.100.4", "dst_port": 80, "pid": 4242, "exe": "/usr/bin/curl", "name": "curl", "uid": 33,
                                                  "user": "www-data", "source": "auditd", "source_ref": "audit(%d.200:40)" % T}
    assert "proto" not in p and "src_ip" not in p and "src_port" not in p, "an audit connect record has neither"


def test_connect_variants_ipv6_succeeded_in_progress_failed_loopback_unix_and_missing_sockaddr():
    c = {}
    assert convert(connect_event(41, ip="2001:db8::1", port=443, v6=True))[0][1]["dst_ip"] == "2001:db8::1"
    assert len(convert(connect_event(42, success="yes", exit_code=0))) == 1
    assert convert(connect_event(43, success="no", exit_code=-111), counters=c) == [] and c["failed_connect"] == 1
    assert len(convert(connect_event(44, success="no", exit_code=-111), {"include_failed_connects": True})) == 1
    assert convert(connect_event(45, ip="127.0.0.1"), counters=c) == [] and convert(connect_event(46, ip="::1", v6=True), counters=c) == [] and c["loopback"] == 2
    assert len(convert(connect_event(47, ip="127.0.0.1"), {"skip_loopback": False})) == 1
    assert convert(connect_event(48, raw_saddr="01002F7661722F72756E2F6F6F6C"), counters=c) == [] and convert(connect_event(49, sock=False), counters=c) == [] and c["not_ip"] == 2


def test_exits_are_reported_only_when_asked_for():
    ev = [rec("SYSCALL", 5, 60, 'arch=c000003e syscall=231 success=yes exit=0 a0=1 a1=0 items=0 ppid=1 pid=4242 auid=1001 uid=33 euid=33 comm="curl" exe="/usr/bin/curl" key="kavach_exit"'), rec("EOE", 5, 60, "")]
    assert convert(ev) == []
    (fam, p), = convert(ev, {"include_exit": True})
    assert fam == "process" and p["action"] == "end" and p["pid"] == 4242 and p["exit_code"] == 1


# ------------------------------------------------------------------ redaction on the host: the shared vectors, and parity with the server
VECTORS = json.load(open(os.path.join(BACKEND, "tests", "cmdline_redaction_vectors.json")))["cases"]


@pytest.mark.parametrize("case", VECTORS, ids=[c["why"][:50] for c in VECTORS])
def test_the_agents_redaction_passes_the_shared_vectors(case):
    assert A.redact_cmdline(case["in"]) == case["out"], case["why"]


def test_the_agent_and_the_server_redact_identically_on_thousands_of_combinations():
    rnd = random.Random(11)
    pieces = [c["in"] for c in VECTORS] + ["--password", "-p", "-pX", "mysql", "sshpass", "-u", "a:b", "TOKEN=", "secret", " ", "'", '"', "|", ";", "&", "Bearer", "abcdef0123456789abcdef", "://", "@", "AKIAABCDEFGHIJKLMNOP",
                                           "-----BEGIN PRIVATE KEY-----", "x\ny", "docker login", "-P3306", "--user=", "pass:", "-pass"]
    for _ in range(3000):
        s = "".join(rnd.choice(pieces) + rnd.choice(["", " ", " ", "="]) for _ in range(rnd.randint(1, 8)))
        assert A.redact_cmdline(s) == server_redact.redact_cmdline(s)[0], repr(s)


def test_agent_redaction_is_idempotent_and_fast_on_hostile_input():
    for c in VECTORS:
        once = A.redact_cmdline(c["in"])
        assert A.redact_cmdline(once) == once
    for s in ("-p" * 2048, "mysql " + "-p " * 1360, "A=" * 2048, "x" * 4096, "--pass " * 585, "https://" + "a:" * 2000 + "@", " -u " + "a" * 4000, "TOKEN=" + "=" * 4000):
        t = time.time()
        A.redact_cmdline(s)
        assert time.time() - t < 0.25, s[:30]


# ------------------------------------------------------------------ the reader (files, rotation, limits)
@pytest.fixture
def agent(tmp_path, monkeypatch):
    cfg = A.platform_defaults("Linux")                                       # the host running the tests may be a Mac: use the Linux defaults explicitly
    cfg["state_dir"] = str(tmp_path / "state")
    os.makedirs(cfg["state_dir"])
    cfg["spool"]["max_events_per_batch"] = 100000
    c = cfg["collectors"]["auditd"]
    c.update(enabled=True, path=str(tmp_path / "audit.log"), keys=[], interval_s=0)
    monkeypatch.setattr(A, "_owner", users)                                  # uid -> name comes from the HOST's account database: pin it so the tests do not depend on the machine
    ag = A.Agent(cfg, {"agent_id": "ag-test-0001", "key": "k"}, None)
    ag.cycle_cfg = ag._auditd_setup(c)
    ag.state = {"off": {}, "asm": A.AuditAssembler(3.0), "counters": {}, "emitted": 0}
    return ag


def write(path, lines, mode="a"):
    with open(path, mode) as f:
        f.write("\n".join(lines) + "\n")


def cycle(ag, now=None):
    n = ag.auditd_cycle(ag.state, ag.cycle_cfg, now if now is not None else time.time())
    return n


def test_a_new_reader_starts_at_the_end_so_history_is_not_replayed(agent):
    path = agent.cycle_cfg["path"]
    write(path, exec_event(1, ["old"]), "w")
    assert cycle(agent) == 0 and agent.sensor_snapshot()["auditd"]["state"] == "ok"
    write(path, exec_event(2, ["new"]))
    assert cycle(agent) == 1 and agent.buf[-1]["payload"]["cmdline"] == "new"


def test_from_beginning_reads_what_is_already_there(agent):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"]) + exec_event(2, ["b"], ms=200), "w")
    assert cycle(agent) == 2 and [e["payload"]["cmdline"] for e in agent.buf] == ["a", "b"]


def test_millisecond_times_print_exactly_including_the_ones_floats_cannot_hold():
    for sec in (1795000000, 0, 1, 2147483647):
        for ms in range(0, 1000, 1):
            assert A.epoch_iso(sec + ms / 1000.0).endswith(".%03dZ" % ms), (sec, ms)
    assert A.epoch_iso(1795000000.9996) == "2026-11-18T11:06:41.000Z", "rounding carries into the next second"
    assert A.epoch_iso(1795000000) == "2026-11-18T11:06:40.000Z" and A.epoch_iso(0) == "1970-01-01T00:00:00.000Z"


def test_events_carry_the_time_the_audit_record_was_written_not_the_time_it_was_read(agent):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"], ms=123), "w")
    cycle(agent)
    assert agent.buf[0]["timestamp"] == A.epoch_iso(T + 0.123) and agent.buf[0]["timestamp"].startswith("2026-")
    assert agent.buf[0]["family"] == "process" and agent.buf[0]["agent"]["version"] == A.VERSION


def test_event_ids_are_stable_so_a_replay_is_collapsed_by_the_server(agent, tmp_path):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"]) + connect_event(2), "w")
    cycle(agent)
    first = [e["event_id"] for e in agent.buf]
    agent.buf.clear()
    agent.state["off"] = {}
    cycle(agent)
    assert [e["event_id"] for e in agent.buf] == first and len(set(first)) == 2


def test_a_partial_last_line_waits_for_the_rest(agent):
    path = agent.cycle_cfg["path"]
    agent.cycle_cfg["from_beginning"] = True
    lines = exec_event(1, ["a"])
    with open(path, "w") as f:
        f.write("\n".join(lines[:-1]) + "\n" + lines[-1][:20])           # the EOE line is cut in the middle
    cycle(agent)
    assert agent.buf == [], "the event is not complete yet"
    with open(path, "a") as f:
        f.write(lines[-1][20:] + "\n")
    assert cycle(agent) == 1 and len(agent.buf) == 1


def test_an_event_that_never_gets_its_end_marker_is_reported_after_the_timeout(agent):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"])[:-1], "w")
    assert cycle(agent, now=1000.0) == 0
    assert cycle(agent, now=1010.0) == 1


def test_the_per_cycle_limit_defers_the_rest_to_the_next_cycle_without_losing_anything(agent):
    agent.cycle_cfg.update(from_beginning=True, max_events_per_cycle=3)
    write(agent.cycle_cfg["path"], sum((exec_event(i, ["c%d" % i], ms=i) for i in range(1, 11)), []), "w")
    total, cycles = 0, 0
    while total < 10 and cycles < 10:
        total += cycle(agent)
        cycles += 1
    assert total == 10 and cycles >= 3 and [e["payload"]["cmdline"] for e in agent.buf] == ["c%d" % i for i in range(1, 11)]
    assert agent.sensor_snapshot()["auditd"]["lag_bytes"] == 0


def test_rotation_reads_the_end_of_the_old_file_first_then_the_new_one(agent):
    path = agent.cycle_cfg["path"]
    write(path, exec_event(1, ["before"]), "w")
    cycle(agent)                                                        # starts at the end
    write(path, exec_event(2, ["unread-at-rotation"]))
    os.rename(path, path + ".1")                                        # auditd rotates: audit.log -> audit.log.1
    write(path, exec_event(3, ["after-rotation"]), "w")
    assert cycle(agent) == 2 and [e["payload"]["cmdline"] for e in agent.buf] == ["unread-at-rotation", "after-rotation"]
    assert agent.state["counters"]["rotations"] == 1


def test_rotation_with_no_old_file_to_read_still_continues_with_the_new_one(agent):
    path = agent.cycle_cfg["path"]
    write(path, exec_event(1, ["x"]), "w")
    cycle(agent)
    os.remove(path)
    write(path, exec_event(2, ["fresh"]), "w")
    assert cycle(agent) == 1 and agent.buf[-1]["payload"]["cmdline"] == "fresh"


def test_a_truncated_file_is_read_again_from_the_start(agent):
    path = agent.cycle_cfg["path"]
    write(path, exec_event(1, ["a"]) + exec_event(2, ["b"], ms=2), "w")
    cycle(agent)
    write(path, exec_event(3, ["c"]), "w")                              # smaller than before: truncated in place
    assert cycle(agent) == 1 and agent.buf[-1]["payload"]["cmdline"] == "c" and agent.state["counters"]["truncations"] == 1


def test_far_behind_the_reader_skips_to_the_end_and_says_so(agent):
    agent.cycle_cfg.update(from_beginning=True, max_lag_mb=0.0001)
    write(agent.cycle_cfg["path"], sum((exec_event(i, ["c"], ms=i) for i in range(1, 60)), []), "w")
    assert cycle(agent) == 0
    s = agent.sensor_snapshot()["auditd"]
    assert s["skipped_bytes"] > 0 and agent.state["counters"]["lag_skips"] == 1 and s["state"] == "ok", "loss is explicit, never silent"


def test_a_missing_log_and_an_unreadable_log_are_reported_with_the_reason(agent):
    assert cycle(agent) == 0
    s = agent.sensor_snapshot()["auditd"]
    assert s["state"] == "not_found" and "auditd" in s["detail"]
    if os.geteuid() == 0:
        pytest.skip("root can read a file with mode 000")
    write(agent.cycle_cfg["path"], exec_event(1, ["a"]), "w")
    os.chmod(agent.cycle_cfg["path"], 0)
    try:
        assert cycle(agent) == 0
        s = agent.sensor_snapshot()["auditd"]
        assert s["state"] == "permission_denied" and "root" in s["detail"]
    finally:
        os.chmod(agent.cycle_cfg["path"], 0o600)


def test_a_malformed_event_is_skipped_and_counted_and_the_others_still_flow(agent, monkeypatch):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"]) + exec_event(2, ["b"], ms=2) + exec_event(3, ["c"], ms=3), "w")
    real = A.audit_event_payloads

    def flaky(ev, cfg, counters, user_of=None):
        if ev["key"][2] == 2:
            raise ValueError("boom")
        return real(ev, cfg, counters, user_of)
    monkeypatch.setattr(A, "audit_event_payloads", flaky)
    assert cycle(agent) == 2 and agent.state["counters"]["errors"] == 1


def test_lines_that_are_not_audit_records_are_counted(agent):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], ["this is not an audit record", "Nov 27 sshd[1]: hello"] + exec_event(1, ["a"]), "w")
    cycle(agent)
    assert agent.sensor_snapshot()["auditd"]["unparsed_lines"] == 2


def test_the_sensor_is_in_every_heartbeat_with_its_numbers(agent):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"]), "w")
    cycle(agent)
    snap = agent.sensor_snapshot()["auditd"]
    assert snap["events"] == 1 and snap["state"] == "ok" and "lag_bytes" in snap and "dropped" in snap and snap["last_read"].endswith("Z")
    probe = agent._auditd_probe(agent.cycle_cfg)
    assert probe["log"] == agent.cycle_cfg["path"] and isinstance(probe["auditd_running"], bool) and probe["keys_configured"] == {}


def test_the_heartbeat_carries_the_sensors_and_passes_the_schema(agent, monkeypatch):
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], exec_event(1, ["a"]), "w")
    cycle(agent)
    sent = []
    monkeypatch.setattr(agent, "emit", lambda fam, payload, source="", event_id=None, ts=None: (sent.append((fam, payload)), agent.stop.set()))
    agent.heartbeat()
    fam, payload = sent[0]
    assert fam == "heartbeat" and payload["sensors"]["auditd"]["state"] == "ok" and payload["sensors"]["auditd"]["events"] == 1
    monkeypatch.setattr(schema, "SCHEMA_DIR", os.path.join(BACKEND, "schemas"))
    monkeypatch.setattr(schema, "_validator", None)
    env = agent.event("heartbeat", json.loads(json.dumps(payload)))
    assert schema.validate(env)[1] is None
    agent.sensors.clear()
    sent.clear()
    agent.stop.clear()
    agent.heartbeat()
    assert "sensors" not in sent[0][1], "a host with no sensor reports none"


def test_configured_keys_are_checked_against_the_rule_files(agent, tmp_path, monkeypatch):
    rules = tmp_path / "kavach.rules"
    rules.write_text("-a always,exit -F arch=b64 -S execve -k kavach_exec\n-w /etc/passwd -p wa -k identity\n")
    real_glob = A.glob.glob
    monkeypatch.setattr(A.glob, "glob", lambda pat: [str(rules)] if "rules.d" in pat else real_glob(pat))
    agent.cycle_cfg["keys"] = ["kavach_exec", "kavach_net"]
    assert agent._auditd_probe(agent.cycle_cfg)["keys_configured"] == {"kavach_exec": True, "kavach_net": False}


def test_a_bad_exclusion_pattern_is_ignored_not_fatal(agent):
    cfg = agent._auditd_setup(dict(agent.cycle_cfg, exclude_regex=["(unclosed", "ok.*"], exclude_exe=["/usr/bin/*"]))
    assert len(cfg["_exclude_regex"]) == 1 and len(cfg["_exclude_exe"]) == 1


# ------------------------------------------------------------------ the offline self-test
SAMPLE = sum((exec_event(1, ["mysql", "-pSecret"], exe="/usr/bin/mysql", ms=1), connect_event(2, ms=2), [rec("USER_LOGIN", 3, 3, "pid=1 uid=0 msg='op=login'"), "junk line"], exec_event(4, ["ls"], key="cis", ms=4)), [])


def test_dump_prints_what_the_agent_would_report_and_what_it_skipped(tmp_path):
    f = tmp_path / "audit.log"
    f.write_text("\n".join(SAMPLE) + "\n")
    out, err = io.StringIO(), io.StringIO()
    assert A.auditd_dump(str(f), out=out, err=err) == 0
    lines = [json.loads(l) for l in out.getvalue().splitlines()]
    assert [(l["family"], l["payload"].get("cmdline") or l["payload"].get("dst_ip")) for l in lines] == [("process", "mysql -p[REDACTED]"), ("network.connection", "198.51.100.4"), ("process", "ls")]
    assert re.search(r"\d+ line\(s\) read, 3 event\(s\) reported, 1 line\(s\) were not audit records", err.getvalue())
    out2, err2 = io.StringIO(), io.StringIO()
    A.auditd_dump(str(f), keys="kavach_exec,kavach_net", out=out2, err=err2)
    assert len(out2.getvalue().splitlines()) == 2 and "other_keys" in err2.getvalue(), "the key filter works in the self-test too"
    out3 = io.StringIO()
    A.auditd_dump(str(f), limit=1, out=out3, err=io.StringIO())
    assert len(out3.getvalue().splitlines()) == 1
    assert A.auditd_dump(str(tmp_path / "missing.log"), out=io.StringIO(), err=io.StringIO()) == 2


def test_the_command_line_flag_runs_the_self_test_without_any_enrollment_or_config(tmp_path, capsys):
    f = tmp_path / "audit.log"
    f.write_text("\n".join(SAMPLE) + "\n")
    assert A.main(["--auditd-dump", str(f), "--config", str(tmp_path / "does-not-exist.json")]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 3


# ------------------------------------------------------------------ configuration and profiles
def test_the_agents_own_connections_and_helper_commands_are_not_reported(agent, monkeypatch):
    """with the audit rules active, the agent's own connect() calls are audited: reporting them would make every event cause another one (a feedback loop)"""
    me = os.getpid()
    c = {}
    own = dict(agent.cycle_cfg)
    assert own["_self_pid"] == me and own["skip_self"] is True
    asm = A.AuditAssembler(0)
    out = []
    for ln in connect_event(1, pid=me, exe="/usr/bin/python3", ms=1) + exec_event(2, ["journalctl", "-n", "1"], pid=999999, ppid=me, exe="/usr/bin/journalctl", ms=2) + exec_event(3, ["ls"], pid=999998, ppid=1, ms=3):
        done, _ = asm.feed(ln, 0.0)
        for ev in done:
            out += A.audit_event_payloads(ev, own, c, users)
    assert [(f, p["pid"]) for f, p, _, _ in out] == [("process", 999998)] and c == {"self": 2}
    assert convert(connect_event(4, pid=me), {"_self_pid": me, "skip_self": False}) != [], "the exclusion can be switched off"
    assert convert(connect_event(5, pid=me)) != [], "no self pid known (the offline self-test): nothing is skipped"


def test_building_events_does_not_open_a_socket_per_event(monkeypatch, agent):
    """local_ips() used to connect() a UDP socket for EVERY event; it is cached for a minute"""
    made = []
    real = A.socket.socket

    def counting(*a, **k):
        made.append(1)
        return real(*a, **k)
    monkeypatch.setattr(A.socket, "socket", counting)
    A._LOCAL_IPS[0] = 0.0
    for i in range(500):
        agent.event("process", {"action": "start", "pid": i})
    assert len(made) <= 1
    A._LOCAL_IPS[0] = time.time() - 61                       # after a minute it is refreshed
    agent.event("process", {"action": "start", "pid": 1})
    assert len(made) == 2


def test_the_reader_is_off_by_default_linux_only_and_a_profile_can_switch_it_on_but_not_redirect_it(tmp_path):
    assert A.platform_defaults("Linux")["collectors"]["auditd"]["enabled"] is False
    assert "auditd" not in A.platform_defaults("Darwin")["collectors"] and "auditd" not in A.platform_defaults("Windows")["collectors"]
    clean, errs = A.validate_profile({"collectors": {"auditd": {"enabled": True, "keys": ["kavach_exec"], "exclude_exe": ["/usr/sbin/*"], "include_exit": False, "interval_s": 5}}})
    assert errs == [] and clean["collectors"]["auditd"]["keys"] == ["kavach_exec"]
    for bad in ({"path": "/etc/shadow"}, {"enabled": "yes"}, {"keys": "kavach"}, {"keys": [1]}, {"include_exit": 1}, {"nonsense": 1}, {"interval_s": 0}):
        _, errs = A.validate_profile({"collectors": {"auditd": bad}})
        assert errs, bad
    assert "path" not in A.PROFILE_ALLOWED["auditd"], "a profile must never be able to point the reader at another file"
    _, errs = A.validate_profile({"collectors": {"auditd": {"path": "/etc/shadow"}}})
    assert any("may not be set by a profile" in e for e in errs), errs
    prof = json.load(open(os.path.join(BACKEND, "agent", "profiles", "edr-linux.json")))
    assert A.validate_profile(prof["config"])[1] == [] and prof["config"]["collectors"]["auditd"]["enabled"] is True


def test_the_example_audit_rules_use_exactly_the_keys_the_agent_filters_on():
    text = open(os.path.join(BACKEND, "agent", "auditd", "kavach-edr.rules")).read()
    rules = [l for l in text.splitlines() if l.startswith("-a ")]
    keys = set(re.findall(r"-k (\w+)", "\n".join(rules)))
    assert keys == set(A._BASE_DEFAULTS["collectors"]["auditd"]["keys"]) and len(rules) == 4
    assert "-e 2" not in "\n".join(rules) and all("success=1" in r or "EINPROGRESS" in r for r in rules)


def test_the_version_is_bumped_for_the_new_collector():
    assert tuple(int(x) for x in A.VERSION.split(".")) >= (1, 6, 0)      # the auditd reader arrived in 1.6.0; later fixes may raise it


# ------------------------------------------------------------------ Python 2.7 compatibility (there is no Python 2 here: a static guard against Python-3-only syntax and calls)
def test_the_agent_source_has_no_python_3_only_syntax_or_calls():
    tree = ast.parse(open(AGENT_PATH).read())
    bad = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.JoinedStr, ast.Nonlocal, ast.AnnAssign, ast.AsyncFunctionDef, ast.Await, ast.YieldFrom, ast.NamedExpr, ast.Starred)) and not isinstance(n, ast.Starred):
            bad.append((type(n).__name__, getattr(n, "lineno", 0)))
        if isinstance(n, (ast.FunctionDef, ast.Lambda)):
            a = n.args
            if a.kwonlyargs or getattr(a, "posonlyargs", []):
                bad.append(("keyword-only/positional-only arguments", n.lineno))
            if isinstance(n, ast.FunctionDef) and (n.returns or any(x.annotation for x in a.args + a.kwonlyargs)):
                bad.append(("annotation", n.lineno))
        if isinstance(n, ast.Attribute) and n.attr in ("removeprefix", "removesuffix", "isascii", "from_bytes", "to_bytes", "fromhex") or (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "hex"):
            bad.append(("py3-only method " + n.attr if isinstance(n, ast.Attribute) else "bytes.hex()", n.lineno))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("print",) and any(k.arg in ("flush",) for k in n.keywords):
            bad.append(("print(flush=)", n.lineno))
        if isinstance(n, ast.Dict) and any(k is None for k in n.keys):
            bad.append(("dict unpacking {**x}", n.lineno))
        if isinstance(n, ast.Call) and any(isinstance(a, ast.Starred) for a in n.args[1:]):
            pass
    assert not bad, bad
    src = open(AGENT_PATH).read()
    assert not re.search(r"\(\?[aiLmsux]+:", src), "scoped inline regex flags need Python 3.6+"
    assert not re.search(r"\bfrom __future__ import annotations\b", src)


# ------------------------------------------------------------------ the contract with the server
sys.path.insert(0, os.path.join(BACKEND, "tests"))
from test_process_telemetry import handle, processor, rows  # noqa: E402,F401  (the processor fixture and helpers of the server-side tests)


CHAIN = (exec_event(1, ["curl", "-s", "-u", "admin:s3cret", "http://198.51.100.4/x.sh"], ms=1) + connect_event(2, ms=2) + connect_event(3, ip="2001:db8::7", v6=True, ms=3)
         + exec_event(4, ["bash", "-c", "id; whoami"], exe="/bin/bash", ms=4, auid=A.AUDIT_UNSET, tty="(none)", ses="4294967295")
         + exec_event(5, ["mysql", "-u", "root", "-pHunter2", "shop"], exe="/usr/bin/mysql", ms=5))


def test_every_event_the_reader_produces_passes_the_servers_schema_and_reaches_typed_rows(agent, processor, monkeypatch):
    """the whole chain: audit records -> the agent -> the JSON that goes over the wire -> the server's real schema and processor -> the rows that are stored"""
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], CHAIN, "w")
    cycle(agent)
    assert [e["family"] for e in agent.buf] == ["process", "network.connection", "network.connection", "process", "process"]
    wire = [json.loads(json.dumps(e)) for e in agent.buf]                              # exactly what is sent
    assert all(w["timestamp"].startswith("2026-") for w in wire) and "s3cret" not in json.dumps(wire) and "Hunter2" not in json.dumps(wire), "nothing secret leaves the host"
    p = processor.Processor()
    stored = {"process_events": [], "network_events": [], "events": []}
    for w in wire:
        _, out = handle(processor, w, p)                                                  # validates against the real schema, then runs the real handler
        for t in stored:
            stored[t] += rows(out, t)
    assert len(stored["process_events"]) == 3 and len(stored["network_events"]) == 2 and len(stored["events"]) == 5
    curl, bash, mysql = stored["process_events"]
    assert (curl["name"], curl["cmdline"], curl["user"], curl["login_user"], curl["ppid"], curl["source"], curl["ts"]) == ("curl", "curl -s -u admin:[REDACTED] http://198.51.100.4/x.sh", "www-data", "alice", 4100, "auditd", "2026-11-18 11:06:40.001")
    assert bash["auid"] == 4294967295 and bash["login_user"] == "" and mysql["cmdline"] == "mysql -u root -p[REDACTED] shop"
    n4, n6 = stored["network_events"]
    assert (n4["dst_ip"], n4["dst_port"], n4["direction"], n4["proto"], n4["pid"], n4["name"], n4["src_ip"]) == ("198.51.100.4", 80, "outbound", "", 4242, "curl", "") and n6["dst_ip"] == "2001:db8::7"


def test_a_log_written_by_the_documented_format_survives_a_second_agent_restart_without_duplicates(agent, tmp_path):
    """the offset file lets a restarted reader continue where it stopped, and ids are stable if it ever re-reads"""
    agent.cycle_cfg["from_beginning"] = True
    write(agent.cycle_cfg["path"], CHAIN[:len(CHAIN) // 2], "w")
    cycle(agent)
    saved = json.loads(json.dumps(agent.state["off"]))
    seen = {e["event_id"] for e in agent.buf}
    agent.buf.clear()
    agent.state = {"off": saved, "asm": A.AuditAssembler(3.0), "counters": {}, "emitted": 0}          # a new process, the offset loaded from disk
    write(agent.cycle_cfg["path"], CHAIN[len(CHAIN) // 2:])
    cycle(agent, now=time.time() + 10)
    assert not ({e["event_id"] for e in agent.buf} & seen)
