"""Benchmark of the agent's auditd reader on a SYNTHETIC audit log (NOT part of the unit suite). The records are hand-written in the documented format (see test_agent_auditd.py): the numbers
say how fast the parser is on that shape, not how a real host behaves.

  PYTHONPATH=backend/services/common:backend/services/processor python3 backend/tests/auditd_bench.py [events]      (default 60000 exec + 60000 connect events)"""
import importlib.util
import os
import resource
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_agent_auditd as T  # noqa: E402

A = T.A
N = int(sys.argv[1]) if len(sys.argv) > 1 else 60000


def rss_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1e6 if sys.platform == "darwin" else 1e3)


def build(path):
    cmds = [["ls", "-la", "/var/log"], ["bash", "-c", "cd /srv/app && ./deploy.sh --env prod --verbose"], ["curl", "-s", "-u", "svc:s3cret", "https://api.example.com/v1/items?page=2"],
            ["python3", "-m", "http.server", "8080"], ["mysql", "-u", "app", "-pHunter2", "shop", "-e", "select count(*) from orders"], ["systemctl", "status", "nginx"]]
    with open(path, "w") as f:
        for i in range(N):
            ms = i % 1000
            f.write("\n".join(T.exec_event(i * 2, cmds[i % len(cmds)], pid=10000 + i % 30000, ppid=1 + i % 500, exe="/usr/bin/" + cmds[i % len(cmds)][0], ms=ms)) + "\n")
            f.write("\n".join(T.connect_event(i * 2 + 1, ip="198.51.100.%d" % (1 + i % 250), port=443, pid=10000 + i % 30000, ms=ms)) + "\n")


def main():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "audit.log")
    t = time.time()
    build(path)
    size = os.path.getsize(path)
    lines = sum(1 for _ in open(path))
    print("synthetic log: %d events, %d lines, %.0f MB (built in %.1fs)" % (2 * N, lines, size / 1e6, time.time() - t))
    cfg = dict(A._BASE_DEFAULTS["collectors"]["auditd"], keys=[], _exclude_exe=[], _exclude_regex=[], max_events_per_cycle=10 ** 9)
    # 1. parse + convert only
    asm, counters, n, t0 = A.AuditAssembler(0), {}, 0, time.time()
    with open(path, "rb") as f:
        for raw in f:
            done, _ = asm.feed(A._s(raw).rstrip("\r\n"), 0.0)
            for ev in done:
                n += len(A.audit_event_payloads(ev, cfg, counters, T.users))
    dt = time.time() - t0
    print("parse + convert        : %7.0f events/s  %8.0f lines/s  (%d events in %.1fs, one core)" % (n / dt, lines / dt, n, dt))
    # 2. the real reader cycle: file reading, assembling, converting, building the envelope (os info, agent id, ...) and buffering
    state_dir = os.path.join(d, "state")
    os.makedirs(state_dir)
    c2 = A.platform_defaults("Linux")
    c2["state_dir"] = state_dir
    c2["spool"]["max_events_per_batch"] = 10 ** 9
    ag = A.Agent(c2, {"agent_id": "ag-bench-0001", "key": "k"}, None)
    acfg = ag._auditd_setup(dict(c2["collectors"]["auditd"], path=path, keys=[], from_beginning=True, max_events_per_cycle=10 ** 9))
    st = {"off": {}, "asm": A.AuditAssembler(3.0), "counters": {}, "emitted": 0}
    t0 = time.time()
    emitted = ag.auditd_cycle(st, acfg, time.time())
    dt = time.time() - t0
    print("full reader cycle      : %7.0f events/s  (%d events in %.1fs, envelopes built)  peak RSS %.0f MB" % (emitted / dt, emitted, dt, rss_mb()))
    # 3. redaction alone
    cmd = "mysql -u app -pHunter2 shop -e 'select 1' ; curl -u a:b https://x/y DB_PASSWORD=z " + "x" * 200
    t0 = time.time()
    for _ in range(20000):
        A.redact_cmdline(cmd)
    print("command-line redaction : %7.0f lines/s" % (20000 / (time.time() - t0)))
    print("an agent that sees E events/s needs about %.1f%% of one core per 1000 events/s (full cycle)" % (100.0 * 1000 / (emitted / dt)))


if __name__ == "__main__":
    main()
