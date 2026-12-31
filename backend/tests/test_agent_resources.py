"""Agent resource readings (agent 1.3.0) and how the processor stores them. Run: python3 -m pytest backend/tests/test_agent_resources.py   (no network)"""
import importlib.util
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "backend", "services", "common")]


def load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sa = load("siem_agent_res", "backend", "agent", "siem_agent.py")
agent_status = load("agent_status_res", "backend", "services", "processor", "agent_status.py")


def test_linux_parsers():
    assert sa.parse_proc_stat("cpu  100 0 50 800 50 0 0 0 7 0\ncpu0 1 1 1 1\n") == (150, 1000)
    assert sa.parse_meminfo("MemTotal: 1000 kB\nMemFree: 10 kB\nMemAvailable: 400 kB\n") == (1024000, 614400)
    with pytest.raises(ValueError):
        sa.parse_meminfo("MemTotal: 1000 kB\n")                      # no MemAvailable: unknown, not guessed from MemFree
    dev = "Inter-|   Receive\n face |bytes\n    lo: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n  eth0: 500 1 0 0 0 0 0 0 700 1 0 0 0 0 0 0\ndocker0: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\nveth12: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n"
    assert sa.parse_proc_net_dev(dev) == {"eth0": (500, 700)}


def test_macos_and_windows_parsers():
    top = "CPU usage: 50.0% user, 20.0% sys, 30.0% idle\n...\nCPU usage: 10.0% user, 5.5% sys, 84.5% idle\n"
    assert sa.parse_mac_top_cpu(top) == pytest.approx(15.5)
    with pytest.raises(ValueError):
        sa.parse_mac_top_cpu("CPU usage: 50.0% user, 20.0% sys, 30.0% idle\n")
    vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages active: 10.\nPages wired down: 5.\nPages occupied by compressor: 1.\n"
    assert sa.parse_vm_stat(vm) == 16 * 16384
    # real output shape from macOS: some rows have no address column, only en* counts, link rows only
    ib = ("Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\nen0 1500 <Link#11> 1c:57:dc:6a:be:92 0 0 0 2659538 0 1641464206 0\n"
          "en0 1500 192.168.30/23 192.168.30.249 0 - 0 2659549 - 1641467434 -\nutun0 1380 <Link#15> 0 0 0 9 0 740 0\nen5* 1500 <Link#12> 4 0 40 5 0 50 0\n")
    assert sa.parse_netstat_ib(ib) == {"en0": (0, 1641464206), "en5": (40, 50)}
    assert sa.parse_netstat_e("Interface Statistics\n\n                           Received            Sent\n\nOctets                    1234567         7654321\nUnicast packets 10 20\n") == (1234567, 7654321)


def test_zero_received_with_traffic_sent_is_not_reported_as_zero(monkeypatch):
    monkeypatch.setattr(sa, "_command_output", lambda args, timeout=20: "en0 1500 <Link#11> aa 0 0 0 5 0 5000 0\n")
    s = sa.ResourceSampler("Darwin")
    for _ in range(2):
        net = s.network()
        assert "rx_bytes" not in net and "rx_bytes_per_s" not in net and net["tx_bytes"] == 5000 and "rx_unavailable" in net


def test_network_rate_needs_two_readings_and_skips_counter_resets(monkeypatch):
    readings = iter([(1000, 2000), (3000, 2500), (10, 10)])
    clock = iter([100.0, 110.0, 120.0])
    monkeypatch.setattr(sa, "parse_netstat_ib", lambda text: {"en0": next(readings)})
    monkeypatch.setattr(sa, "_command_output", lambda *a, **k: "")
    monkeypatch.setattr(sa.time, "time", lambda: next(clock))
    s = sa.ResourceSampler("Darwin")
    first, second, reset = s.network(), s.network(), s.network()
    assert "rx_bytes_per_s" not in first
    assert (second["rx_bytes_per_s"], second["tx_bytes_per_s"], second["window_s"]) == (200.0, 50.0, 10)
    assert "rx_bytes_per_s" not in reset


def test_one_failing_reading_is_named_and_the_rest_still_arrive(monkeypatch):
    s = sa.ResourceSampler("Linux")
    monkeypatch.setattr(s, "cpu", lambda: {"percent": 1.0})
    monkeypatch.setattr(s, "memory", lambda: (_ for _ in ()).throw(IOError("denied")))
    monkeypatch.setattr(s, "disk", lambda: {"total_bytes": 1})
    monkeypatch.setattr(s, "network", lambda: {"tx_bytes": 1})
    out = s.sample()
    assert "memory" not in out and "denied" in out["errors"]["memory"] and out["cpu"] == {"percent": 1.0}


def beat(collectors_cfg, sampler):
    sent = []

    class Fake(object):
        cfg = dict({"heartbeat_interval_s": 60, "collectors": {}}, **collectors_cfg)
        started, transport, stats = 0, None, {}
        health = sa.SourceHealth()
        resources = sampler

        class stop(object):
            @staticmethod
            def wait(s):
                return True

        class spool(object):
            @staticmethod
            def pending_files():
                return 0

        def emit(self, family, payload, source=""):
            sent.append(payload)

    sa.Agent.heartbeat(Fake())
    return sent[0]


def test_heartbeat_carries_readings_can_be_turned_off_and_survives_a_crash():
    class Good(object):
        def sample(self):
            return {"cpu": {"percent": 3.0}}

    class Bad(object):
        def sample(self):
            raise RuntimeError("boom")

    assert beat({}, Good())["metrics"] == {"cpu": {"percent": 3.0}}
    assert beat({"resource_metrics": False}, Bad())["metrics"] == {"disabled": True}
    assert "metrics" not in beat({}, Bad())


def test_heartbeat_with_readings_passes_the_event_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(ROOT, "backend", "schemas", "event.v1.json")))
    ref = dict(schema, **{"$ref": "#/%s/heartbeat" % ("$defs" if "$defs" in schema else "definitions")})
    for k in ("type", "required", "properties", "allOf", "oneOf", "if", "then", "additionalProperties"):
        ref.pop(k, None)
    jsonschema.validate({"metrics": {"cpu": {"percent": 3.0}}}, ref)


def test_processor_keeps_only_known_numbers():
    clean = lambda m: agent_status.clean_metrics(m, lambda s: (s, 0))
    assert clean(None) == "" and clean({}) == "" and clean("x") == ""
    assert json.loads(clean({"disabled": True})) == {"disabled": True}
    got = json.loads(clean({"cpu": {"percent": float("nan"), "cores": 8, "evil": "y" * 999}, "memory": {"total_bytes": -1, "used_bytes": True},
                            "network": {"tx_bytes": 5, "interfaces": ["en0", 3], "rx_unavailable": "why"}, "errors": {"disk": "no", "other": "x"}, "junk": {"a": 1}}))
    assert got == {"cpu": {"cores": 8}, "network": {"tx_bytes": 5, "rx_unavailable": "why", "interfaces": ["en0"]}, "errors": {"disk": "no"}}
