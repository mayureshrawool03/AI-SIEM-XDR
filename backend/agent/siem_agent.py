#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""SIEM/XDR monitoring agent - ONE codebase for Python 2.7 and Python 3.x, standard library only.

Collectors : log tailing, file integrity monitoring (metadata + SHA-256 only), software inventory,
             process / network metadata.
Transport  : HTTPS to the ingestion API, TLS >= 1.2 with certificate AND hostname verification, never downgraded.
             On interpreters that cannot do that (Python < 2.7.9) the agent refuses to open network
             connections and runs in spool-only mode (see docs/agent.md, "Legacy TLS").
Resilience : bounded on-disk spool, exponential backoff with jitter, Retry-After honoured.
Privacy    : file CONTENT is never read except to hash it; process command lines are off by default;
             secrets are masked before logging; the API key is never logged.

Supported OS: Linux (primary: logs, FIM, software, processes, ports). macOS: unified-log auth events + log files, FIM, applications,
processes and listening ports (run as root). Windows: Event Log (security, system, PowerShell, Defender), FIM, installed software,
processes and ports (needs Python 3.8+, run as SYSTEM). Other POSIX systems: logs + FIM only. See docs/agent.md for what each platform collects.
"""
from __future__ import print_function

import argparse
import binascii
import calendar
import collections
import errno
import fnmatch
import glob
import gzip
import hashlib
import io
import json
import logging
import logging.handlers
import os
import platform
import random
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid

try:                      # py3
    from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
    from urllib.error import HTTPError, URLError
    from urllib.parse import urlparse
except ImportError:       # py2
    from urllib2 import Request, build_opener, HTTPSHandler, HTTPRedirectHandler, HTTPError, URLError
    from urlparse import urlparse

try:
    import pwd
except ImportError:
    pwd = None

try:                      # py3
    import http.client as httplib
except ImportError:       # py2
    import httplib

VERSION = "1.6.2"
SCHEMA_VERSION = "1.0"
PY2 = sys.version_info[0] == 2
RUNTIME = "python%d.%d.%d" % sys.version_info[:3]
log = logging.getLogger("siem-agent")

SYSTEM = platform.system()                 # Linux | Darwin | Windows
IS_WIN = SYSTEM == "Windows"
IS_MAC = SYSTEM == "Darwin"
if IS_WIN:
    DEFAULT_CONFIG = os.path.join(os.environ.get("ProgramData", "C:\\ProgramData"), "SiemAgent", "config.json")
    DEFAULT_STATE = os.path.join(os.environ.get("ProgramData", "C:\\ProgramData"), "SiemAgent", "state")
else:
    DEFAULT_CONFIG = "/etc/siem-agent/config.json"
    DEFAULT_STATE = "/var/lib/siem-agent"

_BASE_DEFAULTS = {
    "server_url": "https://localhost:8482",
    "ca_file": "",
    "state_dir": DEFAULT_STATE,
    "log_file": "",                        # optional rotating log file (the Windows installer sets one)
    "hostname": "",
    "heartbeat_interval_s": 60,
    "resource_metrics": True,              # CPU, memory, system disk and network counters in each heartbeat (Host Overview)
    "spool": {"max_mb": 64, "flush_interval_s": 5, "max_events_per_batch": 200},
    "collectors": {
        "logs": {"enabled": True, "files": ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages"],
                 "from_beginning": False, "max_line_bytes": 8192, "max_lines_per_cycle": 2000, "max_continuation_lines": 20, "exclude_regex": []},
        # systemd journal (docs/system-logs.md). "auto" = only when no syslog file source exists on this host, so one message is not collected twice.
        "journald": {"enabled": "auto", "interval_s": 15, "min_priority": 6, "max_events_per_cycle": 1000, "timeout_s": 30, "exclude_regex": []},
        "fim": {"enabled": True, "paths": ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh"],
                "exclude": ["*.swp", "*~", "/etc/ssh/ssh_host_*"], "interval_s": 300, "max_hash_bytes": 52428800,
                "max_files": 20000, "emit_baseline": True},
        "inventory": {"enabled": True, "software_interval_s": 3600, "process_interval_s": 300,
                      "collect_cmdline": False, "map_pids": True},
        # server configuration assessment (docs/configuration-assessment.md): READS a fixed list of settings and reports them. Nothing is changed on the host.
        "configuration": {"enabled": True, "interval_s": 3600},
        # Docker containers (docs/agent-docker.md). OFF until you enable it AND give the agent's service account access to the Docker socket, which is root-equivalent on that host:
        # see backend/agent/docker/. The agent only issues read-only GET requests (container list and inspect, image list, event stream); it never starts, stops or changes anything.
        "docker": {"enabled": False, "socket": "/var/run/docker.sock", "interval_s": 300, "events": True, "exclude_name_regex": [], "max_containers": 500, "max_images": 500},
        # Linux audit log -> process / network.connection events (docs/agent-auditd.md). OFF until you deploy the audit rules (backend/agent/auditd/kavach-edr.rules) and enable it:
        # the agent only reads what auditd writes. `keys` limits it to records carrying those audit rule keys ([] = every execve / connect in the log).
        "auditd": {"enabled": False, "path": "/var/log/audit/audit.log", "interval_s": 2, "keys": ["kavach_exec", "kavach_net"], "include_exit": False, "include_failed_connects": False,
                   "skip_loopback": True, "skip_self": True, "exclude_exe": [], "exclude_regex": [], "max_events_per_cycle": 5000, "max_line_bytes": 16384, "from_beginning": False, "flush_after_s": 3.0, "max_lag_mb": 256},
    },
}

# macOS unified log: only security-relevant messages. loginwindow and authd log constantly (thousands of lines an hour) and say nothing useful, so they are NOT collected
# wholesale: authd only when it grants or refuses a privilege, opendirectoryd only for failed authentication, sudo only for command lines and failures.
MAC_PREDICATE = ('(process == "sshd") OR (process == "su") OR (process == "login") OR (process == "screensharingd") '
                 'OR (process == "sudo" AND (eventMessage CONTAINS "COMMAND=" OR eventMessage CONTAINS[c] "incorrect password" OR eventMessage CONTAINS[c] "authentication failure" '
                 'OR eventMessage CONTAINS[c] "not in the sudoers" OR eventMessage CONTAINS[c] "NOT in sudoers")) '
                 'OR (process == "opendirectoryd" AND (eventMessage CONTAINS[c] "authentication failed" OR eventMessage CONTAINS[c] "VerifyPassword failed" OR eventMessage CONTAINS[c] "Failed SecureToken")) '
                 'OR (process == "authd" AND (eventMessage CONTAINS[c] "authorizing right" OR eventMessage CONTAINS[c] "failed to authorize")) '
                 'OR (process == "SecurityAgent" AND eventMessage CONTAINS[c] "fail")')
# macOS system health: ERROR and FAULT messages from a short list of system processes only (kernel, launchd, configd, powerd, policy and security daemons).
# No app, user-document or network-content logs, and nothing below error level, so volume stays small and unrelated personal data is not pulled in.
MAC_SYSTEM_PROCESSES = ("kernel", "launchd", "configd", "powerd", "syspolicyd", "securityd", "trustd", "diskarbitrationd", "opendirectoryd", "xpcproxy")
MAC_SYSTEM_PREDICATE = "(messageType == error OR messageType == fault) AND (%s)" % " OR ".join('process == "%s"' % x for x in MAC_SYSTEM_PROCESSES)
# Windows Event Log channel -> event ids collected by default. 4688 (process creation) is left out: it is only logged when auditing is on and is very noisy;
# add it, with "include_cmdline", if you have enabled "Audit Process Creation".
WIN_CHANNELS = {
    "Security": [4624, 4625, 4648, 4697, 4698, 4702, 4719, 4720, 4722, 4724, 4726, 4728, 4732, 4738, 4740, 4756, 1102,
                 4608, 4609, 4616, 4723, 4725, 4767],          # startup, shutdown, system time change, password change, account disabled / unlocked
    "System": [7045, 104, 41, 1074, 6005, 6006, 6008, 7000, 7009, 7023, 7024, 7026, 7031, 7034, 7040],      # boot / shutdown / crash and service state changes
    "Microsoft-Windows-PowerShell/Operational": [4104],
    "Microsoft-Windows-Windows Defender/Operational": [1116, 1117, 5001, 5007],
}
# A longer list is read with several queries: Windows is understood to reject an event query with too many conditions (about 22 or more). Two more are added per query.
WIN_IDS_PER_QUERY = 18


def platform_defaults(system=None):
    """DEFAULTS adjusted for the operating system (a function so every platform's defaults can be tested from any machine)."""
    system = system or SYSTEM
    d = json.loads(json.dumps(_BASE_DEFAULTS))
    c = d["collectors"]
    if system == "Darwin":
        c["logs"]["files"] = []                      # the unified log (macos_log) is the source; system.log is mostly chatter in a format the decoders do not parse
        c["fim"]["paths"] = ["/etc/hosts", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config", "/etc/pam.d", "/Library/LaunchDaemons", "/Library/LaunchAgents",
                             "/usr/local/bin", "/usr/local/sbin", "/etc/zshrc", "/etc/profile"]
        c["fim"]["exclude"] = ["*.swp", "*~", ".DS_Store"]
        c.pop("journald", None)
        c.pop("auditd", None)                        # Linux only
        c.pop("configuration", None)                 # no macOS configuration checks exist
        c["macos_log"] = {"enabled": True, "interval_s": 60, "predicate": MAC_PREDICATE, "timeout_s": 90, "max_events_per_cycle": 2000}
        c["macos_system"] = {"enabled": True, "interval_s": 120, "predicate": MAC_SYSTEM_PREDICATE, "timeout_s": 90, "max_events_per_cycle": 1000, "exclude_regex": []}
    elif system == "Windows":
        root = os.environ.get("SystemRoot", "C:\\Windows") if IS_WIN else "C:\\Windows"
        pd = os.environ.get("ProgramData", "C:\\ProgramData") if IS_WIN else "C:\\ProgramData"
        c.pop("journald", None)
        c.pop("auditd", None)                        # Linux only (Windows uses Sysmon, read through the Windows event reader)
        c["logs"] = {"enabled": False, "files": [], "from_beginning": False, "max_line_bytes": 8192, "max_lines_per_cycle": 2000}
        c["fim"]["paths"] = [root + "\\System32\\drivers\\etc\\hosts", pd + "\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", root + "\\System32\\Tasks",
                             root + "\\System32\\GroupPolicy\\Machine\\Scripts"]
        c["fim"]["exclude"] = ["*.tmp", "desktop.ini"]
        c["windows_events"] = {"enabled": True, "interval_s": 30, "channels": dict(WIN_CHANNELS), "max_events_per_cycle": 500, "include_cmdline": False, "timeout_s": 60}
    return d


DEFAULTS = platform_defaults(SYSTEM)

_SECRET_RX = re.compile(r"(?i)(api[_-]?key|token|password|secret)(['\"]?\s*[:=]\s*['\"]?)([^\s'\",}]+)")


def _s(x):
    """Return a JSON-safe text string on both interpreters (invalid bytes replaced)."""
    if x is None:
        return ""
    if PY2:
        if isinstance(x, str):
            return x.decode("utf-8", "replace")
        if isinstance(x, (int, long, float)):          # noqa: F821  numbers (a process id, an event id) are text here, not an error
            return str(x).decode("ascii")
        return x
    if isinstance(x, bytes):
        return x.decode("utf-8", "replace")
    if not isinstance(x, str):
        x = str(x)
    return x.encode("utf-8", "replace").decode("utf-8")


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return _SECRET_RX.sub(r"\1\2[REDACTED]", logging.Formatter.format(self, record))


def now_iso():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


def deep_merge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            deep_merge(base[k], v)
        else:
            base[k] = v
    return base


class ConfigError(Exception):
    """The configuration file exists but cannot be used. The message says which file and why, so a service log or an installer can show it."""


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.isfile(path):
        try:
            with io.open(path, "r", encoding="utf-8") as f:
                over = json.load(f)
        except ValueError as e:                    # json.JSONDecodeError is a ValueError; so is a bad UTF-8 byte sequence
            raise ConfigError("%s is not valid JSON (%s). Fix or restore the file (a copy of the defaults is config.example.json)." % (path, e))
        except (IOError, OSError) as e:
            raise ConfigError("%s cannot be read (%s). The service account needs read access to it." % (path, e.strerror or type(e).__name__))
        if not isinstance(over, dict):
            raise ConfigError("%s must hold a JSON object" % path)
        deep_merge(cfg, over)
    return cfg


def run_cmd_ex(args, timeout=60):
    """(returncode, stdout, stderr); returncode is None when the program could not be started. Works on Python 2.7 (no timeout kwarg there)."""
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except (OSError, IOError) as e:
        return None, "", "%s" % e
    t = threading.Timer(timeout, lambda: p.poll() is None and p.kill())
    t.start()
    try:
        out, err = p.communicate()
    finally:
        t.cancel()
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def run_cmd(args, timeout=60):
    rc, out, _ = run_cmd_ex(args, timeout)
    return out if rc == 0 else None


def run_lines(args, max_lines, timeout=30):
    """Like run_cmd_ex but reads at most max_lines of output and then stops the program, so a long backlog cannot exhaust memory. -> (rc, [lines], stderr, truncated)."""
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except (OSError, IOError) as e:
        return None, [], "%s" % e, False
    t = threading.Timer(timeout, lambda: p.poll() is None and p.kill())
    t.start()
    lines, trunc = [], False
    try:
        for raw in iter(p.stdout.readline, b""):
            lines.append(raw.decode("utf-8", "replace"))
            if len(lines) >= max_lines:
                trunc = True
                p.kill()
                break
        err = p.stderr.read().decode("utf-8", "replace") if not trunc else ""
        p.wait()
    finally:
        t.cancel()
    return (0 if trunc else p.returncode), lines, err, trunc


# ----------------------------------------------------------------------------- TLS / transport
class TLSUnsupported(Exception):
    pass


def make_ssl_context(ca_file):
    """Strict context or an exception. There is deliberately NO insecure fallback."""
    if not hasattr(ssl, "create_default_context"):
        raise TLSUnsupported("Python %s lacks ssl.create_default_context (needs 2.7.9+ or 3.4+)" % RUNTIME)
    # ask whether TLS 1.2 is supported. HAS_TLSv1_2 exists from Python 3.7; older ones (2.7) only show it through the protocol constant, which newer Pythons may no longer define
    if not getattr(ssl, "HAS_TLSv1_2", hasattr(ssl, "PROTOCOL_TLSv1_2")):
        raise TLSUnsupported("OpenSSL linked into this Python has no TLS 1.2")
    ctx = ssl.create_default_context(cafile=ca_file or None)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        for opt in ("OP_NO_SSLv2", "OP_NO_SSLv3", "OP_NO_TLSv1", "OP_NO_TLSv1_1"):
            ctx.options |= getattr(ssl, opt, 0)
        if not hasattr(ssl, "OP_NO_TLSv1_1"):
            raise TLSUnsupported("cannot forbid TLS 1.0/1.1 on this Python/OpenSSL")
    return ctx


class NoRedirect(HTTPRedirectHandler):
    """The ingest API never redirects. Following one would re-send the agent's credential to another address, even over plain HTTP, so a 3xx is returned to the caller as an error."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Transport(object):
    def __init__(self, cfg, identity=None):
        self.base = cfg["server_url"].rstrip("/")
        if not self.base.lower().startswith("https://"):
            raise TLSUnsupported("server_url must be https://")
        self.ctx = make_ssl_context(cfg.get("ca_file"))
        self.opener = build_opener(HTTPSHandler(context=self.ctx), NoRedirect())
        self.identity = identity

    def post(self, path, payload, auth=True, timeout=30):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "siem-agent/%s (%s)" % (VERSION, RUNTIME)}
        if len(body) > 1024:
            buf = io.BytesIO()
            g = gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=5)
            g.write(body)
            g.close()
            body = buf.getvalue()
            headers["Content-Encoding"] = "gzip"
        if auth and self.identity:
            headers["Authorization"] = "Bearer %s.%s" % (self.identity["agent_id"], self.identity["api_key"])
        req = Request(self.base + path, data=body, headers=headers)
        try:
            r = self.opener.open(req, timeout=timeout)
            return r.getcode(), dict(r.info()), r.read()
        except HTTPError as e:
            return e.code, dict(e.headers), e.read()


# ----------------------------------------------------------------------------- state / spool
def write_private(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)    # the mode is ignored on Windows: the installer sets an ACL on the state dir
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
    if hasattr(os, "replace"):
        os.replace(tmp, path)
    else:                                   # Python 2.7: rename fails on Windows when the target exists
        if IS_WIN and os.path.exists(path):
            os.remove(path)
        os.rename(tmp, path)


class Spool(object):
    """Bounded on-disk FIFO of event batches (one JSON file per batch). Oldest batches are dropped first."""

    def __init__(self, directory, max_mb, stats):
        self.dir = directory
        self.max_bytes = int(max_mb * 1024 * 1024)
        self.stats = stats
        self.lock = threading.Lock()
        self.seq = 0
        for d in (self.dir, os.path.join(self.dir, "rejected")):
            if not os.path.isdir(d):
                os.makedirs(d, 0o700)
        try:                                       # a crash between write and rename leaves a .tmp file that nothing would ever remove
            for f in os.listdir(self.dir):
                if f.endswith(".json.tmp"):
                    os.remove(os.path.join(self.dir, f))
        except OSError:
            pass

    def put(self, events):
        if not events:
            return
        with self.lock:
            self.seq += 1
            name = "%d-%06d.json" % (int(time.time() * 1000), self.seq)
            write_private(os.path.join(self.dir, name), json.dumps(events, separators=(",", ":")))
            self._enforce_bound()

    def files(self):
        try:
            return sorted(f for f in os.listdir(self.dir) if f.endswith(".json"))
        except OSError:
            return []

    def _enforce_bound(self):
        fs = self.files()
        sizes = []
        total = 0
        for f in fs:
            try:
                s = os.path.getsize(os.path.join(self.dir, f))
            except OSError:
                s = 0
            sizes.append(s)
            total += s
        i = 0
        while total > self.max_bytes and i < len(fs) - 1:
            try:
                with io.open(os.path.join(self.dir, fs[i]), "r", encoding="utf-8") as fh:
                    n = len(json.load(fh))
                os.remove(os.path.join(self.dir, fs[i]))
                self.stats["dropped_events"] += n
                log.warning("spool full: dropped oldest batch (%d events)", n)
            except Exception:
                pass
            total -= sizes[i]
            i += 1

    def pending_files(self):
        return len(self.files())

    def read(self, name):
        with io.open(os.path.join(self.dir, name), "r", encoding="utf-8") as f:
            return json.load(f)

    def ack(self, name):
        try:
            os.remove(os.path.join(self.dir, name))
        except OSError:
            pass

    def reject(self, name):
        try:
            os.rename(os.path.join(self.dir, name), os.path.join(self.dir, "rejected", name))
            rej = sorted(os.listdir(os.path.join(self.dir, "rejected")))
            for old in rej[:-20]:                      # keep the last 20 only
                os.remove(os.path.join(self.dir, "rejected", old))
        except OSError:
            pass


# ----------------------------------------------------------------------------- resource usage (sent in the heartbeat)
# A figure that cannot be read is left out and the reason is put in "errors". Nothing is ever sent as 0 to mean "unknown".
def parse_proc_stat(text):
    """/proc/stat -> (busy ticks, total ticks) for all processors together."""
    for line in text.splitlines():
        f = line.split()
        if f and f[0] == "cpu":
            n = [int(x) for x in f[1:9]]          # user nice system idle iowait irq softirq steal (guest time is already inside user)
            total = sum(n)
            return total - n[3] - (n[4] if len(n) > 4 else 0), total
    raise ValueError("no cpu line in /proc/stat")


def parse_mac_top_cpu(text):
    """Output of `top -l 2 -n 0` -> percent busy in the LAST sample (the first one covers the time since boot)."""
    found = re.findall(r"CPU usage:.*?([\d.]+)% idle", text)
    if len(found) < 2:
        raise ValueError("top did not give two CPU samples")
    return 100.0 - float(found[-1])


def parse_meminfo(text):
    """/proc/meminfo -> (total, used) bytes. Used = total - MemAvailable, the kernel's own estimate of what is not available."""
    kv = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 2 and f[1].isdigit():
            kv[f[0].rstrip(":")] = int(f[1]) * 1024
    if "MemTotal" not in kv or "MemAvailable" not in kv:
        raise ValueError("/proc/meminfo has no MemTotal / MemAvailable")
    return kv["MemTotal"], kv["MemTotal"] - kv["MemAvailable"]


def parse_vm_stat(text):
    """macOS `vm_stat` -> used bytes: active + wired + occupied by the compressor."""
    size = re.search(r"page size of (\d+) bytes", text)
    pages = []
    for name in ("Pages active", "Pages wired down", "Pages occupied by compressor"):
        m = re.search(re.escape(name) + r":\s+(\d+)", text)
        if not m:
            raise ValueError("vm_stat has no '%s'" % name)
        pages.append(int(m.group(1)))
    if not size:
        raise ValueError("vm_stat does not state its page size")
    return sum(pages) * int(size.group(1))


# interfaces that carry traffic a second time (containers, bridges, tunnels) or never leave the host
_VIRTUAL_IFACE = re.compile(r"^(lo|docker|veth|br-|virbr|cni|flannel|cali|tun|tap|wg|kube|dummy)")


def parse_proc_net_dev(text):
    """/proc/net/dev -> {interface: (received bytes, sent bytes)}."""
    out = {}
    for line in text.splitlines():
        name, sep, rest = line.partition(":")
        f = rest.split()
        if sep and len(f) >= 16 and not _VIRTUAL_IFACE.match(name.strip()):
            out[name.strip()] = (int(f[0]), int(f[8]))
    return out


def parse_netstat_ib(text):
    """macOS `netstat -ibn` -> {interface: (received, sent)} for the physical en* interfaces. Columns are counted from the end: the address column can be empty."""
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 10 and f[2].startswith("<Link#") and re.match(r"^en\d+\*?$", f[0]) and f[-5].isdigit() and f[-2].isdigit():
            out[f[0].rstrip("*")] = (int(f[-5]), int(f[-2]))
    return out


def parse_netstat_e(text):
    """Windows `netstat -e` -> (received, sent) bytes. The row labels are translated per language, so the first line that ends in two numbers (Bytes) is used."""
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 3 and f[-1].isdigit() and f[-2].isdigit():
            return int(f[-2]), int(f[-1])
    raise ValueError("netstat -e gave no byte counters")


def _command_output(args, timeout=20):
    rc, out, err = run_cmd_ex(args, timeout)
    if rc != 0:
        raise RuntimeError("%s failed: %s" % (os.path.basename(args[0]), (err.strip() or "exit %s" % rc)[:150]))
    return out


class ResourceSampler(object):
    """One reading of processor, memory, system disk and network counters. CPU percent and network rates are measured between two readings."""

    def __init__(self, system=None):
        self.system = system or SYSTEM
        self.prev_cpu = None
        self.prev_net = None

    def sample(self):
        out, errors = {}, {}
        for name, fn in (("cpu", self.cpu), ("memory", self.memory), ("disk", self.disk), ("network", self.network)):
            try:
                out[name] = fn()
            except Exception as e:
                errors[name] = ("%s: %s" % (type(e).__name__, e))[:200]
        if errors:
            out["errors"] = errors
        return out

    # ---- processor
    def _cpu_ticks(self):
        if self.system == "Windows":
            import ctypes

            class FILETIME(ctypes.Structure):
                _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]
            idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
            if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
                raise OSError("GetSystemTimes failed")
            i, k, u = [(x.high << 32) + x.low for x in (idle, kernel, user)]
            return k + u - i, k + u                  # kernel time includes idle time
        with io.open("/proc/stat", "r") as f:
            return parse_proc_stat(f.read())

    def cpu(self):
        info = {}
        if self.system == "Darwin":
            info["percent"] = parse_mac_top_cpu(_command_output(["/usr/bin/top", "-l", "2", "-n", "0", "-s", "1"]))
            info["window_s"] = 1
        else:
            prev = self.prev_cpu
            if prev is None:                          # first reading: measure one second, afterwards the time since the previous heartbeat
                prev = (time.time(), self._cpu_ticks())
                time.sleep(1)
            now = (time.time(), self._cpu_ticks())
            self.prev_cpu = now
            busy, total = now[1][0] - prev[1][0], now[1][1] - prev[1][1]
            if total <= 0 or busy < 0:
                raise ValueError("processor counters did not advance")
            info["percent"] = 100.0 * busy / total
            info["window_s"] = max(1, int(round(now[0] - prev[0])))
        info["percent"] = round(min(100.0, max(0.0, info["percent"])), 1)
        try:
            import multiprocessing
            info["cores"] = multiprocessing.cpu_count()
        except (ImportError, NotImplementedError):
            pass
        if hasattr(os, "getloadavg"):
            try:
                info["load1"], info["load5"], info["load15"] = [round(x, 2) for x in os.getloadavg()]
            except OSError:
                pass
        return info

    # ---- memory
    def memory(self):
        if self.system == "Windows":
            import ctypes

            class STATUS(ctypes.Structure):
                _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [(n, ctypes.c_uint64) for n in
                            ("total", "avail", "total_page", "avail_page", "total_virtual", "avail_virtual", "avail_extended")]
            s = STATUS()
            s.length = ctypes.sizeof(s)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
                raise OSError("GlobalMemoryStatusEx failed")
            total, used = s.total, s.total - s.avail
        elif self.system == "Darwin":
            total = int(_command_output(["/usr/sbin/sysctl", "-n", "hw.memsize"]).strip())
            used = parse_vm_stat(_command_output(["/usr/bin/vm_stat"]))
        else:
            with io.open("/proc/meminfo", "r") as f:
                total, used = parse_meminfo(f.read())
        return {"total_bytes": int(total), "used_bytes": int(max(0, min(used, total)))}

    # ---- the system disk
    def disk(self):
        if self.system == "Windows":
            import ctypes
            path = os.environ.get("SystemDrive", "C:") + "\\"
            avail, total, free = ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64()
            if not ctypes.windll.kernel32.GetDiskFreeSpaceExW(u"%s" % path, ctypes.byref(avail), ctypes.byref(total), ctypes.byref(free)):
                raise OSError("GetDiskFreeSpaceExW failed")
            total_b, used_b, free_b = total.value, total.value - free.value, avail.value
        else:
            # on macOS "/" is the read-only system snapshot; user data is on the Data volume
            path = "/System/Volumes/Data" if self.system == "Darwin" and os.path.isdir("/System/Volumes/Data") else "/"
            v = os.statvfs(path)
            total_b, used_b, free_b = v.f_blocks * v.f_frsize, (v.f_blocks - v.f_bfree) * v.f_frsize, v.f_bavail * v.f_frsize
        return {"path": path, "total_bytes": int(total_b), "used_bytes": int(used_b), "free_bytes": int(free_b)}

    # ---- network
    def network(self):
        if self.system == "Windows":
            rx, tx = parse_netstat_e(_command_output(["netstat", "-e"]))
            names = []
        else:
            if self.system == "Darwin":
                per = parse_netstat_ib(_command_output(["/usr/sbin/netstat", "-ibn"]))
            else:
                with io.open("/proc/net/dev", "r") as f:
                    per = parse_proc_net_dev(f.read())
            if not per:
                raise ValueError("no physical network interface was found")
            names = sorted(per)
            rx, tx = sum(v[0] for v in per.values()), sum(v[1] for v in per.values())
        info = {"rx_bytes": rx, "tx_bytes": tx, "interfaces": names[:32]}
        # some systems expose no receive counters (seen with netstat on macOS): data cannot leave in volume with nothing ever arriving, so that 0 is not a reading
        no_rx = rx == 0 and tx > 0
        now = time.time()
        if self.prev_net is not None:
            t, prx, ptx, pnames = self.prev_net
            # no rate when the interfaces changed or a counter went backwards (reset or wrap): that would not be traffic
            if now > t and pnames == names and rx >= prx and tx >= ptx:
                info.update(rx_bytes_per_s=round((rx - prx) / (now - t), 1), tx_bytes_per_s=round((tx - ptx) / (now - t), 1), window_s=max(1, int(round(now - t))))
        self.prev_net = (now, rx, tx, names)
        if no_rx:
            info.pop("rx_bytes")
            info.pop("rx_bytes_per_s", None)
            info["rx_unavailable"] = "The operating system gave 0 bytes received although data was sent, so no received figure is reported."
        return info


def send_error_text(e):
    """'URLError: [Errno 8] nodename nor servname provided' - why a send failed, in one short line (server address only, never a credential)."""
    why = getattr(e, "reason", None)
    text = "%s" % (why if why is not None else e)
    return ("%s: %s" % (type(e).__name__, " ".join(text.split())) if text.strip() else type(e).__name__)[:200]


class Agent(object):
    def __init__(self, cfg, identity, transport):
        self.cfg = cfg
        self.identity = identity
        self.transport = transport
        self.stop = threading.Event()
        self.stats = {"sent_events": 0, "dropped_events": 0, "rejected_events": 0, "send_failures": 0, "last_error": ""}
        self.state_dir = cfg["state_dir"]
        self.spool = Spool(os.path.join(self.state_dir, "spool"), cfg["spool"]["max_mb"], self.stats)
        self.buf = []
        self.buf_lock = threading.Lock()
        self.last_flush = time.time()
        self.hostname = cfg.get("hostname") or socket.gethostname()
        self.seq = 0
        self.started = time.time()
        self.health = SourceHealth()
        self.resources = ResourceSampler()
        self.sensors = {}                          # endpoint sensors (auditd, ...): what each is doing, reported in every heartbeat (docs/agent-auditd.md)
        self.sensor_lock = threading.Lock()

    # ---- event construction
    def event(self, family, payload, source="", event_id=None, ts=None):
        self.seq += 1
        return {
            "schema_version": SCHEMA_VERSION, "event_id": event_id or "ev-" + uuid.uuid4().hex, "family": family,
            "timestamp": epoch_iso(ts) if ts is not None else now_iso(),
            "agent": {"id": self.identity["agent_id"], "version": VERSION, "runtime": RUNTIME, "type": "agent"},
            "asset": {"id": self.identity["agent_id"], "hostname": _s(self.hostname), "kind": "host",
                      "os": os_info(), "ips": local_ips()},
            "provenance": {"collector": "siem-agent-py", "source": _s(source)[:500], "sequence": self.seq},
            "payload": payload,
        }

    def emit(self, family, payload, source="", event_id=None, ts=None):
        ev = self.event(family, payload, source, event_id, ts)
        with self.buf_lock:
            self.buf.append(ev)
            full = len(self.buf) >= self.cfg["spool"]["max_events_per_batch"]
        if full:
            self.flush()

    def flush(self):
        with self.buf_lock:
            batch, self.buf = self.buf, []
            self.last_flush = time.time()
        if batch:
            try:
                self.spool.put(batch)
            except (IOError, OSError) as e:        # disk full or the state directory is not writable: say so and count it, instead of losing the batch unseen
                self.stats["dropped_events"] += len(batch)
                self.stats["last_error"] = "spool write failed: %s" % (e.strerror or type(e).__name__)
                log.error("cannot write to the spool (%s): dropped %d event(s)", e, len(batch))

    # ---- threads
    def spawn(self, fn, name):
        t = threading.Thread(target=self._guard, args=(fn, name), name=name)
        t.daemon = True
        t.start()
        return t

    def _guard(self, fn, name):
        while not self.stop.is_set():
            try:
                fn()
                return
            except Exception as e:     # a collector crash must not kill the agent
                log.error("collector %s crashed: %s: %s (restart in 30s)", name, type(e).__name__, e)
                self.stop.wait(30)

    def flusher(self):
        iv = self.cfg["spool"]["flush_interval_s"]
        while not self.stop.wait(1):
            if time.time() - self.last_flush >= iv:
                self.flush()

    def sender(self):
        backoff = 1.0
        while not self.stop.is_set():
            files = self.spool.files()
            if not files or self.transport is None:
                self.stop.wait(2)
                continue
            name = files[0]
            try:
                events = self.spool.read(name)
            except Exception:
                self.spool.reject(name)
                continue
            try:
                code, hdrs, body = self.transport.post("/v1/events", {"events": events})
            except TLSUnsupported:
                raise
            except Exception as e:
                code, hdrs, body = 0, {}, b""
                self.stats["last_error"] = send_error_text(e)
                log.warning("send failed: %s", self.stats["last_error"])
            if code == 202:
                try:
                    rej = len(json.loads(body.decode("utf-8")).get("rejected", []))
                except Exception:
                    rej = 0
                self.stats["sent_events"] += len(events) - rej
                self.stats["rejected_events"] += rej
                if rej:
                    log.warning("server rejected %d event(s) (schema/identity); see server DLQ", rej)
                self.spool.ack(name)
                backoff = 1.0
                continue
            if code in (400, 413, 422):
                log.error("batch rejected permanently (HTTP %d); moved to rejected/", code)
                self.stats["last_error"] = "HTTP %d" % code
                self.spool.reject(name)
                continue
            self.stats["send_failures"] += 1
            if code:
                self.stats["last_error"] = "HTTP %d" % code
            wait = backoff
            ra = hdrs.get("Retry-After") or hdrs.get("retry-after")
            if code in (429, 503) and ra and str(ra).isdigit():
                wait = max(wait, min(int(ra), 300))
            if code == 401:
                wait = 300
                log.error("credential rejected (revoked or invalid); retrying in 5 min")
            backoff = min(backoff * 2, 300)
            self.stop.wait(wait * (0.5 + random.random() / 2))

    def heartbeat(self):
        iv = self.cfg["heartbeat_interval_s"]
        while True:
            payload = {
                "uptime_s": int(time.time() - self.started),
                "stats": dict(self.stats, spool_batches=self.spool.pending_files()),
                "collectors": [k for k, v in self.cfg["collectors"].items() if v.get("enabled") and not (k == "journald" and self.health.snapshot().get("journald", {}).get("state") == "disabled")],
                "system_logs": {"os": SYSLOG_OS, "sources": self.health.snapshot()},
                "tls": {"enabled": self.transport is not None}}
            if getattr(self, "fim_health", None):
                payload["fim"] = self.fim_health
            snap = getattr(self, "sensor_snapshot", None)          # optional: a heartbeat must never fail because of a sensor
            sensors = snap() if snap else {}
            if sensors:
                payload["sensors"] = sensors
            sampler = getattr(self, "resources", None)
            if sampler is not None:
                try:
                    payload["metrics"] = sampler.sample() if self.cfg.get("resource_metrics", True) else {"disabled": True}
                except Exception as e:      # resource figures must never stop the heartbeat
                    log.warning("resource usage could not be read: %s", type(e).__name__)
            self.emit("heartbeat", payload, "agent")
            if self.stop.wait(iv):
                return

    # ---- collectors
    def log_collector(self):
        c = self.cfg["collectors"]["logs"]
        offs_path = os.path.join(self.state_dir, "offsets.json")
        try:
            with io.open(offs_path, "r", encoding="utf-8") as f:
                offs = json.load(f)
        except Exception:
            offs = {}
        first = not offs
        last_save = time.time()
        excl = [re.compile(x) for x in c.get("exclude_regex", [])]
        pend = {}                                   # path -> the record being assembled (a line plus any indented continuation lines)
        while not self.stop.wait(1):
            n_lines = 0
            for pat in c["files"]:
                matches = glob.glob(pat)
                if not matches:
                    self.health.poll("file:" + pat, "not_found", "no such file on this host")
                    continue
                for path in matches:
                    hid = "file:" + pat
                    try:
                        st = os.stat(path)
                        key = path
                        o = offs.get(key)
                        if o is None:
                            o = {"ino": st.st_ino, "pos": 0 if c.get("from_beginning") else st.st_size}
                            offs[key] = o
                        if o["ino"] != st.st_ino or st.st_size < o["pos"]:
                            o["ino"], o["pos"] = st.st_ino, 0           # rotated / truncated
                        if st.st_size == o["pos"]:
                            self.health.poll(hid)
                            continue
                        with open(path, "rb") as f:
                            f.seek(o["pos"])
                            while n_lines < c["max_lines_per_cycle"]:
                                start = f.tell()
                                line = f.readline(c["max_line_bytes"])
                                if not line or not line.endswith(b"\n") and len(line) < c["max_line_bytes"]:
                                    break          # partial line: wait for the rest
                                o["pos"] = f.tell()
                                text = _s(line).rstrip("\r\n")
                                if not text.strip():
                                    continue
                                if text[:1] in (" ", "\t") and path in pend and len(pend[path]["extra"]) < c.get("max_continuation_lines", 20):
                                    pend[path]["extra"].append(text.strip())          # an indented line continues the previous record
                                    continue
                                self._emit_file_record(pend.pop(path, None), path, hid, excl)
                                pend[path] = {"text": text, "extra": [], "ref": "%s:%s:%d" % (path, o["ino"], start)}
                                n_lines += 1
                            self._emit_file_record(pend.pop(path, None), path, hid, excl)       # a continuation that arrives in a later cycle becomes its own record
                        self.health.poll(hid)
                    except (OSError, IOError) as e:
                        denied = getattr(e, "errno", None) in (1, 13)
                        self.health.poll(hid, "permission_denied" if denied else "error", "cannot read %s: %s" % (path, "permission denied (run as root or add the agent to the adm group)" if denied else type(e).__name__))
                        log.warning("log file %s unreadable: %s", path, type(e).__name__)
            if time.time() - last_save > 10 or first:
                write_private(offs_path, json.dumps(offs))
                last_save, first = time.time(), False

    def _emit_file_record(self, rec, path, hid, excl):
        if not rec:
            return
        payload, parsed = file_line_payload(rec["text"], path, rec["extra"], now=time.time())
        if any(x.search(rec["text"]) for x in excl):
            return                                   # filtered out by collectors.logs.exclude_regex: never leaves the host
        if not parsed:
            self.health.parse_failure(hid)           # no timestamp could be read: the collection time is used and the server marks it as such
        self.health.event(hid, 1, iso_to_epoch(payload["syslog"].get("ts", ""))[0] if (parsed and "syslog" in payload) else None)
        self.emit("log", payload, path, event_id=stable_event_id(self.identity["agent_id"], hid, rec["ref"]))

    # ---- endpoint sensors
    def set_sensor(self, name, **kw):
        with self.sensor_lock:
            self.sensors.setdefault(name, {}).update(kw)

    def sensor_snapshot(self):
        with self.sensor_lock:
            return dict((k, dict(v)) for k, v in self.sensors.items())

    def _auditd_setup(self, c):
        """compile the operator's exclusions once; an invalid pattern is reported and skipped, never fatal"""
        cfg = dict(c)
        cfg["_self_pid"] = os.getpid()
        for key, dst in (("exclude_exe", "_exclude_exe"), ("exclude_regex", "_exclude_regex")):
            out = []
            for pat in c.get(key, []):
                try:
                    out.append(re.compile(fnmatch.translate(pat) if key == "exclude_exe" else pat))
                except re.error:
                    log.warning("auditd %s pattern %r is not valid and is ignored", key, pat)
            cfg[dst] = out
        return cfg

    def _auditd_probe(self, c):
        """what the host says about the audit subsystem (read only): is auditd running, and are the configured rule keys present in the rule files"""
        info = {"log": c["path"], "auditd_running": False, "keys_configured": {}}
        try:
            for d in os.listdir("/proc"):
                if d.isdigit():
                    try:
                        with open("/proc/%s/comm" % d, "rb") as f:
                            if f.read(32).strip() == b"auditd":
                                info["auditd_running"] = True
                                break
                    except (IOError, OSError):
                        continue
        except (IOError, OSError):
            pass
        text = ""
        for pat in ("/etc/audit/rules.d/*.rules", "/etc/audit/audit.rules"):
            for fn in glob.glob(pat):
                try:
                    with io.open(fn, "r", encoding="utf-8", errors="replace") as f:
                        text += f.read(262144) + "\n"
                except (IOError, OSError):
                    pass
        for k in c.get("keys", []):
            info["keys_configured"][k] = bool(re.search(r"-k\s+%s\b" % re.escape(k), text))
        return info

    def auditd_cycle(self, state, c, now=None):
        """One read of the audit log: new complete lines -> assembled events -> `process` / `network.connection` events. Returns how many were emitted. All state lives in `state`
        (offsets, the assembler, counters), so a test can drive it with a file and no threads."""
        now = time.time() if now is None else now
        path = c["path"]
        counters, asm = state["counters"], state["asm"]
        emitted = 0
        try:
            st = os.stat(path)
        except (IOError, OSError) as e:
            denied = getattr(e, "errno", None) in (errno.EACCES, errno.EPERM)
            self.set_sensor("auditd", state="permission_denied" if denied else "not_found", detail=("permission denied: the agent must run as root to read %s" % path) if denied else "no audit log at %s (is auditd installed and running?)" % path)
            return 0
        off = state["off"]
        if off.get("ino") is None:
            off["ino"], off["pos"] = st.st_ino, (0 if c.get("from_beginning") else st.st_size)
        pending_old = None
        if off["ino"] != st.st_ino:
            # rotated: the rest of the old file was renamed to <path>.1 -- read it first so nothing between the last read and the rotation is lost
            old = path + ".1"
            try:
                so = os.stat(old)
                if so.st_ino == off["ino"] and so.st_size > off["pos"]:
                    pending_old = (old, off["pos"])
            except (IOError, OSError):
                pass
            off["ino"], off["pos"] = st.st_ino, 0
            counters["rotations"] = counters.get("rotations", 0) + 1
        elif st.st_size < off["pos"]:
            off["pos"] = 0
            counters["truncations"] = counters.get("truncations", 0) + 1
        sources = ([(pending_old[0], pending_old[1], False)] if pending_old else []) + [(path, off["pos"], True)]
        limit = c.get("max_events_per_cycle", 5000)
        lag = 0
        for fn, pos, is_current in sources:
            try:
                with open(fn, "rb") as f:
                    size = os.fstat(f.fileno()).st_size
                    lag_here = size - pos
                    if is_current and c.get("max_lag_mb") and lag_here > c["max_lag_mb"] * 1048576:
                        pos = size                                              # far behind (a flood): jump to the end and SAY so, instead of falling ever further behind
                        state["skipped_bytes"] = state.get("skipped_bytes", 0) + lag_here
                        counters["lag_skips"] = counters.get("lag_skips", 0) + 1
                        log.warning("auditd reader is %d MB behind: skipped to the end of the log", lag_here // 1048576)
                    f.seek(pos)
                    while emitted < limit:
                        line = f.readline(c.get("max_line_bytes", 16384))
                        if not line or (not line.endswith(b"\n") and len(line) < c.get("max_line_bytes", 16384)):
                            break                                                # a partial line: wait for the rest
                        pos = f.tell()
                        text = _s(line).rstrip("\r\n")
                        done, was_audit = asm.feed(text, now)
                        if not was_audit and text.strip():
                            state["unparsed"] = state.get("unparsed", 0) + 1
                        emitted += self._auditd_emit(done, c, state)
                    lag += max(0, size - pos)
                if is_current:
                    off["pos"] = pos
            except (IOError, OSError) as e:
                denied = getattr(e, "errno", None) in (errno.EACCES, errno.EPERM)
                self.set_sensor("auditd", state="permission_denied" if denied else "error",
                                detail=("permission denied: the agent must run as root to read %s" % fn) if denied else "cannot read %s: %s" % (fn, type(e).__name__))
                return emitted
        emitted += self._auditd_emit(asm.expire(now), c, state)
        self.set_sensor("auditd", state="ok", detail="", events=state["emitted"], lag_bytes=lag, skipped_bytes=state.get("skipped_bytes", 0), unparsed_lines=state.get("unparsed", 0),
                        dropped=dict(counters), evicted=asm.evicted, last_read=now_iso())
        return emitted

    def _auditd_emit(self, events, c, state):
        n = 0
        for ev in sorted(events, key=lambda e: e["ts"]):
            try:
                out = audit_event_payloads(ev, c, state["counters"], _owner)
            except Exception as e:              # one malformed event must never stop the reader
                state["counters"]["errors"] = state["counters"].get("errors", 0) + 1
                log.warning("auditd event skipped: %s: %s", type(e).__name__, e)
                continue
            for family, payload, ts, ref in out:
                self.emit(family, payload, c["path"], event_id=stable_event_id(self.identity["agent_id"], "auditd", ref, family), ts=ts)
                n += 1
                state["emitted"] += 1
                state["last_event"] = ts
        return n

    def auditd_collector(self):
        c = self._auditd_setup(self.cfg["collectors"]["auditd"])
        offs_path = os.path.join(self.state_dir, "auditd_offset.json")
        try:
            with io.open(offs_path, "r", encoding="utf-8") as f:
                off = json.load(f)
        except Exception:
            off = {}
        state = {"off": off, "asm": AuditAssembler(c.get("flush_after_s", 3.0)), "counters": {}, "emitted": 0}
        last_save, last_probe = 0.0, 0.0
        while not self.stop.is_set():
            self.auditd_cycle(state, c)
            if time.time() - last_probe > 60:
                self.set_sensor("auditd", **self._auditd_probe(c))
                last_probe = time.time()
            if time.time() - last_save > 10:
                write_private(offs_path, json.dumps(state["off"]))
                last_save = time.time()
            if self.stop.wait(c.get("interval_s", 2)):
                break
        write_private(offs_path, json.dumps(state["off"]))

    def fim_collector(self):
        c = self.cfg["collectors"]["fim"]
        base_path = os.path.join(self.state_dir, "fim_baseline.json")
        try:
            with io.open(base_path, "r", encoding="utf-8") as f:
                base = json.load(f)
        except Exception:
            base = {}
        initial = not base
        while True:
            current = {}
            count = 0
            started = time.time()
            truncated, unreadable, roots = False, [], []
            for root in c["paths"]:
                found, denied = 0, len(unreadable)
                for path in self._walk(root, c, unreadable):
                    count += 1
                    if count > c["max_files"]:
                        truncated = True
                        log.warning("FIM max_files reached; remaining files skipped")
                        break
                    meta = self._meta(path, c, base.get(path))
                    if meta:
                        current[path] = meta
                        found += 1
                state = "ok"
                if not os.path.lexists(root):
                    state = "unreadable" if _cannot_see(root) else "missing"
                elif len(unreadable) > denied:
                    state = "partly_unreadable"
                roots.append({"path": _s(root)[:300], "state": state, "files": found})
            for path, m in current.items():
                old = base.get(path)
                if old is None:
                    if not initial or c.get("emit_baseline", True):
                        self._fim_emit(path, "baseline" if initial else "created", None, m)
                elif _meta_changed(old, m):
                    self._fim_emit(path, "modified", old, m)
            if not initial:
                for path, old in base.items():
                    if path not in current and _under(path, c["paths"]):
                        if _file_gone(path):
                            self._fim_emit(path, "deleted", old, None)
                        else:                       # not looked at (file limit, exclusion) or not readable: that is not a deletion, so the last known state is kept
                            current[path] = old
            # what this scan could and could not check; sent with the heartbeat so the console never has to guess whether silence means "unchanged"
            self.fim_health = {"last_scan_ts": int(time.time()), "duration_s": int(time.time() - started), "interval_s": int(c["interval_s"]), "files": min(count, c["max_files"]),
                               "max_files": int(c["max_files"]), "truncated": truncated, "unreadable": len(unreadable), "unreadable_examples": [_s(x)[:300] for x in unreadable[:5]],
                               "unhashed": sum(1 for m in current.values() if not m.get("sha256")), "roots": roots[:50]}
            base = current
            initial = False
            write_private(base_path, json.dumps(base))
            if self.stop.wait(c["interval_s"]):
                return

    def _walk(self, root, c, unreadable=None):
        def failed(error):                          # os.walk ignores a folder it cannot list unless told otherwise
            if unreadable is not None and getattr(error, "errno", None) not in (errno.ENOENT, errno.ENOTDIR):
                unreadable.append(getattr(error, "filename", None) or root)
        if os.path.isfile(root) or os.path.islink(root):
            if not _excluded(root, c["exclude"]):
                yield root
            return
        for d, dirs, files in os.walk(root, followlinks=False, onerror=failed):
            dirs[:] = [x for x in dirs if not _excluded(os.path.join(d, x), c["exclude"])]
            for f in files:
                p = os.path.join(d, f)
                if not _excluded(p, c["exclude"]):
                    yield p

    def _meta(self, path, c, old):
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if not (st.st_mode & 0o170000) == 0o100000:     # regular files only
            return None
        if IS_WIN:      # no unix permission bits or uids: size, mtime and the SHA-256 carry the integrity signal
            m = {"size": st.st_size, "mode": "", "uid": 0, "gid": 0, "owner": "", "mtime": int(st.st_mtime), "ino": getattr(st, "st_ino", 0)}
        else:
            m = {"size": st.st_size, "mode": "%04o" % (st.st_mode & 0o7777), "uid": st.st_uid, "gid": st.st_gid,
                 "owner": _owner(st.st_uid), "mtime": int(st.st_mtime), "ino": st.st_ino}
        if old and old.get("size") == m["size"] and old.get("mtime") == m["mtime"] and old.get("ino") == m["ino"] and old.get("sha256"):
            m["sha256"] = old["sha256"]
        elif st.st_size <= c["max_hash_bytes"]:
            try:
                h = hashlib.sha256()
                with open(path, "rb") as f:                    # content is hashed locally and discarded
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(chunk)
                m["sha256"] = h.hexdigest()
            except (OSError, IOError):
                m["sha256"] = ""
        else:
            m["sha256"] = ""
        return m

    def _fim_emit(self, path, change, old, new):
        def pub(m):
            if not m:
                return None
            d = {"size": m["size"], "mode": m["mode"], "uid": m["uid"], "gid": m["gid"], "owner": m["owner"], "mtime": m["mtime"]}
            if m.get("sha256"):
                d["sha256"] = m["sha256"]
            return d
        user = (new or old or {}).get("owner", "")
        self.emit("fim", {"path": _s(path), "change_type": change, "old": pub(old), "new": pub(new), "user": user,
                          "attribution": "owner_only"}, path)

    def configuration_collector(self):
        c = self.cfg["collectors"]["configuration"]
        while True:
            try:
                report = collect_server_config()
                if report is not None:
                    report["scan_id"] = "cfg-" + uuid.uuid4().hex[:12]
                    self.emit("inventory.config", report, "configuration")
            except Exception as e:      # a configuration read must never stop the agent
                log.warning("configuration could not be read: %s", type(e).__name__)
            if self.stop.wait(max(300, int(c.get("interval_s", 3600)))):
                return

    def inventory_collector(self):
        c = self.cfg["collectors"]["inventory"]
        next_sw, next_pr = 0, 0
        while True:
            now = time.time()
            if now >= next_sw:
                pk = collect_packages()
                if pk is not None:
                    self.emit("inventory.software", {"snapshot_id": "sw-" + uuid.uuid4().hex[:12], "packages": pk[:20000]}, "inventory")
                next_sw = now + c["software_interval_s"]
            if now >= next_pr:
                procs, conns = collect_processes(c)
                if procs is not None:
                    self.emit("inventory.process", {"snapshot_id": "pr-" + uuid.uuid4().hex[:12], "processes": procs[:5000],
                                                    "connections": conns[:5000]}, "/proc")
                next_pr = now + c["process_interval_s"]
            if self.stop.wait(15):
                return

    # ---- Docker (read-only): container configuration, images and lifecycle events
    def _docker_setup(self, c):
        rx = []
        for pat in c.get("exclude_name_regex", []):
            try:
                rx.append(re.compile(pat))
            except (re.error, TypeError):
                log.warning("docker: ignoring the invalid exclude_name_regex %r", pat)
        return rx

    def docker_collector(self):
        c = self.cfg["collectors"]["docker"]
        sock = c.get("socket") or "/var/run/docker.sock"
        exclude = self._docker_setup(c)
        self.docker_cfg_cache = {}
        self.set_sensor("docker", state="starting", detail="")
        if c.get("events", True):
            self.spawn(lambda: self.docker_events(sock, exclude), "docker_events")
        while True:
            try:
                self.docker_inventory(sock, c, exclude)
            except DockerUnavailable as e:
                self.set_sensor("docker", state=e.state, detail=str(e))
                if e.state != self._docker_last_state:
                    log.warning("docker: %s", e)
                self._docker_last_state = e.state
            except Exception as e:      # a Docker read must never stop the agent
                self.set_sensor("docker", state="error", detail="%s: %s" % (type(e).__name__, e))
                log.warning("docker inventory failed: %s: %s", type(e).__name__, e)
            if self.stop.wait(max(60, int(c.get("interval_s", 300)))):
                return

    _docker_last_state = ""

    def docker_inventory(self, sock, c, exclude):
        listing = docker_get(sock, "/containers/json?all=1")
        events = []
        used = {}
        seen = 0
        cache = {}
        for item in listing[:max(1, int(c.get("max_containers", 500)))]:
            cid = _s(item.get("Id"))
            if not DOCKER_ID.match(cid):
                continue
            ins = docker_get(sock, "/containers/%s/json" % cid)
            name = _s(ins.get("Name")).lstrip("/")
            if any(r.search(name) for r in exclude):
                continue
            payload = docker_config_payload(cid, name, ins)
            cache[cid] = {"privileged": payload["privileged"]}
            used.setdefault(_s(item.get("ImageID")), []).append(name)
            events.append(("container.config", payload))
            seen += 1
        self.docker_cfg_cache = cache
        images = docker_get(sock, "/images/json")
        for im in images[:max(1, int(c.get("max_images", 500)))]:
            for payload in docker_image_payloads(im, used.get(_s(im.get("Id")), [])):
                events.append(("container.image", payload))
        for family, payload in events:
            self.emit(family, payload, "docker")
        self._docker_last_state = ""
        self.set_sensor("docker", state="ok", detail="", containers=seen, images=len(images), last_inventory=now_iso())

    def docker_events(self, sock, exclude):
        since = int(time.time())
        recent = set()                  # (time, id, action) already sent for the newest second, so a reconnect does not repeat them
        while not self.stop.is_set():
            conn = None
            try:
                conn = DockerConn(sock, 90)
                path = "/events?since=%d&filters=%s" % (since, docker_quote(json.dumps({"type": ["container"]})))
                conn.request("GET", path)
                resp = conn.getresponse()
                if resp.status != 200:
                    raise DockerUnavailable("error", "the Docker event stream answered HTTP %d" % resp.status)
                buf = b""
                while not self.stop.is_set():
                    try:
                        chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(1)
                    except socket.timeout:
                        break                                # no events for a while: reconnect (also notices a restarted daemon)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line.strip():
                            continue
                        try:
                            ev = json.loads(line.decode("utf-8", "replace"))
                        except ValueError:
                            continue
                        t = int(ev.get("time") or since)
                        key = (t, _s((ev.get("Actor") or {}).get("ID")), _s(ev.get("Action")))
                        if t < since or (t == since and key in recent):
                            continue
                        if t > since:
                            since, recent = t, set()
                        recent.add(key)
                        payload = docker_event_payload(ev, getattr(self, "docker_cfg_cache", {}))
                        if payload is None or any(r.search(payload.get("name", "")) for r in exclude):
                            continue
                        self.emit("container.runtime", payload, "docker", ts=t)
            except DockerUnavailable as e:
                self.set_sensor("docker", events_state=e.state, events_detail=str(e))
            except (socket.error, httplib.HTTPException, ValueError, IOError, OSError) as e:
                self.set_sensor("docker", events_state="error", events_detail="%s" % (getattr(e, "strerror", None) or type(e).__name__))
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            if self.stop.wait(5):
                return

    def macos_log_collector(self):
        """Polls the unified log for authentication events (sshd, sudo, su, login, authd ...) and emits them as syslog-style lines. Runs `log show`, which needs root."""
        self._mac_poll("macos_log", "macos_log_cursor.json", "macos:unified_security", "macos_security", "macos-unified-log")

    def macos_system_collector(self):
        """Error and fault messages from a short list of system processes (MAC_SYSTEM_PROCESSES). Same mechanism and permission as the security source."""
        self._mac_poll("macos_system", "macos_system_cursor.json", "macos:unified_system", "macos_system", "macos-unified-system")

    def _mac_poll(self, key, cursor_file, hid, category, location):
        c = self.cfg["collectors"][key]
        cur_path = os.path.join(self.state_dir, cursor_file)
        try:
            with io.open(cur_path, "r", encoding="utf-8") as f:
                last = float(json.load(f).get("last", 0))
        except Exception:
            last = 0.0
        if not last or time.time() - last > 600:
            last = time.time() - 60               # first run (or a long gap): do not replay history
        cap = c.get("max_events_per_cycle", 2000)
        recent, seen, keep = [], set(), max(3000, 6 * cap)          # lines already sent: a pass that continues re-reads the second it stopped in
        excl = [re.compile(x) for x in c.get("exclude_regex", [])]
        warned, behind, stuck = False, False, 0
        while not self.stop.wait(min(5, c["interval_s"]) if behind else c["interval_s"]):
            end = time.time() - 2
            rc, out, err = run_cmd_ex(mac_log_args(_fmt_local(last), _fmt_local(end), c["predicate"]), timeout=c.get("timeout_s", 90))
            if rc != 0:
                state, why = classify_cmd_failure(err if rc is not None else "not found: /usr/bin/log")
                self.health.poll(hid, state, why)
                if not warned:
                    log.warning("macOS `log show` failed for %s (%s); will retry", key, why)
                    warned = True
                if end - last > 600:
                    log.warning("macOS log %s: gave up on records older than 10 minutes (%d seconds are not collected)", key, int(end - 600 - last))
                    last = end - 600
                behind = False
                continue
            warned = False
            recs, bad = parse_mac_log_records(out, self.hostname, category)
            if bad:
                self.health.parse_failure(hid, bad)
            n, behind, reached = 0, False, None
            for line, meta in recs:
                h = hashlib.sha1(line.encode("utf-8", "replace")).hexdigest()
                if h in seen or any(x.search(line) for x in excl):
                    continue
                if n >= cap:                                        # there is more than one pass may send: the rest is read next, not skipped
                    behind = True
                    break
                recent.append(h)
                seen.add(h)
                at = iso_to_epoch(meta.get("ts", ""))[0]
                if at is not None:
                    reached = at if reached is None else max(reached, at)
                if meta.get("ts") is None or "ts" not in meta:
                    self.health.parse_failure(hid)
                self.health.event(hid, 1, iso_to_epoch(meta.get("ts", ""))[0] if "ts" in meta else None)
                self.emit("log", {"full_log": line, "location": location, "format": "syslog", "syslog": meta}, location,
                          event_id=stable_event_id(self.identity["agent_id"], hid, meta.get("ref", h)))
                n += 1
            for old in recent[:-keep]:
                seen.discard(old)
            del recent[:-keep]
            if behind and reached is not None:
                stuck = stuck + n if int(reached) <= int(last) else 0      # records sent without leaving this second
                if stuck + cap > keep:                              # one second holds more records than can be remembered: move on, and say so
                    log.warning("macOS log %s: too many records in one second, the rest of that second is not collected", key)
                    reached, stuck = int(last) + 1, 0
                last = max(last, reached)
                log.warning("macOS log %s: more than %d records waiting; sent %d, continuing from there", key, cap, n)
                self.health.poll(hid, "limited", "catching up: more records are waiting than one pass sends (max_events_per_cycle %d)" % cap)
            else:
                behind, stuck, last = False, 0, end                 # without a record time there is nothing to continue from
                self.health.poll(hid)
            write_private(cur_path, json.dumps({"last": last}))

    def journald_collector(self):
        """Reads the systemd journal with `journalctl -o json` after a saved cursor (exact, no duplicates). Needs root or membership of the systemd-journal group."""
        c = self.cfg["collectors"]["journald"]
        cur_path = os.path.join(self.state_dir, "journald_cursor.json")
        try:
            with io.open(cur_path, "r", encoding="utf-8") as f:
                cursor = json.load(f).get("cursor", "")
        except Exception:
            cursor = ""
        excl = [re.compile(x) for x in c.get("exclude_regex", [])]
        exe = "journalctl"
        while not self.stop.wait(c["interval_s"]):
            args = [exe, "-o", "json", "--no-pager", "-p", str(int(c.get("min_priority", 6)))]
            args += ["--after-cursor", cursor] if cursor else ["--since", "-2min"]          # first run: a short look back, never the whole history
            rc, lines, err, trunc = run_lines(args, c.get("max_events_per_cycle", 1000), c.get("timeout_s", 30))
            if rc != 0:
                state, why = classify_cmd_failure(err)
                if cursor and ("cursor" in err.lower() or "seek" in err.lower()):
                    cursor, state, why = "", "error", "saved position no longer valid (journal rotated); restarting from the last 2 minutes"
                self.health.poll("journald", state, why)
                continue
            limited = "not seeing messages from other users" in err.lower()
            n, bad = 0, 0
            for ln in lines:
                if not ln.startswith("{"):
                    continue
                try:
                    rec = json.loads(ln)
                except ValueError:
                    bad += 1
                    continue
                payload, cur, ts = journal_record_to_payload(rec, self.hostname)
                if cur:
                    cursor = cur
                if payload is None:
                    bad += 1
                    continue
                if any(x.search(payload["full_log"]) for x in excl):
                    continue
                self.emit("log", payload, "journald", event_id=stable_event_id(self.identity["agent_id"], "journald", cur or payload["full_log"]))
                self.health.event("journald", 1, ts)
                n += 1
            if bad:
                self.health.parse_failure("journald", bad)
            if trunc:
                log.warning("journald cycle capped at %d records; the rest is read next cycle", len(lines))
            self.health.poll("journald", "limited" if limited else "ok", "only this user's messages are visible (not root, not in the systemd-journal group)" if limited else "")
            if cursor:
                write_private(cur_path, json.dumps({"cursor": cursor}))

    def windows_event_collector(self):
        """Reads selected Windows Event Log channels with `wevtutil`, by record id (exact, no duplicates). The Security log needs administrator / SYSTEM."""
        c = self.cfg["collectors"]["windows_events"]
        cur_path = os.path.join(self.state_dir, "win_event_cursor.json")
        try:
            with io.open(cur_path, "r", encoding="utf-8") as f:
                cur = json.load(f)
        except Exception:
            cur = {}
        if not isinstance(cur.get("_anchor"), dict):
            cur["_anchor"] = {}             # channel -> time of the record at the saved position: tells a cleared log apart from one that simply grew
        exe = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "wevtutil.exe")
        warned, problems = set(), {}
        while not self.stop.wait(c["interval_s"]):
            left = c.get("max_events_per_cycle", 500)
            for channel, ids in sorted(c["channels"].items()):
                if left <= 0:
                    break
                if ids:
                    left -= self._read_win_channel(exe, channel, ids, cur, left, c, warned, problems)
            write_private(cur_path, json.dumps(cur))

    def _read_win_channel(self, exe, channel, ids, cur, left, c, warned, problems):
        """One pass over one channel -> the number of events emitted. The saved position only moves past records that every query has covered."""
        short = _WIN_SHORT.get(channel, channel)
        hid = "windows:" + short
        anchors = cur["_anchor"]
        note = problems.setdefault(hid, {"unreadable": 0, "last": None, "reset": ""})

        def query(args):
            rc, out, err = run_cmd_ex([exe, "qe", channel] + args + ["/f:xml"], timeout=c.get("timeout_s", 60))
            if rc != 0:
                raise WinQueryError(*classify_cmd_failure(err if rc is not None else "wevtutil not found"))
            return out

        try:
            # the newest record first: it is the upper limit of this pass (a record written between two of the queries below waits for the next pass instead
            # of being jumped over), and a newest record older than the saved position means the log was reset
            newest = query(["/rd:true", "/c:1"])
            top, top_time = win_record_ref(newest)
            if top is None:
                if newest.strip():
                    raise WinQueryError("error", "the newest record of this log could not be read: wevtutil returned unexpected output")
                top = 0                                              # an empty log
            last = cur.get(channel)
            if last is not None:
                seen = anchors.get(channel)
                reset = top < last
                if not reset and seen:
                    at_last = top_time if top == last else win_record_ref(query(["/q:*[System[EventRecordID=%d]]" % last, "/c:1"]))[1]
                    reset = bool(at_last) and at_last != seen         # same record number, another time: the numbering started again and has passed our position
                if reset:
                    log.warning("Windows event channel %r was reset or cleared (saved position %d, newest record %d): reading the new log from its start. Records removed before they were read cannot be recovered.", channel, last, top)
                    note["reset"] = "the log was reset or cleared (noticed %s); records removed before they were read are missing" % now_iso()
                    last = cur[channel] = 0
                    anchors.pop(channel, None)

            found, unplaced, horizon = {}, [], top                    # found: record id -> (event or None if unreadable, its time)
            if last is None or top > last:
                for n in range(0, len(ids), WIN_IDS_PER_QUERY):
                    bad = []
                    out = query(["/q:" + win_query_xpath(ids[n:n + WIN_IDS_PER_QUERY], last, upto=top), "/rd:false", "/c:%d" % left])
                    evs = parse_win_events_xml(out, bad)
                    rids = []
                    for ev in evs:
                        found[ev["record_id"]] = (ev, ev["time"])
                        rids.append(ev["record_id"])
                    for rid, when in bad:
                        if rid is None:
                            unplaced.append(rid)
                        else:
                            found[rid] = (None, when)
                            rids.append(rid)
                    if len(evs) + len(bad) >= left:                   # this query stopped at its limit: nothing after its last record is complete yet
                        if not rids:
                            raise WinQueryError("error", "a full batch of records could not be read, so the position was not moved")
                        horizon = min(horizon, max(rids))
        except WinQueryError as e:
            self.health.poll(hid, e.state, e.detail)
            if channel not in warned:
                log.warning("cannot read Windows event channel %r (%s)", channel, e.detail)
                warned.add(channel)
            return 0
        warned.discard(channel)

        emitted, readable, unreadable, pos, pos_time, full = 0, 0, 0, last, anchors.get(channel, ""), False
        for rid in sorted(r for r in found if r <= horizon):
            ev, when = found[rid]
            if ev is None:
                unreadable += 1
                note["last"] = rid
                self.health.parse_failure(hid)
                log.warning("Windows event channel %r: record %d could not be read and was skipped (look it up in Event Viewer)", channel, rid)
            else:
                readable += 1
                if win_event_keep(ev):
                    if emitted >= left:
                        full = True
                        break
                    payload = win_event_to_payload(ev, c.get("include_cmdline"))
                    self.health.event(hid, 1, iso_to_epoch(ev["time"])[0])
                    # the time is part of the id: after a log reset the same record numbers come back and must not replace the stored events
                    self.emit("log", payload, "EventChannel:" + channel, event_id=stable_event_id(self.identity["agent_id"], hid, rid, ev["time"]))
                    emitted += 1
            pos, pos_time = rid, when
        if unplaced:
            unreadable += len(unplaced)
            self.health.parse_failure(hid, len(unplaced))
            log.warning("Windows event channel %r: %d returned record(s) could not be read and carried no record number", channel, len(unplaced))
        if not full:                                                  # everything up to the horizon is covered, wanted or not
            pos = horizon
            pos_time = top_time if horizon == top else found[horizon][1]
        if pos is not None:
            cur[channel] = pos
            if pos_time:
                anchors[channel] = pos_time
            else:
                anchors.pop(channel, None)

        note["unreadable"] += unreadable
        said = []
        if note["unreadable"]:
            said.append("%d record(s) could not be read since the agent started%s" % (note["unreadable"], " (latest: record %d)" % note["last"] if note["last"] is not None else ""))
        if note["reset"]:
            said.append(note["reset"])
        # stays visible until the agent restarts: a later quiet pass does not give the missing records back
        self.health.poll(hid, "error" if unreadable and not readable else "limited" if said else "ok", "; ".join(said))
        return emitted

    def run(self):
        self.spawn(self.flusher, "flusher")
        self.spawn(self.heartbeat, "heartbeat")
        if self.transport is not None:
            self.spawn(self.sender, "sender")
        cc = self.cfg["collectors"]
        # what applies on this host, and why anything is not collected: reported in every heartbeat (System Logs page, docs/system-logs.md)
        plan = detect_system_sources(self.cfg)
        for src in plan:
            self.health.declare(src["id"], src["category"], src["channel"], src["state"], src["detail"])
        on = dict((x["id"], x["enabled"]) for x in plan)
        if cc["logs"].get("enabled"):
            self.spawn(self.log_collector, "logs")
        if cc["fim"].get("enabled"):
            self.spawn(self.fim_collector, "fim")
        if cc["inventory"].get("enabled"):
            self.spawn(self.inventory_collector, "inventory")
        if cc.get("configuration", {}).get("enabled") and not IS_MAC:
            self.spawn(self.configuration_collector, "configuration")
        if cc.get("docker", {}).get("enabled") and not IS_WIN and not IS_MAC:
            self.spawn(self.docker_collector, "docker")
        elif cc.get("docker", {}).get("enabled"):
            self.set_sensor("docker", state="unsupported", detail="the Docker collector reads a Linux unix socket; it is not available on this platform")
        if not IS_WIN and not IS_MAC and on.get("journald"):
            self.spawn(self.journald_collector, "journald")
        if not IS_WIN and not IS_MAC and cc.get("auditd", {}).get("enabled"):
            self.set_sensor("auditd", state="starting", detail="")
            self.spawn(self.auditd_collector, "auditd")
        elif cc.get("auditd", {}).get("enabled"):
            self.set_sensor("auditd", state="unsupported", detail="the auditd reader is for Linux; Windows uses Sysmon and macOS has no audit-log reader")
        if IS_MAC and cc.get("macos_log", {}).get("enabled"):
            self.spawn(self.macos_log_collector, "macos_log")
        if IS_MAC and cc.get("macos_system", {}).get("enabled"):
            self.spawn(self.macos_system_collector, "macos_system")
        if IS_WIN and cc.get("windows_events", {}).get("enabled"):
            self.spawn(self.windows_event_collector, "windows_events")
        log.info("agent %s running (%s, spool-only=%s)", self.identity["agent_id"], RUNTIME, self.transport is None)
        while not self.stop.wait(1):
            pass
        self.flush()

    def drain_once(self, timeout=60):
        """For --once: flush buffers and push the spool synchronously."""
        self.flush()
        end = time.time() + timeout
        while self.spool.pending_files() and time.time() < end and self.transport is not None:
            name = self.spool.files()[0]
            code, _, body = self.transport.post("/v1/events", {"events": self.spool.read(name)})
            if code == 202:
                self.spool.ack(name)
            else:
                raise RuntimeError("server returned HTTP %s: %s" % (code, body[:200]))


# ----------------------------------------------------------------------------- helpers
_OWNER = {}


def _owner(uid):
    if uid in _OWNER:
        return _OWNER[uid]
    n = str(uid)
    if pwd:
        try:
            n = pwd.getpwuid(uid).pw_name
        except KeyError:
            pass
    _OWNER[uid] = _s(n)
    return _OWNER[uid]


def _excluded(path, patterns):
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(os.path.basename(path), p) for p in patterns)


def _under(path, roots):
    """True when path is one of the roots or below one (either separator, so Windows paths work on any host that analyses them)."""
    for r in roots:
        b = r.rstrip("/\\")
        if path == r or path.startswith(b + "/") or path.startswith(b + "\\"):
            return True
    return False


def _file_gone(path):
    """True only when the system says the regular file is no longer there. "Permission denied" and other errors mean unknown, not deleted."""
    try:
        return (os.lstat(path).st_mode & 0o170000) != 0o100000       # something else is at that name now: the file is gone
    except OSError as e:
        return e.errno in (errno.ENOENT, errno.ENOTDIR)


def _cannot_see(path):
    try:
        os.lstat(path)
    except OSError as e:
        return e.errno not in (errno.ENOENT, errno.ENOTDIR)
    return False


def _meta_changed(old, new):
    return any(old.get(k) != new.get(k) for k in ("sha256", "size", "mode", "uid", "gid")) or \
        (not new.get("sha256") and old.get("mtime") != new.get("mtime"))


_OS = None


def os_info():
    global _OS
    if _OS is None:
        name, ver = platform.system(), platform.release()
        if IS_WIN:
            name, ver = "Windows %s" % platform.release(), platform.version()
        elif IS_MAC:
            name, ver = "macOS", platform.mac_ver()[0] or ver
        try:
            with io.open("/etc/os-release", "r", encoding="utf-8") as f:
                kv = dict(l.strip().split("=", 1) for l in f if "=" in l)
            name = kv.get("NAME", name).strip('"')
            ver = kv.get("VERSION_ID", ver).strip('"')
        except Exception:
            pass
        _OS = {"family": platform.system().lower(), "name": _s(name), "version": _s(ver), "arch": platform.machine()}
    return _OS


# ------------------------------------------------------------------ server configuration: a FIXED list of settings is read. No command is run and nothing is written.
SYSCTL_KEYS = ("kernel.randomize_va_space", "fs.protected_symlinks", "fs.protected_hardlinks", "net.ipv4.tcp_syncookies", "net.ipv4.conf.all.accept_redirects", "net.ipv4.ip_forward")
SSHD_KEYS = ("permitrootlogin", "permitemptypasswords")
WIN_REGISTRY = (
    ("win.smb1_server", (("SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1"),)),
    ("win.rdp_enabled_deny", (("SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections"),)),
    ("win.rdp_nla", (("SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication"),)),
    ("win.uac_enable_lua", (("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"),)),
) + tuple(("win.firewall_%s" % name.lower(), (       # a group policy value, when present, is the one in force
    ("SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\%sProfile" % name, "EnableFirewall"),
    ("SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\%sProfile" % name, "EnableFirewall"))) for name in ("Domain", "Standard", "Public"))


def _setting(key, state, value=None, source="", note=""):
    d = {"key": key, "state": state, "source": _s(source)[:200]}
    if value is not None:
        d["value"] = _s(value)[:200]
    if note:
        d["note"] = note[:200]
    return d


def _read_state(e):
    return "absent" if getattr(e, "errno", None) == errno.ENOENT else "denied" if getattr(e, "errno", None) in (errno.EACCES, errno.EPERM) else "error"


def read_sysctl(root="/proc/sys"):
    out = []
    for key in SYSCTL_KEYS:
        path = os.path.join(root, *key.split("."))
        try:
            with io.open(path, "r", encoding="utf-8", errors="replace") as f:
                out.append(_setting(key, "read", f.read(100).strip(), path))
        except (IOError, OSError) as e:
            out.append(_setting(key, _read_state(e), source=path))
    return out


def read_sshd(path="/etc/ssh/sshd_config"):
    """The global value of each key as the files state it: the first value wins, Include is followed, lines inside Match blocks are not global.
    This is what the FILES say, not what the running daemon loaded (that needs root and `sshd -T`)."""
    found, state, matched, seen = {}, [None], [False], set()

    def walk(p, depth):
        real = os.path.realpath(p)
        if real in seen or depth > 4 or state[0]:
            return
        seen.add(real)
        try:
            with io.open(p, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read(512 * 1024).split("\n")
        except (IOError, OSError) as e:
            state[0] = _read_state(e)      # one unreadable file means the first value cannot be known
            return
        in_match = False
        for line in lines:
            parts = line.strip().replace("=", " ", 1).split(None, 1)
            if len(parts) != 2 or parts[0].startswith("#"):
                continue
            word, value = parts[0].lower(), parts[1].split(" #")[0].strip().strip('"')
            if word == "match":
                in_match = value.lower() != "all"
                matched[0] = matched[0] or in_match
            elif word == "include" and not in_match:
                for pattern in value.split():
                    if not os.path.isabs(pattern):
                        pattern = os.path.join(os.path.dirname(path), pattern)
                    for inner in sorted(glob.glob(pattern)):
                        walk(inner, depth + 1)
            elif word in SSHD_KEYS and not in_match and word not in found:
                found[word] = (value, p)
    walk(path, 0)
    note = "Match blocks exist and can override this for some users or addresses" if matched[0] else ""
    out = []
    for key in SSHD_KEYS:
        if state[0]:
            out.append(_setting("sshd." + key, state[0], source=path))
        elif key in found:
            out.append(_setting("sshd." + key, "read", found[key][0].lower(), found[key][1], note))
        else:
            out.append(_setting("sshd." + key, "absent", source=path, note=note))
    return out


def read_file_modes(paths=(("file.shadow_mode", "/etc/shadow"),)):
    out = []
    for key, path in paths:
        try:
            st = os.stat(path)
            out.append(_setting(key, "read", "%04o" % (st.st_mode & 0o7777), path))
        except (IOError, OSError) as e:
            out.append(_setting(key, _read_state(e), source=path))
    return out


def os_release(path="/etc/os-release"):
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as f:
            return dict((k, v.strip().strip('"').strip("'")) for k, v in (line.strip().split("=", 1) for line in f if "=" in line and not line.startswith("#")))
    except (IOError, OSError):
        return {}


def read_windows_config(winreg):
    """-> (installation type, [settings]). `winreg` is passed in so that this can be tested anywhere."""
    def read(key, name):
        h = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0))
        try:
            return winreg.QueryValueEx(h, name)[0]
        finally:
            winreg.CloseKey(h)

    def attempt(candidates):
        worst = "absent"
        for key, name in candidates:
            try:
                return "read", "%s" % read(key, name), "HKLM\\%s\\%s" % (key, name)
            except (IOError, OSError) as e:
                if _read_state(e) != "absent":
                    return _read_state(e), None, "HKLM\\%s\\%s" % (key, name)
        return worst, None, "HKLM\\%s\\%s" % candidates[-1]
    settings = []
    for key, candidates in WIN_REGISTRY:
        state, value, source = attempt(candidates)
        settings.append(_setting(key, state, value, source))
    meta = {}
    for field, name in (("installation", "InstallationType"), ("product", "ProductName"), ("build", "CurrentBuildNumber")):
        state, value, _ = attempt((("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", name),))
        meta[field] = value or ""
    return meta, settings


# ----------------------------------------------------------------------------- Docker (read-only)
DOCKER_ID = re.compile(r"^[0-9a-f]{12,64}$")
DOCKER_PATH = re.compile(r"^(/containers/json\?all=1|/containers/[0-9a-f]{12,64}/json|/images/json|/events\?since=[0-9]+&filters=[A-Za-z0-9%._-]+)$")
DOCKER_ACTIONS = ("start", "die", "exec_create", "exec_start", "oom", "kill", "destroy")


class DockerUnavailable(Exception):
    def __init__(self, state, text):
        Exception.__init__(self, text)
        self.state = state


try:
    from urllib.parse import quote as docker_quote
except ImportError:
    from urllib import quote as docker_quote


class DockerConn(httplib.HTTPConnection):
    """HTTP over the Docker unix socket."""
    def __init__(self, path, timeout=30):
        httplib.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.unix_path)
        except socket.error as e:
            s.close()
            if e.errno in (errno.EACCES, errno.EPERM):
                raise DockerUnavailable("permission_denied", "permission denied on %s: the agent's service account is not allowed to use the Docker socket (see docs/agent-docker.md)" % self.unix_path)
            if e.errno in (errno.ENOENT, errno.ECONNREFUSED, errno.ENOTSOCK):
                raise DockerUnavailable("not_found", "Docker is not reachable at %s (not installed or not running)" % self.unix_path)
            raise
        self.sock = s

    def request(self, method, url, *a, **k):
        # The only requests this agent makes are GETs for the paths above: nothing here can create, start, stop or delete anything.
        if method != "GET" or not DOCKER_PATH.match(url):
            raise ValueError("refused: not a read-only Docker request")
        return httplib.HTTPConnection.request(self, method, url, *a, **k)


def docker_get(sock, path, timeout=30):
    conn = DockerConn(sock, timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        if resp.status != 200:
            raise DockerUnavailable("error", "the Docker API answered HTTP %d for %s" % (resp.status, path.split("?")[0]))
        return json.loads(data.decode("utf-8", "replace"))
    finally:
        conn.close()


def docker_config_payload(cid, name, ins):
    """Docker inspect -> container.config payload. Only configuration flags: environment variables, labels and command lines are never copied."""
    hc = ins.get("HostConfig") or {}
    cfg = ins.get("Config") or {}
    return {"container_id": cid, "name": _s(name)[:256], "image": _s(cfg.get("Image")), "privileged": bool(hc.get("Privileged")), "user": _s(cfg.get("User")),
            "host_network": hc.get("NetworkMode") == "host", "host_pid": hc.get("PidMode") == "host", "read_only_rootfs": bool(hc.get("ReadonlyRootfs")),
            "cap_add": [_s(x) for x in (hc.get("CapAdd") or [])][:64],
            "mounts": ["%s:%s" % (_s(m.get("Source")), _s(m.get("Destination"))) for m in (ins.get("Mounts") or [])][:50],
            "state": _s((ins.get("State") or {}).get("Status"))}


def docker_image_payloads(im, used_by):
    tags = im.get("RepoTags") or ["<none>:<none>"]
    digest = (im.get("RepoDigests") or [""])[0].split("@")[-1] or _s(im.get("Id"))
    try:
        size = int(im.get("Size") or 0)
    except (TypeError, ValueError):
        size = 0
    return [{"image": _s(t), "digest": _s(digest), "size": size, "used_by": [_s(x) for x in used_by][:50]} for t in tags[:20]]


def docker_event_payload(ev, cfg_cache):
    """One Docker event -> container.runtime payload, or None for an action that is not collected. Exec command lines are redacted here, on the host."""
    action_full = _s(ev.get("Action"))
    act = action_full.split(":")[0].strip()
    if act not in DOCKER_ACTIONS:
        return None
    actor = ev.get("Actor") or {}
    attrs = actor.get("Attributes") or {}
    cid = _s(actor.get("ID"))
    if not cid:
        return None
    cmd = redact_cmdline(action_full.split(":", 1)[1].strip())[:2048] if act.startswith("exec") and ":" in action_full else ""
    p = {"action": act, "container_id": cid[:128], "name": _s(attrs.get("name")), "image": _s(attrs.get("image")), "command": cmd, "process": cmd.split(" ")[0] if cmd else ""}
    known = cfg_cache.get(cid)
    if known and known.get("privileged") is not None:
        p["privileged"] = bool(known["privileged"])
    if "exitCode" in attrs:
        try:
            p["exit_code"] = int(attrs["exitCode"])
        except (TypeError, ValueError):
            pass
    return p


def collect_server_config():
    """-> the inventory.config payload without its scan id, or None when this operating system has no checks."""
    if IS_MAC:
        return None
    if IS_WIN:
        try:
            import winreg
        except ImportError:
            import _winreg as winreg
        meta, settings = read_windows_config(winreg)
        return {"os": {"id": "windows", "version_id": _s(meta.get("build", ""))[:40], "name": _s(meta.get("product", "") or "Windows")[:120], "installation": _s(meta.get("installation", ""))[:40]}, "settings": settings}
    rel = os_release()
    return {"os": {"id": _s(rel.get("ID", ""))[:40], "id_like": _s(rel.get("ID_LIKE", ""))[:80], "version_id": _s(rel.get("VERSION_ID", ""))[:40], "name": _s(rel.get("PRETTY_NAME", rel.get("NAME", "")))[:120]},
            "settings": read_sysctl() + read_sshd() + read_file_modes()}


_LOCAL_IPS = [0.0, []]


def local_ips():
    """The address this host would use to reach the network, cached for 60 s. It is called for EVERY event: uncached, it made one connect() per event, which is wasteful and -- with the
    auditd rules active -- every one of those connects is itself recorded by auditd and reported as a new event (a feedback loop)."""
    if time.time() - _LOCAL_IPS[0] < 60:
        return list(_LOCAL_IPS[1])
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))      # no packets are sent (UDP connect); documentation address
        ips.append(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    _LOCAL_IPS[0], _LOCAL_IPS[1] = time.time(), ips
    return list(ips)


def collect_packages_linux():
    out = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n"])
    src = "dpkg"
    if out is None:
        out = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"])
        src = "rpm"
    if out is None:
        out = run_cmd(["apk", "info", "-v"])
        src = "apk"
        if out is not None:
            pk = []
            for l in out.splitlines():
                m = re.match(r"^(.+)-([0-9][^-]*-r\d+)$", l.strip())
                if m:
                    pk.append({"name": m.group(1), "version": m.group(2), "source": "apk"})
            return pk
    if out is None:
        return None
    pk = []
    for l in out.splitlines():
        p = l.split("\t")
        if len(p) >= 2 and p[0]:
            d = {"name": p[0][:256], "version": p[1][:128], "source": src}
            if len(p) > 2:
                d["arch"] = p[2][:32]
            pk.append(d)
    return pk


_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
               "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _hex_ip(h):
    if len(h) == 8:
        b = bytes(bytearray(int(h[i:i + 2], 16) for i in (6, 4, 2, 0)))
        return socket.inet_ntop(socket.AF_INET, b)
    words = [h[i:i + 8] for i in range(0, 32, 8)]
    b = bytes(bytearray(int(w[i:i + 2], 16) for w in words for i in (6, 4, 2, 0)))
    return socket.inet_ntop(socket.AF_INET6, b)


def collect_processes_linux(c):
    if not os.path.isdir("/proc/self"):
        return None, []
    procs, inode_pid = [], {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        pid = int(d)
        try:
            with io.open("/proc/%s/stat" % d, "r", encoding="utf-8", errors="replace") as f:
                st = f.read()
            name = st[st.index("(") + 1:st.rindex(")")]
            rest = st[st.rindex(")") + 2:].split()
            ppid = int(rest[1])
            uid = 0
            with io.open("/proc/%s/status" % d, "r", encoding="utf-8", errors="replace") as f:
                for l in f:
                    if l.startswith("Uid:"):
                        uid = int(l.split()[1])
                        break
            exe = ""
            try:
                exe = os.readlink("/proc/%s/exe" % d)
            except OSError:
                pass
            p = {"pid": pid, "ppid": ppid, "name": _s(name)[:256], "exe": _s(exe)[:1024], "user": _owner(uid)}
            if c.get("collect_cmdline"):
                try:
                    with open("/proc/%s/cmdline" % d, "rb") as f:
                        p["cmdline"] = _SECRET_RX.sub(r"\1\2[REDACTED]", _s(f.read(2048).replace(b"\0", b" ")))[:2048]
                except (OSError, IOError):
                    pass
            procs.append(p)
            if c.get("map_pids") and len(procs) < 3000:
                try:
                    for fd in os.listdir("/proc/%s/fd" % d):
                        t = os.readlink("/proc/%s/fd/%s" % (d, fd))
                        if t.startswith("socket:["):
                            inode_pid[t[8:-1]] = (pid, p["name"])
                except OSError:
                    pass
        except (OSError, IOError, ValueError, IndexError):
            continue
    conns = []
    for proto, fn in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"), ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")):
        try:
            with io.open(fn, "r", encoding="utf-8") as f:
                next(f)
                for l in f:
                    p = l.split()
                    lip, lport = p[1].split(":")
                    rip, rport = p[2].split(":")
                    state = _TCP_STATES.get(p[3], p[3])
                    if proto.startswith("udp"):
                        # UDP is connectionless: an unconnected bound socket (remote 0, state 07) is a listener.
                        if int(rport, 16) != 0:
                            continue
                        state = "LISTEN"
                    ent = {"proto": proto, "local_ip": _hex_ip(lip), "local_port": int(lport, 16), "state": state}
                    if state != "LISTEN":
                        ent["remote_ip"], ent["remote_port"] = _hex_ip(rip), int(rport, 16)
                    pp = inode_pid.get(p[9])
                    if pp:
                        ent["pid"], ent["process"] = pp
                    conns.append(ent)
        except (IOError, OSError, ValueError):
            pass
    return procs, conns


# ----------------------------------------------------------------------------- language packages and the OS itself as inventory
# The matcher keeps these apart from OS packages (source pip / npm / windows-os / macos-os), so a PyPI advisory never lands on a dpkg package of the same name.
#   pip : only packages installed BY pip (INSTALLER file says "pip") in the system interpreters' site-packages. Distro-owned Python packages are reported by dpkg/rpm
#         and carry the distro's backported fixes; counting them again from their dist-info would flag patched packages. Virtual environments are not searched.
#   npm : packages installed globally (top level of the global node_modules). Project node_modules folders are not crawled.
#   windows-os / macos-os : the operating system build / version, as the pseudo-packages "windows" and "macos".
_PIP_DIRS_UNIX = ["/usr/local/lib/python*/site-packages", "/usr/local/lib/python*/dist-packages", "/usr/local/lib64/python*/site-packages", "/usr/lib/python*/site-packages",
                  "/usr/lib64/python*/site-packages", "/opt/homebrew/lib/python*/site-packages", "/Library/Frameworks/Python.framework/Versions/*/lib/python*/site-packages"]
_PIP_DIRS_WIN = ["C:\\Python*\\Lib\\site-packages", "C:\\Program Files\\Python*\\Lib\\site-packages", "C:\\Program Files (x86)\\Python*\\Lib\\site-packages"]
_NPM_DIRS_UNIX = ["/usr/lib/node_modules", "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules"]
_LANG_MAX = 3000


def _read_small(path, limit=262144):
    try:
        with io.open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except (IOError, OSError):
        return ""


def collect_packages_pip(patterns=None):
    pats = patterns if patterns is not None else (_PIP_DIRS_WIN if IS_WIN else _PIP_DIRS_UNIX)
    seen = {}
    for pat in pats:
        for d in sorted(glob.glob(pat)):
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for n in names:
                stem = n[:-len(".dist-info")]
                if not n.endswith(".dist-info") or "-" not in stem:
                    continue
                name, ver = stem.rsplit("-", 1)
                if name and re.match(r"^\d", ver) and _read_small(os.path.join(d, n, "INSTALLER"), 64).strip() == "pip":
                    seen[(name.lower().replace("_", "-"), ver)] = {"name": _s(name)[:256], "version": _s(ver)[:128], "source": "pip"}
                if len(seen) >= _LANG_MAX:
                    break
    return [seen[k] for k in sorted(seen)]


def collect_packages_npm(dirs=None):
    if dirs is None:
        dirs = ([os.path.join(os.environ.get("APPDATA", ""), "npm", "node_modules"), "C:\\Program Files\\nodejs\\node_modules"] if IS_WIN else _NPM_DIRS_UNIX)
    out = {}
    for d in dirs:
        try:
            entries = sorted(os.listdir(d))
        except OSError:
            continue
        cands = []
        for e in entries:
            if e.startswith("."):
                continue
            if e.startswith("@"):
                try:
                    cands += [os.path.join(d, e, x) for x in sorted(os.listdir(os.path.join(d, e)))]
                except OSError:
                    pass
            else:
                cands.append(os.path.join(d, e))
        for c in cands:
            try:
                j = json.loads(_read_small(os.path.join(c, "package.json")) or "null")
            except ValueError:
                continue
            if isinstance(j, dict) and isinstance(j.get("name"), (type(u""), str)) and isinstance(j.get("version"), (type(u""), str)) and re.match(r"^\d", j["version"]):
                out[(j["name"].lower(), j["version"])] = {"name": _s(j["name"])[:256], "version": _s(j["version"])[:128], "source": "npm"}
            if len(out) >= _LANG_MAX:
                break
    return [out[k] for k in sorted(out)]


_PS_WINBUILD = r"""
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$mj = $k.CurrentMajorVersionNumber; $mn = $k.CurrentMinorVersionNumber
if (-not $mj) { $v = ([string]$k.CurrentVersion).Split('.'); $mj = $v[0]; $mn = $v[1] }
"$mj.$mn.$($k.CurrentBuild).$($k.UBR)"
"""


def parse_windows_build(text):
    """'10.0.19045.4894' from the PowerShell output, else None (Windows 7/8 report no UBR: the build then has three parts)."""
    for line in reversed((text or "").strip().splitlines()):
        line = line.strip().rstrip(".")
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", line):
            return line
        if re.match(r"^\d+\.\d+\.\d+$", line):
            return line + ".0"
    return None


def collect_os_package():
    """The operating system as a pseudo-package (name 'windows' / 'macos'). None when the version cannot be read."""
    if IS_WIN:
        v = parse_windows_build(run_powershell(_PS_WINBUILD, timeout=60))
        return {"name": "windows", "version": v, "source": "windows-os", "vendor": "Microsoft"} if v else None
    if IS_MAC:
        v = platform.mac_ver()[0]
        return {"name": "macos", "version": _s(v)[:64], "source": "macos-os", "vendor": "Apple"} if re.match(r"^\d+(\.\d+)*$", v or "") else None
    return None


def collect_packages():
    if IS_WIN:
        pk = collect_packages_win()
    elif IS_MAC:
        pk = collect_packages_mac()
    else:
        pk = collect_packages_linux()
    if pk is None:
        return None            # never send a partial inventory: the consumer would treat the missing packages as removed
    for fn in (collect_os_package, collect_packages_pip, collect_packages_npm):
        try:
            got = fn()
        except Exception:      # an optional collector must never break the inventory
            got = None
        if isinstance(got, dict):
            pk.append(got)
        elif got:
            pk.extend(got)
    return pk


def collect_processes(c):
    if IS_WIN:
        return collect_processes_win(c)
    if IS_MAC:
        return collect_processes_mac(c)
    return collect_processes_linux(c)


# ----------------------------------------------------------------------------- macOS
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MAC_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}:\d{2}:\d{2})")


def _fmt_local(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def mac_record_to_syslog(rec, host):
    """One `log show --style ndjson` record -> a classic syslog line ("Nov 22 00:20:01 host sshd[123]: message"), so the Wazuh decoders and rules
    (sshd, sudo, pam ...) apply to macOS authentication events exactly as they do on Linux."""
    msg = rec.get("eventMessage")
    if not msg:
        return None
    m = _MAC_TS.match(rec.get("timestamp") or "")
    if m:
        stamp = "%s %2d %s" % (_MONTHS[int(m.group(2)) - 1], int(m.group(3)), m.group(4))
    else:
        t = time.localtime()
        stamp = "%s %2d %s" % (_MONTHS[t.tm_mon - 1], t.tm_mday, time.strftime("%H:%M:%S", t))
    proc = os.path.basename(rec.get("processImagePath") or "") or "unknown"
    pid = rec.get("processID")
    return "%s %s %s: %s" % (stamp, host, "%s[%s]" % (proc, pid) if pid else proc, " ".join(_s(msg).split())[:4000])


def parse_mac_log_output(text, host):
    """ndjson from `log show` -> list of syslog-style lines. Lines that are not JSON (headers, warnings) are skipped."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        s = mac_record_to_syslog(rec, host)
        if s:
            out.append(s)
    return out


def mac_log_args(start, end, predicate):
    return ["/usr/bin/log", "show", "--style", "ndjson", "--info", "--start", start, "--end", end, "--predicate", predicate]


# ----------------------------------------------------------------------------- system log collection (docs/system-logs.md)
# Pure functions first (tested from any host), then the collectors that use them. Everything here is additive: a log payload may carry an optional `syslog` object
# (event schema 1.x). Servers that predate it ignore it; the server derives what it can for agents that do not send it.
SYSLOG_LEVELS = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
SYSLOG_OS = "windows" if IS_WIN else "macos" if IS_MAC else "linux"
_SYSLOG_HDR = re.compile(r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2}))|(?P<bsd>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}))"
                         r"\s+(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")
_ISO_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})$")
MAX_MESSAGE_CHARS = 4000


def stable_event_id(*parts):
    """Deterministic event id: the same source record always gets the same id, so a replay (retry, lost cursor, re-sent spool file) is collapsed by the server."""
    h = hashlib.sha1(u"\x1f".join([_s(p) for p in parts]).encode("utf-8")).hexdigest()
    return "ev-" + h[:40]


def tz_offset_min(t=None):
    lt = time.localtime(t)
    off = -(time.altzone if (lt.tm_isdst > 0 and time.daylight) else time.timezone)
    return int(off // 60)


def epoch_iso(t):
    """Epoch seconds -> RFC 3339 UTC with milliseconds. Rounded, not truncated: 1795000000.001 is stored as 1795000000.00099992... and must still print .001."""
    sec, ms = divmod(int(round(t * 1000)), 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec)) + ".%03dZ" % ms


def iso_to_epoch(text):
    """RFC 3339 / ISO 8601 (also 'YYYY-MM-DD HH:MM:SS.ffffff+0530', 7-9 fraction digits) -> (epoch, offset_minutes) or (None, None)."""
    m = _ISO_TS.match((text or "").strip())
    if not m:
        return None, None
    try:
        y, mo, d, h, mi, se = [int(x) for x in m.groups()[:6]]
        base = calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0))
        z = m.group(8)
        off = 0 if z == "Z" else (1 if z[0] == "+" else -1) * (int(z[1:3]) * 60 + int(z.replace(":", "")[3:5]))
        if not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and se < 61 and abs(off) <= 14 * 60):
            return None, None
        frac = float("0." + m.group(7)) if m.group(7) else 0.0
        return base - off * 60 + frac, off
    except (ValueError, OverflowError):
        return None, None


def syslog_stamp_to_epoch(stamp, now=None):
    """Classic 'Nov 22 00:20:01' (no year, no zone) -> (epoch, offset_minutes) read in THIS host's local zone, which is what syslog writes. The year is the current one,
    or the previous one when that would put the event more than a day in the future (a December line read in January). (None, None) if it is not a real date."""
    now = time.time() if now is None else now
    m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s(\d{2}):(\d{2}):(\d{2})$", stamp or "")
    if not m or m.group(1) not in _MONTHS:
        return None, None
    mon, day, hh, mm, ss = _MONTHS.index(m.group(1)) + 1, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
    if hh > 23 or mm > 59 or ss > 60:
        return None, None
    year = time.localtime(now).tm_year
    for y in (year, year - 1):
        try:
            t = time.mktime((y, mon, day, hh, mm, min(ss, 59), 0, 0, -1))
            lt = time.localtime(t)
        except (OverflowError, ValueError):
            return None, None
        if lt.tm_mon != mon or lt.tm_mday != day:        # 'Feb 30' is not a date (mktime would silently roll it over)
            continue
        if t <= now + 86400:
            return t, tz_offset_min(t)
    return None, None


def split_message(text, max_lines=20, max_chars=MAX_MESSAGE_CHARS):
    """A possibly multi-line message -> (first_line, remaining_lines_joined, truncated). The first line is what the decoders see; the rest is kept for the analyst."""
    lines = [l.rstrip() for l in _s(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        return "", "", False
    first, rest = lines[0], [l for l in lines[1:] if l.strip()]
    trunc = len(rest) > max_lines or len(first) > max_chars
    extra = "\n".join(rest[:max_lines])
    if len(extra) > max_chars:
        extra, trunc = extra[:max_chars], True
    return first[:max_chars], extra, trunc


def syslog_meta(source, channel, ts=None, tz=None, level=None, event_id="", program="", pid="", ref="", extra="", truncated=False, unit="", os_name=None):
    """The optional `syslog` object of a log payload. Empty values are dropped. `ts` is the ORIGINAL event time (epoch), kept apart from the collection time."""
    m = {"os": os_name or SYSLOG_OS, "source": source, "channel": _s(channel)[:256]}
    if ts is not None:
        m["ts"] = epoch_iso(ts)
    if tz is not None:
        m["tz"] = int(tz)
    if level is not None and 0 <= int(level) <= 7:
        m["level"] = int(level)
    for k, v, n in (("event_id", event_id, 32), ("program", program, 128), ("pid", pid, 16), ("ref", ref, 256), ("unit", unit, 128)):
        if v not in (None, ""):
            m[k] = _s(v)[:n]
    if extra:
        m["extra"] = _s(extra)[:MAX_MESSAGE_CHARS]
    if truncated:
        m["truncated"] = True
    return m


SYSTEM_LOG_FILES = ("syslog", "messages", "auth.log", "secure", "kern.log", "daemon.log", "system.log")


def is_system_log_file(path):
    """Only the operating system's own log files are System Logs. Any other file an operator adds to collectors.logs.files (a web server, an application) is still
    collected for detections, but is not presented as a system log."""
    return os.path.basename(path) in SYSTEM_LOG_FILES


def file_source_kind(path):
    return "auth" if os.path.basename(path) in ("auth.log", "secure") else "syslog"


def file_line_payload(text, path, extra_lines=(), now=None, os_name=None):
    """One log-file record -> (payload, parsed_ok). parsed_ok is False when no timestamp could be read: the collection time is then used downstream and the record says so."""
    first, more, trunc = split_message("\n".join([text] + list(extra_lines)))
    h = _SYSLOG_HDR.match(first)
    ts = tz = None
    prog = pid = ""
    if h:
        ts, tz = iso_to_epoch(h.group("iso")) if h.group("iso") else syslog_stamp_to_epoch(h.group("bsd"), now)
        prog, pid = h.group("prog"), h.group("pid") or ""
    payload = {"full_log": first, "location": _s(path), "format": "syslog"}
    if not is_system_log_file(path):
        return payload, True
    payload["syslog"] = syslog_meta(file_source_kind(path), path, ts=ts, tz=tz, program=prog, pid=pid, extra=more, truncated=trunc, os_name=os_name)
    return payload, ts is not None


def _journal_text(v):
    if isinstance(v, list):                                  # journald stores a message with non-UTF-8 bytes as an array of byte values
        try:
            v = bytearray(int(x) for x in v).decode("utf-8", "replace") if not PY2 else "".join(chr(int(x)) for x in v).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    return _s(v) if v is not None else None


def journal_record_to_payload(rec, host, now=None):
    """One `journalctl -o json` object -> (payload, cursor, epoch) or (None, None, None) when it has no usable message/time. The message is rendered as a classic
    syslog line so the existing decoders and rules apply to journald exactly as they do to /var/log files."""
    msg = _journal_text(rec.get("MESSAGE"))
    try:
        ts = int(rec.get("__REALTIME_TIMESTAMP")) / 1e6
    except (TypeError, ValueError):
        return None, None, None
    if not msg or not msg.strip():
        return None, None, None
    ident = _s(rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "unknown")[:128]
    pid = _s(rec.get("_PID") or rec.get("SYSLOG_PID") or "")
    try:
        lvl = min(7, max(0, int(rec.get("PRIORITY", 6))))
    except (TypeError, ValueError):
        lvl = 6
    first, more, trunc = split_message(msg)
    lt = time.localtime(ts)
    line = "%s %2d %s %s %s%s: %s" % (_MONTHS[lt.tm_mon - 1], lt.tm_mday, time.strftime("%H:%M:%S", lt), _s(rec.get("_HOSTNAME") or host), ident, "[%s]" % pid if pid else "", " ".join(first.split()))
    meta = syslog_meta("journald", "systemd-journal", ts=ts, tz=tz_offset_min(ts), level=lvl, program=ident, pid=pid, ref=_s(rec.get("__CURSOR"))[:256], extra=more, truncated=trunc,
                       unit=rec.get("_SYSTEMD_UNIT") or "")
    return {"full_log": line[:8000], "location": "journald", "program": ident, "format": "syslog", "syslog": meta}, _s(rec.get("__CURSOR")), ts


MAC_LEVEL = {"fault": 2, "error": 3, "default": 5, "info": 6, "debug": 7}


def mac_meta(rec, category, now=None):
    """Structured fields of one unified-log record (ndjson from `log show`)."""
    ts, tz = iso_to_epoch(_s(rec.get("timestamp")).strip())
    proc = os.path.basename(_s(rec.get("processImagePath"))) or ""
    return syslog_meta(category, _s(rec.get("subsystem")) or "unified-log", ts=ts, tz=tz, level=MAC_LEVEL.get(_s(rec.get("messageType")).lower()), program=proc, pid=_s(rec.get("processID") or ""),
                       ref="%s|%s|%s" % (_s(rec.get("timestamp")), _s(rec.get("processID")), hashlib.sha1(_s(rec.get("eventMessage")).encode("utf-8", "replace")).hexdigest()[:16]))


def parse_mac_log_records(text, host, category):
    """ndjson from `log show` -> ([(syslog line, meta)], parse_failures). Header and warning lines (not JSON) are skipped and not counted; a JSON line that is broken is counted."""
    out, bad = [], 0
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            bad += 1
            continue
        s = mac_record_to_syslog(rec, host)
        if s:
            out.append((s, mac_meta(rec, category)))
    return out, bad


def os_family_of(name):
    n = (name or "").lower()
    return "windows" if "windows" in n else "macos" if ("darwin" in n or "mac" in n) else "linux"


class SourceHealth(object):
    """What each system-log source is doing, reported in every heartbeat. A source is only called healthy (`ok`) when it was polled successfully; whether it is also
    CURRENT is decided by the server from last_poll / last_event, because a quiet source and a stopped one look the same here."""
    STATES = ("ok", "limited", "disabled", "unsupported", "not_found", "permission_denied", "error")

    def __init__(self):
        self.lock = threading.Lock()
        self.s = {}

    def declare(self, sid, category, channel, state, detail=""):
        with self.lock:
            cur = self.s.setdefault(sid, {"category": category, "channel": _s(channel)[:256], "state": state, "detail": "", "events": 0, "parse_failures": 0, "last_event": "", "last_poll": ""})
            cur.update(category=category, channel=_s(channel)[:256], state=state, detail=_s(detail)[:300])

    def poll(self, sid, state="ok", detail=""):
        with self.lock:
            cur = self.s.get(sid)
            if cur:
                cur.update(state=state, detail=_s(detail)[:300], last_poll=now_iso())

    def event(self, sid, n=1, ts=None):
        with self.lock:
            cur = self.s.get(sid)
            if cur:
                cur["events"] += n
                cur["last_event"] = epoch_iso(ts if ts is not None else time.time())

    def parse_failure(self, sid, n=1):
        with self.lock:
            cur = self.s.get(sid)
            if cur:
                cur["parse_failures"] += n

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.s.items()}


def classify_cmd_failure(text):
    """stderr of a failed collection command -> (health state, short human detail)."""
    t = (text or "").lower()
    if "access is denied" in t or "access denied" in t or "permission" in t or "must be admin" in t or "not permitted" in t or "insufficient" in t:
        return "permission_denied", "permission denied: run the agent as root / SYSTEM (or add it to the systemd-journal group)"
    if "could not be found" in t or "not found" in t or "no such" in t:
        return "not_found", "the source does not exist on this host"
    return "error", (text or "command failed").strip()[:200]


def detect_system_sources(cfg, system=None, exists=None, which=None):
    """Which system-log sources apply to this host and what the configuration says about each. Pure (the checks are injected) so every platform can be tested anywhere.
    Returns [{id, category, channel, state, detail, enabled}]. `state` is the STARTING state: a collector refines it once it has actually polled."""
    system = system or SYSTEM
    exists = exists or os.path.exists
    which = which or (lambda x: next((os.path.join(d, x) for d in os.environ.get("PATH", "").split(os.pathsep) if d and os.path.exists(os.path.join(d, x))), None))
    cc, out = cfg.get("collectors", {}), []
    if system == "Linux" or system not in ("Darwin", "Windows"):
        lg = cc.get("logs", {})
        any_file = False
        for pat in lg.get("files", []):
            if not is_system_log_file(pat):
                continue                                     # an application log the operator added: collected for detections, not a System Logs source
            hit = glob.glob(pat) if any(ch in pat for ch in "*?[") else ([pat] if exists(pat) else [])
            any_file = any_file or bool(hit)
            on = bool(lg.get("enabled"))
            out.append({"id": "file:" + pat, "category": file_source_kind(pat), "channel": pat, "enabled": on,
                        "state": ("ok" if hit else "not_found") if on else "disabled",
                        "detail": "" if (hit and on) else ("collectors.logs is disabled" if not on else "no such file on this host (normal on this distribution if another file is used)")})
        jd = cc.get("journald")
        if jd is not None:
            want = jd.get("enabled")
            if want == "auto":
                want = bool(which("journalctl")) and not any_file
                why = "" if want else ("journalctl not found" if not which("journalctl") else "auto: a syslog file source exists, so the journal is not collected twice (set collectors.journald.enabled=true to force)")
            else:
                want = bool(want)
                why = "" if want else "collectors.journald.enabled is false"
                if want and not which("journalctl"):
                    out.append({"id": "journald", "category": "journald", "channel": "systemd-journal", "enabled": False, "state": "unsupported", "detail": "journalctl is not installed on this host"})
                    return out
            out.append({"id": "journald", "category": "journald", "channel": "systemd-journal", "enabled": want, "state": "ok" if want else "disabled", "detail": why})
    elif system == "Darwin":
        for key, sid, cat, ch in (("macos_log", "macos:unified_security", "macos_security", "unified log (authentication)"), ("macos_system", "macos:unified_system", "macos_system", "unified log (system errors)")):
            c = cc.get(key)
            if c is None:
                continue
            out.append({"id": sid, "category": cat, "channel": ch, "enabled": bool(c.get("enabled")), "state": "ok" if c.get("enabled") else "disabled", "detail": "" if c.get("enabled") else "collectors.%s.enabled is false" % key})
        for pat in cc.get("logs", {}).get("files", []):
            out.append({"id": "file:" + pat, "category": file_source_kind(pat), "channel": pat, "enabled": bool(cc["logs"].get("enabled")), "state": "ok" if exists(pat) else "not_found", "detail": ""})
    elif system == "Windows":
        w = cc.get("windows_events", {})
        for chn, ids in sorted(w.get("channels", {}).items()):
            short = _WIN_SHORT.get(chn, chn)
            if short in ("Security", "System"):
                out.append({"id": "windows:" + short, "category": "windows_" + short.lower(), "channel": chn, "enabled": bool(w.get("enabled")),
                            "state": "ok" if w.get("enabled") else "disabled", "detail": "" if w.get("enabled") else "collectors.windows_events.enabled is false"})
    return out


def parse_ps(text, with_cmd=False):
    """`ps -axo pid=,ppid=,user=,comm=` (or pid=,command=) -> process dicts."""
    procs = []
    for l in (text or "").splitlines():
        p = l.strip().split(None, 3)
        if len(p) < 4 or not p[0].isdigit() or not p[1].isdigit():
            continue
        exe = p[3]
        d = {"pid": int(p[0]), "ppid": int(p[1]), "name": _s(os.path.basename(exe))[:256] or "?", "exe": _s(exe)[:1024], "user": _s(p[2])[:64]}
        procs.append(d)
    return procs


def parse_lsof(text):
    """`lsof -nP -i -F pcftPnT` field output -> connection dicts (listeners and established sockets, with owning pid/process)."""
    conns, cur, pid, cmd = [], {}, 0, ""

    def flush():
        if cur.get("name") and cur.get("proto") in ("TCP", "UDP"):
            name = cur["name"]
            local, _, remote = name.partition("->")

            def hp(x):
                x = x.strip()
                h, _, pt = x.rpartition(":")
                return h.strip("[]").replace("*", "0.0.0.0") if h != "*" else ("::" if cur.get("ipv") == "IPv6" else "0.0.0.0"), pt
            lip, lp = hp(local)
            if not lp.isdigit():
                return
            proto = cur["proto"].lower() + ("6" if cur.get("ipv") == "IPv6" else "")
            e = {"proto": proto, "local_ip": lip, "local_port": int(lp)}
            if remote:
                rip, rp = hp(remote)
                if not rp.isdigit():
                    return
                e["remote_ip"], e["remote_port"] = rip, int(rp)
                e["state"] = cur.get("state") or "ESTABLISHED"
            else:
                e["state"] = "LISTEN"
            if pid:
                e["pid"], e["process"] = pid, _s(cmd)[:64]
            conns.append(e)
    for l in (text or "").splitlines():
        if not l:
            continue
        k, v = l[0], l[1:]
        if k == "p":
            flush()
            cur, pid, cmd = {}, int(v) if v.isdigit() else 0, ""
        elif k == "c":
            cmd = v
        elif k == "f":
            flush()
            cur = {}
        elif k == "t":
            cur["ipv"] = v
        elif k == "P":
            cur["proto"] = v
        elif k == "n":
            cur["name"] = v
        elif k == "T" and v.startswith("ST="):
            cur["state"] = v[3:]
    flush()
    return conns


def _plist_load(path):
    import plistlib
    with open(path, "rb") as f:
        if hasattr(plistlib, "load"):
            return plistlib.load(f)
        return plistlib.readPlist(f)


def collect_packages_mac():
    """Applications (Info.plist) and Homebrew formulae (Cellar folders; brew itself refuses to run as root)."""
    pk = []
    for base in ("/Applications", "/Applications/Utilities", "/System/Applications"):
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for n in names:
            if not n.endswith(".app"):
                continue
            try:
                info = _plist_load(os.path.join(base, n, "Contents", "Info.plist"))
            except Exception:
                continue
            nm = info.get("CFBundleDisplayName") or info.get("CFBundleName") or n[:-4]
            ver = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or ""
            if nm and ver:
                pk.append({"name": _s(nm)[:256], "version": _s(ver)[:128], "source": "app", "vendor": _s(info.get("CFBundleIdentifier", ""))[:128]})
    for cellar in ("/opt/homebrew/Cellar", "/usr/local/Cellar"):
        try:
            formulae = sorted(os.listdir(cellar))
        except OSError:
            continue
        for f in formulae:
            try:
                vers = sorted(os.listdir(os.path.join(cellar, f)))
            except OSError:
                continue
            if vers:
                pk.append({"name": _s(f)[:256], "version": _s(vers[-1])[:128], "source": "brew"})
    return pk


def collect_processes_mac(c):
    out = run_cmd(["/bin/ps", "-axo", "pid=,ppid=,user=,comm="])
    if out is None:
        return None, []
    procs = parse_ps(out)
    if c.get("collect_cmdline"):
        cm = run_cmd(["/bin/ps", "-axo", "pid=,command="])
        cmds = {}
        for l in (cm or "").splitlines():
            p = l.strip().split(None, 1)
            if len(p) == 2 and p[0].isdigit():
                cmds[int(p[0])] = _SECRET_RX.sub(r"\1\2[REDACTED]", _s(p[1]))[:2048]
        for pr in procs:
            if pr["pid"] in cmds:
                pr["cmdline"] = cmds[pr["pid"]]
    conns = parse_lsof(run_cmd(["/usr/sbin/lsof", "-nP", "-i", "-F", "pcftPnT"], timeout=90)) if c.get("map_pids", True) else []
    return procs, conns


# ----------------------------------------------------------------------------- Windows
WIN_DESC = {
    ("Security", 4624): "An account was successfully logged on", ("Security", 4625): "An account failed to log on", ("Security", 4648): "A logon was attempted using explicit credentials",
    ("Security", 4688): "A new process was created", ("Security", 4697): "A service was installed in the system", ("Security", 4698): "A scheduled task was created",
    ("Security", 4702): "A scheduled task was updated", ("Security", 4719): "System audit policy was changed", ("Security", 4720): "A user account was created",
    ("Security", 4722): "A user account was enabled", ("Security", 4724): "An attempt was made to reset an account's password", ("Security", 4726): "A user account was deleted",
    ("Security", 4728): "A member was added to a security-enabled global group", ("Security", 4732): "A member was added to a security-enabled local group",
    ("Security", 4738): "A user account was changed", ("Security", 4740): "A user account was locked out", ("Security", 4756): "A member was added to a security-enabled universal group",
    ("Security", 1102): "The audit log was cleared", ("System", 7045): "A service was installed in the system", ("System", 104): "The event log was cleared",
    ("Security", 4608): "Windows is starting up", ("Security", 4609): "Windows is shutting down", ("Security", 4616): "The system time was changed",
    ("Security", 4723): "An attempt was made to change an account's password", ("Security", 4725): "A user account was disabled", ("Security", 4767): "A user account was unlocked",
    ("System", 41): "The system rebooted without cleanly shutting down first", ("System", 1074): "A shutdown or restart was initiated", ("System", 6005): "The event log service was started (system boot)",
    ("System", 6006): "The event log service was stopped (clean shutdown)", ("System", 6008): "The previous system shutdown was unexpected", ("System", 7000): "A service failed to start",
    ("System", 7009): "A service did not respond to start in time", ("System", 7023): "A service terminated with an error", ("System", 7024): "A service terminated with a service-specific error",
    ("System", 7026): "A boot-start or system-start driver failed to load", ("System", 7031): "A service terminated unexpectedly and a recovery action was taken",
    ("System", 7034): "A service terminated unexpectedly", ("System", 7040): "A service's start type was changed",
    ("PowerShell", 4104): "PowerShell script block executed", ("Defender", 1116): "Microsoft Defender detected malware", ("Defender", 1117): "Microsoft Defender took action against malware",
    ("Defender", 5001): "Microsoft Defender real-time protection was disabled", ("Defender", 5007): "Microsoft Defender configuration changed"}
# which EventData fields are kept per event (an allow-list: nothing else from the event, e.g. no passwords or tokens, is forwarded)
WIN_FIELDS = {
    4624: ("TargetUserName", "TargetDomainName", "IpAddress", "LogonType", "WorkstationName", "AuthenticationPackageName", "ProcessName"),
    4625: ("TargetUserName", "TargetDomainName", "IpAddress", "LogonType", "WorkstationName", "Status", "SubStatus", "FailureReason"),
    4648: ("SubjectUserName", "TargetUserName", "TargetServerName", "IpAddress", "ProcessName"),
    4688: ("SubjectUserName", "NewProcessName", "ParentProcessName", "CommandLine"),
    4697: ("SubjectUserName", "ServiceName", "ServiceFileName", "ServiceAccount"), 7045: ("ServiceName", "ImagePath", "AccountName", "ServiceType", "StartType"),
    4698: ("SubjectUserName", "TaskName"), 4702: ("SubjectUserName", "TaskName"), 4719: ("SubjectUserName", "CategoryId", "SubcategoryId"),
    4720: ("SubjectUserName", "TargetUserName"), 4722: ("SubjectUserName", "TargetUserName"), 4724: ("SubjectUserName", "TargetUserName"), 4726: ("SubjectUserName", "TargetUserName"),
    4738: ("SubjectUserName", "TargetUserName"), 4740: ("TargetUserName", "TargetDomainName", "SubjectUserName"),
    4728: ("SubjectUserName", "TargetUserName", "MemberName"), 4732: ("SubjectUserName", "TargetUserName", "MemberName"), 4756: ("SubjectUserName", "TargetUserName", "MemberName"),
    1102: ("SubjectUserName", "SubjectDomainName"), 104: ("UserName", "Channel"), 4104: ("ScriptBlockText", "Path", "MessageNumber"),
    1116: ("Threat Name", "Path", "Severity Name", "Process Name", "Detection User"), 1117: ("Threat Name", "Path", "Action Name", "Detection User"),
    5001: (), 5007: ("Old Value", "New Value"),
    4608: (), 4609: (), 4616: ("SubjectUserName", "PreviousTime", "NewTime"), 4723: ("SubjectUserName", "TargetUserName"), 4725: ("SubjectUserName", "TargetUserName"),
    4767: ("SubjectUserName", "TargetUserName"), 41: ("BugcheckCode",), 1074: ("param1", "param2", "param3", "param4", "param5"), 6005: (), 6006: (), 6008: (),
    7000: ("param1", "param2"), 7009: ("param1", "param2"), 7023: ("param1", "param2"), 7024: ("param1", "param2"), 7026: ("param1",), 7031: ("param1", "param2"),
    7034: ("param1", "param2"), 7040: ("param1", "param2", "param3", "param4")}
_WIN_SHORT = {"Security": "Security", "System": "System", "Microsoft-Windows-PowerShell/Operational": "PowerShell", "Microsoft-Windows-Windows Defender/Operational": "Defender"}
_WIN_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SKIP_ACCOUNTS = re.compile(r"(?i)^(system|local service|network service|anonymous logon|dwm-\d+|umfd-\d+|-)$")


def win_query_xpath(ids, last_rid=None, recent_ms=300000, upto=None):
    """XPath for `wevtutil qe`: the wanted event ids, after the last record already read (exact, no duplicates), or the last few minutes on first run.
    `upto` is the newest record this pass covers. Callers pass at most WIN_IDS_PER_QUERY ids."""
    idc = " or ".join("EventID=%d" % i for i in ids)
    cond = "EventRecordID>%d" % last_rid if last_rid is not None else "TimeCreated[timediff(@SystemTime) <= %d]" % recent_ms
    if upto is not None:
        cond += " and EventRecordID<=%d" % upto
    return "*[System[(%s) and %s]]" % (idc, cond)


class WinQueryError(Exception):
    def __init__(self, state, detail):
        Exception.__init__(self, detail)
        self.state, self.detail = state, detail


_WIN_EVENT = re.compile(r"<Event(?=[\s>]).*?</Event>", re.S)
_WIN_RID = re.compile(r"<EventRecordID>\s*(\d+)\s*</EventRecordID>")
_WIN_TIME = re.compile(r"<TimeCreated\s+SystemTime\s*=\s*['\"]([^'\"]+)['\"]")
_XML_BAD_CHAR = re.compile(u"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_XML_CHAR_REF = re.compile(r"&#(x[0-9A-Fa-f]+|\d+);")


def win_record_ref(text):
    """-> (record id, time) of the first record in the output, or (None, ""). Works even when the record is not valid XML."""
    rid, when = _WIN_RID.search(text or ""), _WIN_TIME.search(text or "")
    return (int(rid.group(1)) if rid else None), (when.group(1) if when else "")


def _xml_safe(text):
    """Replaces characters XML does not allow, written raw or as &#n; references (they can come from a logged script or file name)."""
    def ref(m):
        v = m.group(1)
        n = int(v[1:], 16) if v.startswith("x") else int(v)
        ok = n in (9, 10, 13) or 32 <= n <= 0xD7FF or 0xE000 <= n <= 0xFFFD or 0x10000 <= n <= 0x10FFFF
        return m.group(0) if ok else u"\ufffd"
    return _XML_BAD_CHAR.sub(u"\ufffd", _XML_CHAR_REF.sub(ref, text))


def parse_win_events_xml(text, bad=None):
    """`wevtutil qe ... /f:xml` output (a run of <Event> elements, no root) -> list of dicts. Each event is read on its own, so one that cannot be read does not
    take the others with it; each of those is appended to `bad` as (record id or None, time)."""
    import xml.etree.ElementTree as ET
    bad = [] if bad is None else bad
    if not text or "<Event" not in text:
        return []
    chunks = _WIN_EVENT.findall(text)
    if not chunks:
        bad.append(win_record_ref(text))
    out = []
    for chunk in chunks:
        ev = None
        for attempt in (chunk, _xml_safe(chunk)):
            try:
                ev = ET.fromstring(attempt.encode("utf-8"))
                break
            except (ET.ParseError, ValueError):
                pass
        d = _win_event_dict(ev) if ev is not None else None
        if d is None:
            bad.append(win_record_ref(chunk))
        else:
            out.append(d)
    return out


def _win_event_dict(ev):
    sysn = ev.find(_WIN_NS + "System")
    if sysn is None:
        return None

    def txt(tag):
        e = sysn.find(_WIN_NS + tag)
        return (e.text or "") if e is not None else ""
    tc = sysn.find(_WIN_NS + "TimeCreated")
    pv = sysn.find(_WIN_NS + "Provider")
    data = {}
    ed = ev.find(_WIN_NS + "EventData")
    if ed is not None:
        for d in ed.findall(_WIN_NS + "Data"):
            nm = d.get("Name")
            if nm:
                data[nm] = d.text or ""
    ud = ev.find(_WIN_NS + "UserData")
    if ud is not None:
        for child in ud.iter():
            if child is not ud and len(list(child)) == 0 and child.text and child.text.strip():
                data[re.sub(r"^\{[^}]*\}", "", child.tag)] = child.text.strip()          # any namespace: UserData elements carry their own
    try:
        eid, rid = int(txt("EventID")), int(txt("EventRecordID") or 0)
    except ValueError:
        return None
    try:
        lvl = int(txt("Level") or 0)
    except ValueError:
        lvl = 0
    return {"level": lvl, "provider": (pv.get("Name") if pv is not None else "") or "", "event_id": eid, "record_id": rid, "channel": txt("Channel"), "computer": txt("Computer"), "time": tc.get("SystemTime") if tc is not None else "", "data": data}


def win_event_keep(ev):
    """Drops service / machine / session-housekeeping logons, which are by far the bulk of 4624 and say nothing about a person or an attacker."""
    d = ev["data"]
    if ev["event_id"] == 4624:
        if d.get("LogonType") in ("0", "5"):
            return False
        u = d.get("TargetUserName", "")
        if _SKIP_ACCOUNTS.match(u) or u.endswith("$"):
            return False
    return True


WIN_LEVEL_TO_SYSLOG = {1: 2, 2: 3, 3: 4, 4: 6, 5: 7, 0: 6}          # Windows Level (Critical, Error, Warning, Information, Verbose, LogAlways) -> syslog numeric severity


def win_event_to_payload(ev, include_cmdline=False):
    """One parsed Windows event -> a `log` payload: a readable line plus the allow-listed structured fields in payload['windows'] (the server's detections read those)."""
    short = _WIN_SHORT.get(ev["channel"], ev["channel"].split("/")[0])
    keep = {}
    for k in WIN_FIELDS.get(ev["event_id"], ()):
        v = ev["data"].get(k)
        if v is None or v == "" or v == "-":
            continue
        if k == "CommandLine" and not include_cmdline:
            continue
        keep[k] = _s(v)[:1500 if k == "ScriptBlockText" else 400]
    desc = WIN_DESC.get((short, ev["event_id"]), "Windows event %d" % ev["event_id"])
    kv = " ".join("%s=%s" % (k, " ".join(v.split())[:160]) for k, v in sorted(keep.items()) if k != "ScriptBlockText")
    line = "Windows-%s-%d %s: %s%s" % (short, ev["event_id"], ev["computer"] or "-", desc, (" | " + kv) if kv else "")
    if "ScriptBlockText" in keep:
        line += " | script=" + " ".join(keep["ScriptBlockText"].split())[:300]
    payload = {"full_log": _s(line)[:8000], "location": "EventChannel:" + short, "program": "Windows-" + short, "format": "plain",
               "windows": {"channel": short, "event_id": ev["event_id"], "record_id": ev["record_id"], "time": ev["time"], "computer": _s(ev["computer"])[:128], "data": keep}}
    if short in ("Security", "System"):               # only these two channels are System Logs; PowerShell and Defender stay detection-only
        ts, tz = iso_to_epoch(ev["time"])
        lvl = WIN_LEVEL_TO_SYSLOG.get(ev.get("level", 0))
        payload["syslog"] = syslog_meta("windows_" + short.lower(), ev["channel"], ts=ts, tz=tz, level=lvl, event_id=str(ev["event_id"]), program=_s(ev.get("provider", ""))[:128],
                                        ref="%s:%d" % (ev["channel"], ev["record_id"]), os_name="windows")
    return payload


def run_powershell(script, timeout=120):
    exe = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return run_cmd([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + script], timeout=timeout)


_PS_PROCESSES = r"""
$u=@{}; try { Get-Process -IncludeUserName -ErrorAction SilentlyContinue | ForEach-Object { $u[[int]$_.Id]=$_.UserName } } catch {}
$p = @(Get-CimInstance Win32_Process | ForEach-Object { [pscustomobject]@{ pid=[int]$_.ProcessId; ppid=[int]$_.ParentProcessId; name=$_.Name; exe=$_.ExecutablePath; cmd=$_.CommandLine; user=$u[[int]$_.ProcessId] } })
$t = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ lip=$_.LocalAddress; lport=[int]$_.LocalPort; rip=$_.RemoteAddress; rport=[int]$_.RemotePort; state=$_.State.ToString(); pid=[int]$_.OwningProcess } })
$d = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ lip=$_.LocalAddress; lport=[int]$_.LocalPort; pid=[int]$_.OwningProcess } })
@{p=$p; t=$t; u=$d} | ConvertTo-Json -Compress -Depth 4
"""
_PS_SOFTWARE = r"""
$k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
@(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { [pscustomobject]@{ n=$_.DisplayName; v=$_.DisplayVersion; p=$_.Publisher } }) | ConvertTo-Json -Compress
"""
_WIN_STATE = {"Listen": "LISTEN", "Established": "ESTABLISHED", "TimeWait": "TIME_WAIT", "CloseWait": "CLOSE_WAIT", "SynSent": "SYN_SENT", "SynReceived": "SYN_RECV",
              "FinWait1": "FIN_WAIT1", "FinWait2": "FIN_WAIT2", "LastAck": "LAST_ACK", "Closing": "CLOSING", "Closed": "CLOSE", "Bound": "LISTEN", "DeleteTCB": "CLOSE"}


def _as_list(x):
    return x if isinstance(x, list) else ([x] if isinstance(x, dict) else [])


def parse_win_processes(text, collect_cmdline=False):
    """PowerShell JSON ({p,t,u}) -> (processes, connections)."""
    try:
        j = json.loads(text)
    except (ValueError, TypeError):
        return None, []
    procs, names = [], {}
    for r in _as_list(j.get("p")):
        if not isinstance(r, dict) or r.get("pid") is None:
            continue
        d = {"pid": int(r["pid"]), "ppid": int(r.get("ppid") or 0), "name": _s(r.get("name") or "?")[:256], "exe": _s(r.get("exe") or "")[:1024], "user": _s(r.get("user") or "")[:64]}
        if collect_cmdline and r.get("cmd"):
            d["cmdline"] = _SECRET_RX.sub(r"\1\2[REDACTED]", _s(r["cmd"]))[:2048]
        names[d["pid"]] = d["name"]
        procs.append(d)
    conns = []
    for r in _as_list(j.get("t")):
        if not isinstance(r, dict) or not isinstance(r.get("lport"), int):
            continue
        v6 = ":" in str(r.get("lip", ""))
        st = _WIN_STATE.get(str(r.get("state")), str(r.get("state", "")).upper())
        e = {"proto": "tcp6" if v6 else "tcp", "local_ip": _s(r.get("lip", "")), "local_port": r["lport"], "state": st}
        if st != "LISTEN" and r.get("rip") not in (None, "", "0.0.0.0", "::"):
            e["remote_ip"], e["remote_port"] = _s(r["rip"]), int(r.get("rport") or 0)
        pid = r.get("pid")
        if pid:
            e["pid"], e["process"] = pid, names.get(pid, "")
        conns.append(e)
    for r in _as_list(j.get("u")):
        if not isinstance(r, dict) or not isinstance(r.get("lport"), int):
            continue
        e = {"proto": "udp6" if ":" in str(r.get("lip", "")) else "udp", "local_ip": _s(r.get("lip", "")), "local_port": r["lport"], "state": "LISTEN"}
        if r.get("pid"):
            e["pid"], e["process"] = r["pid"], names.get(r["pid"], "")
        conns.append(e)
    return procs, conns


def parse_win_software(text):
    try:
        j = json.loads(text)
    except (ValueError, TypeError):
        return None
    pk, seen = [], set()
    for r in _as_list(j):
        n, v = (r.get("n") or "").strip(), (r.get("v") or "").strip()
        if not n or not v or (n, v) in seen:
            continue
        seen.add((n, v))
        pk.append({"name": _s(n)[:256], "version": _s(v)[:128], "source": "registry", "vendor": _s(r.get("p") or "")[:128]})
    return pk


def collect_processes_win(c):
    out = run_powershell(_PS_PROCESSES, timeout=180)
    return parse_win_processes(out, c.get("collect_cmdline")) if out else (None, [])


def collect_packages_win():
    out = run_powershell(_PS_SOFTWARE, timeout=180)
    return parse_win_software(out) if out else None


# ----------------------------------------------------------------------------- bootstrap
def identity_path(cfg):
    return os.path.join(cfg["state_dir"], "identity.json")


class IdentityError(Exception):
    """identity.json exists but cannot be used. Never treated as 'not enrolled': enrolling again would replace a host's identity because of a permissions or disk problem."""


def load_identity(cfg):
    path = identity_path(cfg)
    try:
        with io.open(path, "r", encoding="utf-8") as f:
            ident = json.load(f)
    except (IOError, OSError) as e:
        if getattr(e, "errno", None) == errno.ENOENT:
            return None
        raise IdentityError("%s cannot be read (%s). The service account must own the state directory; fix its permissions, or uninstall with --purge and enroll again." % (path, e.strerror or type(e).__name__))
    except ValueError:
        raise IdentityError("%s is damaged. Uninstall with --purge and enroll the host again (revoke the old agent in the console)." % path)
    if not isinstance(ident, dict) or not ident.get("agent_id") or not ident.get("api_key"):
        raise IdentityError("%s is incomplete. Uninstall with --purge and enroll the host again." % path)
    return ident


def enroll(cfg, token, transport):
    code, _, body = transport.post("/v1/enroll", {"token": token, "hostname": _s(cfg.get("hostname") or socket.gethostname()),
                                                  "agent_version": VERSION, "runtime": RUNTIME}, auth=False)
    if code != 200:
        raise RuntimeError("enrollment failed: HTTP %s %s" % (code, body[:200].decode("utf-8", "replace")))
    r = json.loads(body.decode("utf-8"))
    ident = {"agent_id": r["agent_id"], "api_key": r["api_key"], "server_url": cfg["server_url"], "enrolled_at": now_iso()}
    write_private(identity_path(cfg), json.dumps(ident))
    return ident


def scrub_token_from_config(path):
    try:
        with io.open(path, "r", encoding="utf-8") as f:
            c = json.load(f)
        if c.pop("enrollment_token", None) is not None:
            write_private(path, json.dumps(c, indent=2))
            log.info("enrollment token removed from %s", path)
    except Exception:
        log.warning("could not remove enrollment_token from config; please delete it manually")


# ----------------------------------------------------------------------------- deployment preflight and progress reports (docs/agent-deployment.md)
# Used by the host-side deploy script (deploy.sh / deploy.ps1) that an administrator runs ON the host. Nothing here changes the host: the preflight only READS and opens one TLS
# connection (no data is sent over it); the report sends a short status to the server, authenticated by the deployment's one-time token taken from the environment
# (SIEM_ENROLL_TOKEN), never from the command line, so it is not in shell history or the process list.
DEPLOY_ARCH = {"x86_64": "x86_64", "amd64": "amd64", "arm64": "arm64", "aarch64": "aarch64", "armv7l": "armv7l"}


def norm_arch(machine, system):
    m = (machine or "").lower()
    if system == "Windows":
        return "amd64" if m in ("amd64", "x86_64", "x64") else m
    if system == "Darwin":
        return "arm64" if m in ("arm64", "aarch64") else "x86_64" if m in ("x86_64", "amd64") else m
    return "aarch64" if m in ("aarch64", "arm64") else "x86_64" if m in ("x86_64", "amd64") else m


def is_privileged():
    try:
        if IS_WIN:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def preflight_checks(cfg, mode="install", expect_platform="", expect_arch="", system=None, machine=None, pyver=None, privileged=None, which=None, free_bytes=None, tls_ok=None, reach=None):
    """-> [{name, ok, fatal, detail}]. Every external fact is injectable, so each platform's outcome is testable anywhere. `fatal` checks stop an install; in check mode they are
    still reported. A check that cannot run reports ok=False with the reason; it is never skipped silently."""
    system = system or SYSTEM
    pyver = pyver or sys.version_info[:3]
    out = []

    def add(name, ok, detail, fatal=True):
        out.append({"name": name, "ok": bool(ok), "fatal": fatal, "detail": _s(detail)[:160]})
    plat = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(system, "")
    add("operating system", bool(plat) and (not expect_platform or plat == expect_platform),
        "%s%s" % (system, "" if not expect_platform or plat == expect_platform else " (the deployment is for %s)" % expect_platform) if plat else "%s is not supported (Linux, macOS and Windows are)" % system)
    arch = norm_arch(machine if machine is not None else platform.machine(), system)
    add("architecture", arch in DEPLOY_ARCH and (not expect_arch or arch == expect_arch), "%s%s" % (arch, "" if not expect_arch or arch == expect_arch else " (the deployment is for %s)" % expect_arch))
    need38 = system in ("Darwin", "Windows")
    add("python", tuple(pyver) >= ((3, 8) if need38 else (2, 7)), "%d.%d.%d%s" % (tuple(pyver) + (" (3.8+ is required on %s)" % plat if need38 and tuple(pyver) < (3, 8) else "",)))
    if tuple(pyver) < (3, 8) and not need38:
        add("python support", False, "Python %d.%d is end-of-life: log and file monitoring work, but upgrade when you can" % tuple(pyver[:2]), fatal=False)
    tls = tls_ok if tls_ok is not None else _tls_probe(cfg)
    add("secure transport (TLS 1.2+ with certificate checks)", tls[0] if isinstance(tls, tuple) else tls, tls[1] if isinstance(tls, tuple) else ("available" if tls else "this Python cannot meet the TLS policy"))
    priv = is_privileged() if privileged is None else privileged
    add("privileges", priv, ("running as %s" % ("administrator" if system == "Windows" else "root")) if priv else "not running as %s: installing needs it" % ("administrator" if system == "Windows" else "root"), fatal=(mode == "install"))
    which = which or (lambda x: next((os.path.join(d, x) for d in os.environ.get("PATH", "").split(os.pathsep) if d and os.path.exists(os.path.join(d, x))), None))
    sm = {"Linux": ("systemctl", "service"), "Darwin": ("launchctl",), "Windows": ("schtasks", "schtasks.exe")}.get(system, ())
    found = [x for x in sm if which(x)]
    add("service manager", bool(found), (found[0] if found else "none of %s found" % ", ".join(sm or ("-",))), fatal=(system != "Linux"))
    fb = free_bytes if free_bytes is not None else _free_bytes(cfg.get("state_dir") or "/")
    add("disk space (100 MB)", fb is None or fb >= 100 * 1024 * 1024, "unknown" if fb is None else "%d MB free" % (fb // (1024 * 1024)), fatal=fb is not None)
    r = reach if reach is not None else _reach_server(cfg)
    add("server reachable (TLS handshake)", r[0], r[1])
    return out


def _tls_probe(cfg):
    try:
        make_ssl_context(cfg.get("ca_file"))
        return True, "available (%s)" % ssl.OPENSSL_VERSION
    except TLSUnsupported as e:
        return False, str(e)
    except (IOError, OSError, ssl.SSLError) as e:
        return False, "cannot load the CA file: %s" % type(e).__name__


def _free_bytes(path):
    try:
        while path and not os.path.exists(path):
            path = os.path.dirname(path)
        if hasattr(os, "statvfs"):
            st = os.statvfs(path or "/")
            return st.f_bavail * st.f_frsize
        import ctypes
        free = ctypes.c_ulonglong(0)
        ctypes.windll.kernel32.GetDiskFreeSpaceExW(ctypes.c_wchar_p(path or "C:\\"), None, None, ctypes.pointer(free))
        return free.value
    except Exception:
        return None


def _reach_server(cfg, timeout=8):
    """TCP connect + verified TLS handshake to the server. No request is sent."""
    try:
        u = urlparse(cfg["server_url"])
        host, port = u.hostname, u.port or 443
        ctx = make_ssl_context(cfg.get("ca_file"))
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            ssl_sock = ctx.wrap_socket(sock, server_hostname=host)
            ssl_sock.close()
        finally:
            sock.close()
        return True, "%s:%s (certificate verified)" % (host, port)
    except TLSUnsupported:
        return False, "no secure transport on this Python"
    except ssl.SSLError as e:
        return False, "TLS handshake failed: %s (wrong CA file or server certificate?)" % type(e).__name__
    except (socket.error, IOError, OSError) as e:
        return False, "cannot connect to the server (%s)" % type(e).__name__
    except Exception as e:
        return False, "check failed: %s" % type(e).__name__


FAIL_CODE_OF = {"operating system": "unsupported_os", "architecture": "unsupported_arch", "python": "python_too_old", "secure transport (TLS 1.2+ with certificate checks)": "tls_unsupported",
                "privileges": "not_root", "service manager": "install_failed", "disk space (100 MB)": "disk_space", "server reachable (TLS handshake)": "server_unreachable"}


def preflight_verdict(checks):
    """-> (ok, fail_code, first failing check). Only `fatal` failures fail the preflight; the others are shown as warnings."""
    for c in checks:
        if c["fatal"] and not c["ok"]:
            return False, FAIL_CODE_OF.get(c["name"], "other"), c
    return True, "", None


def host_facts(checks, system=None):
    o = os_info()
    return {"hostname": _s(socket.gethostname()), "os": _s(o["name"]), "os_version": _s(o["version"]), "arch": norm_arch(platform.machine(), system or SYSTEM), "python": "%d.%d.%d" % sys.version_info[:3],
            "is_root": is_privileged(), "checks": checks}


def report_deploy(transport, token, phase, code="", detail="", host=None):
    """One status report to /v1/deploy/progress. -> the server's answer dict, or None if it could not be delivered (reporting problems never stop a deployment)."""
    if transport is None or not token:
        return None
    body = {"token": token, "phase": phase}
    if code:
        body["code"] = code
    if detail:
        body["detail"] = _s(detail)[:300]
    if host:
        body["host"] = host
    try:
        status, _, raw = transport.post("/v1/deploy/progress", body, auth=False)
        ans = json.loads(raw.decode("utf-8")) if raw else {}
        ans["http"] = status
        return ans
    except Exception as e:
        log.warning("could not report deployment progress: %s", type(e).__name__)
        return None


def run_preflight(cfg, transport, token, mode, expect_platform, expect_arch, printer=print):
    checks = preflight_checks(cfg, mode, expect_platform, expect_arch)
    for c in checks:
        printer("  [%s] %s: %s" % ("ok" if c["ok"] else ("FAIL" if c["fatal"] else "warn"), c["name"], c["detail"]))
    ok, code, bad = preflight_verdict(checks)
    report_deploy(transport, token, "started", host=host_facts(checks))
    if ok:
        report_deploy(transport, token, "preflight_ok", detail="all prerequisite checks passed", host=host_facts(checks))
    else:
        report_deploy(transport, token, "failed", code=code, detail="%s: %s" % (bad["name"], bad["detail"]), host=host_facts(checks))
    return 0 if ok else 3



# Configuration profiles shipped INSIDE the (checksummed, signed) package. A profile may only touch these keys: switching collectors on or off, intervals, file lists. It can never
# change the server, credentials, TLS settings, state directory or command-line collection (privacy), whatever the file says.
# ----------------------------------------------------------------------------- auditd endpoint telemetry (docs/agent-auditd.md, docs/process-telemetry.md)
# Reads the Linux audit log and reports process starts (execve) and outbound connections (connect) as `process` / `network.connection` events. The agent only READS what the audit
# subsystem already writes: the operator deploys the audit rules (backend/agent/auditd/kavach-edr.rules), the agent never changes them.
# Written from the documented audit record formats (auditd(8), audit.log(5)) and NOT yet verified against real hosts: run `siem_agent.py --auditd-dump /var/log/audit/audit.log`
# on a lab machine and compare. Python 2.7 and 3.x, standard library only (no f-strings, no scoped regex flags, no nonlocal).
AUDIT_HEAD = re.compile(r"^type=([A-Z_0-9]+) msg=audit\((\d+)\.(\d+):(\d+)\):\s?(.*)$")
_AUDIT_KV = re.compile(r"([A-Za-z0-9_\[\]]+)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S*)")
AUDIT_UNSET = 4294967295
AUDIT_RELEVANT = ("SYSCALL", "EXECVE", "CWD", "PATH", "SOCKADDR", "PROCTITLE")
AUDIT_ARCH = {"c000003e": "x86_64", "c00000b7": "aarch64", "40000003": "i386"}
# syscall numbers per architecture (from the kernel syscall tables). i386 connect goes through socketcall(2) and is not supported.
AUDIT_SYSCALLS = {
    "x86_64": {"exec": (59, 322), "connect": (42,), "exit": (60, 231)},
    "aarch64": {"exec": (221, 281), "connect": (203,), "exit": (93, 94)},
    "i386": {"exec": (11, 358), "connect": (), "exit": (1, 252)},
}
EINPROGRESS = -115                 # a non-blocking connect() reports this and is still a real connection attempt


def audit_parse_line(line):
    """One audit.log line -> (record type, event time in epoch seconds, (seconds, millis, serial), body) or None when it is not an audit record."""
    m = AUDIT_HEAD.match(line)
    if not m:
        return None
    sec, ms = int(m.group(2)), int(m.group(3))
    return m.group(1), sec + ms / 1000.0, (sec, ms, int(m.group(4))), m.group(5)


def audit_kv(body):
    """`a=1 b="two words" c=3C` -> {'a': '1', 'b': '"two words"', 'c': '3C'}: quotes are KEPT so that audit_text() can tell a quoted value from a hex-encoded one."""
    out = {}
    for k, v in _AUDIT_KV.findall(body):
        out[k] = v
    return out


def _unhex(h):
    try:
        return binascii.unhexlify(h)
    except (TypeError, ValueError, binascii.Error):
        return None


def audit_text(token):
    """A text field of an audit record. Quoted = plain; (null) = empty; otherwise the kernel hex-encoded it because it holds a space, a control or a non-ASCII byte."""
    if token is None:
        return ""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return _s(token[1:-1])
    if token == "(null)":
        return ""
    if len(token) >= 2 and len(token) % 2 == 0 and re.match(r"^[0-9A-Fa-f]+$", token):
        raw = _unhex(token)
        if raw is not None:
            return _s(raw)
    return _s(token)


def audit_int(token, default=None, base=10):
    try:
        return int(token, base)
    except (TypeError, ValueError):
        return default


def audit_args(kv):
    """The arguments of one EXECVE record, in order. Very long arguments are split into a<N>[0], a<N>[1]... pieces and are joined again."""
    args = {}
    for k in kv:
        m = re.match(r"^a(\d+)(?:\[(\d+)\])?$", k)
        if m:
            args.setdefault(int(m.group(1)), {})[int(m.group(2) or 0)] = audit_text(kv[k])
    return [(n, "".join(args[n][i] for i in sorted(args[n]))) for n in sorted(args)]


def audit_saddr(hexstr):
    """The SOCKADDR `saddr` field -> (family, ip, port) for IPv4 / IPv6, else None (unix sockets and the rest are ignored)."""
    raw = _unhex(hexstr or "")
    if not raw or len(raw) < 8:
        return None
    fam = struct.unpack("<H", raw[:2])[0]
    port = struct.unpack(">H", raw[2:4])[0]
    try:
        if fam == 2 and len(raw) >= 8:
            return 4, socket.inet_ntoa(raw[4:8]), port
        if fam == 10 and len(raw) >= 24:
            return 6, socket.inet_ntop(socket.AF_INET6, raw[8:24]), port
    except (ValueError, socket.error, AttributeError):
        return None
    return None


def audit_keys(sc):
    """The audit rule keys of a SYSCALL record (several keys are joined with 0x1d, and then hex-encoded)."""
    v = audit_text(sc.get("key"))
    return [k for k in v.split("\x1d") if k]


class AuditAssembler(object):
    """Groups the records of one audit event (the same timestamp:serial) and hands the event on when its end-of-event marker (EOE) arrives, or when nothing more has arrived for
    `flush_after` seconds (older auditd versions write no EOE). Memory is bounded: past `max_pending` events the oldest is handed on as it is."""

    def __init__(self, flush_after=3.0, max_pending=4000):
        self.pending, self.flush_after, self.max_pending, self.evicted = collections.OrderedDict(), flush_after, max_pending, 0

    def feed(self, line, now):
        """-> (completed events, whether the line was an audit record)"""
        p = audit_parse_line(line)
        if p is None:
            return [], False
        rtype, ts, key, body = p
        done = []
        if rtype == "EOE":
            ev = self.pending.pop(key, None)
            return ([ev] if ev else []), True
        if rtype not in AUDIT_RELEVANT:
            return [], True
        ev = self.pending.get(key)
        if ev is None:
            ev = self.pending[key] = {"ts": ts, "key": key, "seen": now, "recs": {}}
            if len(self.pending) > self.max_pending:
                done.append(self.pending.popitem(last=False)[1])
                self.evicted += 1
        ev["seen"] = now
        ev["recs"].setdefault(rtype, []).append(audit_kv(body))
        return done, True

    def expire(self, now):
        stale = [k for k, ev in self.pending.items() if now - ev["seen"] >= self.flush_after]
        return [self.pending.pop(k) for k in stale]

    def drain(self):
        out = list(self.pending.values())
        self.pending.clear()
        return out


# --- command-line redaction on the HOST, before anything is sent (the server redacts again). The cases in backend/tests/cmdline_redaction_vectors.json are run against THIS code.
def _ci(words):
    """case-insensitive alternation without scoped flags (Python 2.7 and 3 < 3.6 have none)"""
    return "|".join("".join("[%s%s]" % (c.lower(), c.upper()) if c.isalpha() else re.escape(c) for c in w) for w in words)


_CMD_TEXT_RX = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("url_creds", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")),
    ("kv_secret", re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|access[_-]?key|client[_-]?secret)\b(\s*[=:]\s*|\"\s*:\s*\")([^\s\"',;&]+)")),
    ("cli_secret", re.compile(r"(?i)(--?(?:password|passwd|token|secret|api-key|apikey)(?:=|\s+))([^\s]+)")),
]
_CMD_RX = [
    ("mysql_p", re.compile(r"(\b(?:" + _ci(["mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlcheck", "mysqlshow", "mariadb", "mariadb-dump"]) + r")(?:\.exe)?\b[^\n|;&]*?\s-p)([^\s-]\S*)")),
    ("sshpass_p", re.compile(r"(\bsshpass\s+-p\s*)(\S+)")),
    ("docker_login_p", re.compile(r"(\b(?:docker|podman)\s+login\b[^\n|;&]*?\s-p\s*)(\S+)")),
    ("curl_user", re.compile(r"(\s(?:-u|--user|--proxy-user)(?:\s+|=)[\"']?)([^\s:\"']+:)([^\s\"']+)")),
    ("env_secret", re.compile(r"(?i)(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|PASSPHRASE)[A-Z0-9_]*=[\"']?)([^\s\"']+)")),
    ("openssl_pass", re.compile(r"(\s-(?:pass|passin|passout)\s+pass:)(\S+)")),
    ("secret_flag", re.compile(r"(--(?:passphrase|pass|passwd|pwd|auth-token|bearer-token)(?:=|\s+))(\S+)")),
]


def redact_cmdline(text):
    """Process command line -> text with the common command-line secrets removed. Email-shaped text is kept on purpose (ssh user@host is evidence)."""
    if not text:
        return text

    def text_sub(m, name):
        if name == "kv_secret":
            return m.group(1) + m.group(2) + "[REDACTED]"
        if name == "cli_secret":
            return m.group(1) + "[REDACTED]"
        if name == "url_creds":
            return m.group(1) + "[REDACTED]@"
        return "[REDACTED:%s]" % name
    for name, rx in _CMD_TEXT_RX:
        text = rx.sub(lambda m, name=name: text_sub(m, name), text)

    def cmd_sub(m, name):
        last = m.group(m.lastindex)
        if last.startswith("[REDACTED"):
            return m.group(0)                      # already masked above
        return m.group(1) + (m.group(2) if name == "curl_user" else "") + "[REDACTED]"
    for name, rx in _CMD_RX:
        text = rx.sub(lambda m, name=name: cmd_sub(m, name), text)
    return text


def audit_event_payloads(ev, cfg, counters, user_of=None):
    """One assembled audit event -> [(family, payload, event time, source_ref)]. `counters` is a dict that is updated with what was skipped and why (filtered, loopback, failed...)."""
    recs = ev["recs"]
    if "SYSCALL" not in recs:
        return []
    sc = recs["SYSCALL"][0]
    arch = AUDIT_ARCH.get((sc.get("arch") or "").lower())               # a plain hex NUMBER, not hex-encoded text: audit_text() would turn c000003e into garbage
    nr = audit_int(sc.get("syscall"))
    table = AUDIT_SYSCALLS.get(arch or "")
    if table is None or nr is None:
        counters["unsupported_arch"] = counters.get("unsupported_arch", 0) + 1
        return []
    kind = next((k for k in ("exec", "connect", "exit") if nr in table[k]), None)
    if kind is None:
        return []
    want = cfg.get("keys") or []
    if want and not any(k in want for k in audit_keys(sc)):
        counters["other_keys"] = counters.get("other_keys", 0) + 1
        return []
    if kind == "exit" and not cfg.get("include_exit"):
        return []
    user_of = user_of or str
    me = cfg.get("_self_pid")
    sec, ms, serial = ev["key"]
    ref = "audit(%d.%03d:%d)" % (sec, ms, serial)
    ok = sc.get("success") == "yes"
    exit_code = audit_int(sc.get("exit"), 0)
    pid, ppid = audit_int(sc.get("pid")), audit_int(sc.get("ppid"))
    if pid is None:
        counters["unparsable"] = counters.get("unparsable", 0) + 1
        return []
    if me and cfg.get("skip_self", True) and (pid == me or ppid == me):
        counters["self"] = counters.get("self", 0) + 1            # the agent's own connections and the helper commands it runs: reporting them is noise, and used to be a feedback loop
        return []
    exe = audit_text(sc.get("exe"))
    name = (exe.rsplit("/", 1)[-1] if exe else "") or audit_text(sc.get("comm"))
    euid, auid = audit_int(sc.get("euid")), audit_int(sc.get("auid"))
    base = {"pid": pid, "source": "auditd", "source_ref": ref}
    if exe:
        base["exe"] = exe[:1024]
    if name:
        base["name"] = name[:256]
    if euid is not None:
        base["uid"] = euid
        base["user"] = _s(user_of(euid))[:128]
    if any(rx.search(exe) for rx in cfg.get("_exclude_exe", [])):
        counters["excluded"] = counters.get("excluded", 0) + 1
        return []
    if kind == "exec":
        if not ok:
            counters["failed_exec"] = counters.get("failed_exec", 0) + 1
            return []
        args = []
        for kv in recs.get("EXECVE", []):
            args.extend(a for _, a in audit_args(kv))
        cmd = " ".join(args)
        if not cmd and recs.get("PROCTITLE"):
            cmd = " ".join(audit_text(recs["PROCTITLE"][0].get("proctitle")).replace("\x00", " ").split())
        cmd = redact_cmdline(cmd)[:4096]
        if any(rx.search(cmd) for rx in cfg.get("_exclude_regex", [])):
            counters["excluded"] = counters.get("excluded", 0) + 1
            return []
        p = dict(base, action="start")
        if ppid is not None:
            p["ppid"] = ppid
        if cmd:
            p["cmdline"] = cmd
        cwd = audit_text((recs.get("CWD") or [{}])[0].get("cwd"))
        if cwd:
            p["cwd"] = cwd[:1024]
        if auid is not None and auid != AUDIT_UNSET:
            p["auid"] = auid
            p["login_user"] = _s(user_of(auid))[:128]
        tty = sc.get("tty") or ""                    # plain tokens (only comm, exe, cwd, name, arguments, proctitle and key can be hex-encoded text)
        if tty and tty != "(none)":
            p["tty"] = tty[:32]
        ses = sc.get("ses") or ""
        if ses and ses not in ("4294967295", "unset"):
            p["session"] = ses[:64]
        return [("process", p, ev["ts"], ref)]
    if kind == "exit":
        p = dict(base, action="end")
        code = audit_int((sc.get("a0") or ""), None, 16)
        if code is not None:
            p["exit_code"] = code & 0xFF if code <= 0xFFFFFFFF else -1
        return [("process", p, ev["ts"], ref)]
    # connect
    if not (ok or exit_code == EINPROGRESS or cfg.get("include_failed_connects")):
        counters["failed_connect"] = counters.get("failed_connect", 0) + 1
        return []
    sa = audit_saddr((recs.get("SOCKADDR") or [{}])[0].get("saddr"))         # a raw hex address, not hex-encoded text
    if sa is None:
        counters["not_ip"] = counters.get("not_ip", 0) + 1
        return []
    fam, ip, port = sa
    if cfg.get("skip_loopback", True) and (ip == "::1" or ip.startswith("127.")):
        counters["loopback"] = counters.get("loopback", 0) + 1
        return []
    p = dict(base, action="connect", direction="outbound", dst_ip=ip, dst_port=port)         # the protocol is NOT in a connect record: it is left out, never guessed
    return [("network.connection", p, ev["ts"], ref)]


PROFILE_ALLOWED = {
    "logs": ("enabled", "files", "exclude_regex", "max_continuation_lines"), "fim": ("enabled", "paths", "exclude", "interval_s"), "inventory": ("enabled", "software_interval_s", "process_interval_s"),
    "configuration": ("enabled", "interval_s"),
    "auditd": ("enabled", "keys", "exclude_exe", "exclude_regex", "interval_s", "include_exit", "include_failed_connects", "skip_loopback", "max_events_per_cycle"),     # never "path": a profile cannot point the reader at another file
    "journald": ("enabled", "min_priority", "interval_s", "exclude_regex"), "macos_log": ("enabled", "interval_s"), "macos_system": ("enabled", "interval_s", "exclude_regex"), "windows_events": ("enabled", "interval_s"),
}


def validate_profile(overlay):
    """-> (clean overlay, [errors]). Unknown sections or keys are errors, not silently dropped: a profile that asks for something it may not do is refused as a whole."""
    errors, clean = [], {}
    if not isinstance(overlay, dict):
        return {}, ["the profile is not a JSON object"]
    for k, v in overlay.items():
        if k == "heartbeat_interval_s":
            if isinstance(v, int) and not isinstance(v, bool) and 10 <= v <= 3600:
                clean[k] = v
            else:
                errors.append("heartbeat_interval_s must be 10..3600")
        elif k == "collectors" and isinstance(v, dict):
            for name, sect in v.items():
                if name not in PROFILE_ALLOWED or not isinstance(sect, dict):
                    errors.append("collector %r may not be set by a profile" % name)
                    continue
                for key, val in sect.items():
                    ok_type = isinstance(val, bool) if key in ("enabled", "include_exit", "include_failed_connects", "skip_loopback") else isinstance(val, list) and all(isinstance(x, str) and len(x) <= 300 for x in val) and len(val) <= 50 if key in ("files", "paths", "exclude", "exclude_regex", "keys", "exclude_exe") else isinstance(val, int) and not isinstance(val, bool) and 0 < val <= 86400
                    if key not in PROFILE_ALLOWED[name]:
                        errors.append("%s.%s may not be set by a profile" % (name, key))
                    elif not ok_type:
                        errors.append("%s.%s has an invalid value" % (name, key))
                    else:
                        clean.setdefault("collectors", {}).setdefault(name, {})[key] = val
        else:
            errors.append("%r may not be set by a profile" % k)
    return clean, errors


def apply_profile(config_path, profile_path):
    """Merge a validated profile into the agent config (atomically, keeping its permissions). -> (ok, message)."""
    try:
        with io.open(profile_path, "r", encoding="utf-8") as f:
            prof = json.load(f)
    except (IOError, OSError, ValueError) as e:
        return False, "cannot read the profile: %s" % type(e).__name__
    clean, errors = validate_profile(prof.get("config", {}) if isinstance(prof, dict) else prof)
    if errors:
        return False, "profile refused: " + "; ".join(errors[:5])
    try:
        with io.open(config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        deep_merge(cfg, clean)
        mode = os.stat(config_path).st_mode & 0o777
        tmp = config_path + ".tmp"
        with io.open(tmp, "w", encoding="utf-8") as f:
            f.write(_s(json.dumps(cfg, indent=2)))
        os.chmod(tmp, mode)
        os.rename(tmp, config_path)
    except (IOError, OSError, ValueError) as e:
        return False, "cannot update the config: %s" % type(e).__name__
    return True, "applied %d setting group(s)" % len(clean.get("collectors", {}))


def auditd_dump(path, limit=0, keys="all", out=None, err=None):
    """Offline self-test for the audit-log parser: reads FILE, prints one JSON line per process / network event it would report, and a summary of what it skipped and why. It needs no
    enrollment, sends nothing and changes nothing: run it on a lab host (or on a copy of an audit log) to check the parser against REAL data."""
    out, err = out or sys.stdout, err or sys.stderr
    cfg = dict(_BASE_DEFAULTS["collectors"]["auditd"], keys=([] if keys == "all" else [k for k in keys.split(",") if k]), _exclude_exe=[], _exclude_regex=[])
    asm, counters, n, lines, unparsed = AuditAssembler(flush_after=0), {}, 0, 0, 0
    try:
        f = io.open(path, "rb")
    except (IOError, OSError) as e:
        err.write("cannot read %s: %s\n" % (path, e))
        return 2
    with f:
        for raw in f:
            lines += 1
            done, was_audit = asm.feed(_s(raw).rstrip("\r\n"), time.time())
            if not was_audit and raw.strip():
                unparsed += 1
            for ev in sorted(done, key=lambda e: e["ts"]):
                for family, payload, ts, ref in audit_event_payloads(ev, cfg, counters, _owner):
                    out.write(json.dumps({"family": family, "time": epoch_iso(ts), "payload": payload}, sort_keys=True) + "\n")
                    n += 1
                    if limit and n >= limit:
                        err.write("stopped after %d events\n" % n)
                        return 0
    for ev in sorted(asm.drain(), key=lambda e: e["ts"]):
        for family, payload, ts, ref in audit_event_payloads(ev, cfg, counters, _owner):
            out.write(json.dumps({"family": family, "time": epoch_iso(ts), "payload": payload}, sort_keys=True) + "\n")
            n += 1
    err.write("%d line(s) read, %d event(s) reported, %d line(s) were not audit records, skipped: %s\n" % (lines, n, unparsed, json.dumps(counters, sort_keys=True)))
    return 0


def run_status(cfg, config_path, printer=print, transport_factory=None):
    """Health check for an installed agent (--status): reads the configuration and identity, counts waiting batches, makes one verified TLS connection and sends ONE EMPTY authenticated
    batch (no events) to learn whether the server accepts this agent's credential. Changes nothing on the host. -> 0 healthy, 1 a problem, 2 not enrolled."""
    problems = []

    def line(ok, name, detail):
        printer("%-11s %s%s" % (name + ":", "ok" if ok else "PROBLEM", "  " + detail if detail else ""))
        if not ok:
            problems.append(name)
    printer("siem-agent %s (%s) on %s" % (VERSION, RUNTIME, SYSTEM))
    line(True, "config", config_path if os.path.exists(config_path or "") else "%s not found: built-in defaults are used" % config_path)
    try:
        ident = load_identity(cfg)
    except IdentityError as e:
        line(False, "identity", str(e))
        return 1
    if ident is None:
        printer("identity:   NOT ENROLLED  (no %s). Enroll with the installer or siem-agent-enroll and a token from the console." % identity_path(cfg))
        return 2
    line(True, "identity", "enrolled as %s" % ident["agent_id"])
    if ident.get("server_url") and ident["server_url"].rstrip("/") != cfg["server_url"].rstrip("/"):
        line(False, "server_url", "the agent enrolled with %s but the configuration says %s" % (ident["server_url"], cfg["server_url"]))
    spool = os.path.join(cfg["state_dir"], "spool")
    try:
        waiting = len([f for f in os.listdir(spool) if f.endswith(".json")])
        line(waiting < 50, "spool", "%d batch(es) waiting to be sent%s" % (waiting, "" if waiting < 50 else " (the server is not receiving them)"))
    except OSError:
        printer("spool:      none yet")
    try:
        transport = (transport_factory or Transport)(cfg, ident)
    except TLSUnsupported as e:
        line(False, "tls", str(e))
        return 1
    except (IOError, OSError, ssl.SSLError) as e:
        line(False, "tls", "cannot load ca_file %r: %s" % (cfg.get("ca_file"), e))
        return 1
    try:
        code, _, body = transport.post("/v1/events", {"events": []}, timeout=15)
    except ssl.SSLError as e:
        line(False, "server", "TLS verification failed: %s (the CA file does not match the server certificate, or the name is wrong)" % e)
        return 1
    except Exception as e:
        reason = getattr(e, "reason", None)
        if isinstance(reason, ssl.SSLError):
            line(False, "server", "TLS verification failed: %s (the CA file does not match the server certificate, or the name is wrong)" % reason)
        else:
            line(False, "server", "cannot reach %s: %s" % (cfg["server_url"], send_error_text(e)))
        return 1
    if code == 202:
        line(True, "server", "reachable, certificate verified, credential accepted")
    elif code == 401:
        line(False, "server", "the server REJECTED this agent's credential (revoked or unknown). Enroll the host again with a new token.")
    else:
        line(False, "server", "unexpected answer HTTP %s" % code)
    return 0 if not problems else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="SIEM/XDR agent %s (%s)" % (VERSION, RUNTIME))
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--enroll", metavar="TOKEN", nargs="?", const="-", help="enroll with a one-time token and exit (give no value to read it from SIEM_ENROLL_TOKEN: keeps it out of the process list)")
    ap.add_argument("--once", action="store_true", help="collect inventory + FIM once, send, exit")
    ap.add_argument("--check-tls", action="store_true", help="report whether this interpreter can meet the TLS policy")
    ap.add_argument("--preflight", action="store_true", help="deployment prerequisite check: reads only, changes nothing, reports to the server (token from SIEM_ENROLL_TOKEN)")
    ap.add_argument("--deploy-report", metavar="PHASE", help="send one deployment progress report (token from SIEM_ENROLL_TOKEN)")
    ap.add_argument("--apply-profile", metavar="FILE", help="merge a configuration profile (allow-listed keys only) into --config and exit")
    ap.add_argument("--code", default="", help="failure code for --deploy-report failed")
    ap.add_argument("--detail", default="", help="short text for --deploy-report")
    ap.add_argument("--mode", default="install", choices=("check", "install"), help="with --preflight: check (changes nothing) or install")
    ap.add_argument("--expect-platform", default="", help="with --preflight: the platform the deployment was created for")
    ap.add_argument("--expect-arch", default="", help="with --preflight: the architecture the deployment was created for")
    ap.add_argument("--auditd-dump", metavar="FILE", help="offline self-test: parse an audit log and print the process / network events the agent would report (no enrollment, sends nothing)")
    ap.add_argument("--auditd-keys", default="all", help="with --auditd-dump: comma-separated audit rule keys to accept (default: all records)")
    ap.add_argument("--limit", type=int, default=0, help="with --auditd-dump: stop after this many events")
    ap.add_argument("--status", action="store_true", help="health check: configuration, identity, waiting batches, a verified TLS connection and an authenticated empty request to the server; changes nothing")
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--debug", action="store_true")
    a = ap.parse_args(argv)
    for old in [x for x in log.handlers if getattr(x, "_siem_console", False)]:      # main() may run more than once in one process (tests): never stack console handlers, each would also keep the stream it was given
        log.removeHandler(old)
    h = logging.StreamHandler(sys.stderr)
    h._siem_console = True
    h.setFormatter(SafeFormatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.DEBUG if a.debug else logging.INFO)
    if a.version:
        print("siem-agent %s %s" % (VERSION, RUNTIME))
        return 0
    if a.auditd_dump:
        return auditd_dump(a.auditd_dump, a.limit, a.auditd_keys)
    if a.apply_profile:
        ok, msg = apply_profile(a.config, a.apply_profile)
        print(msg)
        return 0 if ok else 5
    try:
        cfg = load_config(a.config)
    except ConfigError as e:
        log.error("%s", e)
        return 2
    if not cfg.get("log_file") and IS_MAC and not (a.check_tls or a.status or a.preflight or a.deploy_report):
        cfg["log_file"] = "/var/log/siem-agent.log"    # launchd keeps its output file open, so newsyslog cannot rotate it: the agent rotates its own file
    if cfg.get("log_file"):                        # a service has no console: also write a rotating log file
        try:
            fh = logging.handlers.RotatingFileHandler(cfg["log_file"], maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8")
            fh.setFormatter(SafeFormatter("%(asctime)s %(levelname)s %(message)s"))
            log.addHandler(fh)
        except (IOError, OSError) as e:
            log.warning("cannot open log_file %r: %s", cfg["log_file"], e)
    cfg["state_dir"] = os.environ.get("SIEM_STATE_DIR", cfg["state_dir"])
    cfg["server_url"] = os.environ.get("SIEM_SERVER_URL", cfg["server_url"])
    cfg["ca_file"] = os.environ.get("SIEM_CA_FILE", cfg.get("ca_file", ""))
    if a.status:
        return run_status(cfg, a.config)
    transport = None
    try:
        probe = make_ssl_context(cfg.get("ca_file"))
        transport = Transport(cfg)
    except TLSUnsupported as e:
        if a.check_tls:
            print("TLS policy NOT satisfiable: %s" % e)
            return 2
        log.error("secure transport unavailable: %s. Running in SPOOL-ONLY mode; nothing is sent. See docs/agent.md.", e)
    except (IOError, OSError, ssl.SSLError) as e:
        log.error("cannot load ca_file %r: %s", cfg.get("ca_file"), e)
        return 2
    if a.check_tls:
        print("TLS policy satisfiable on %s (OpenSSL: %s)" % (RUNTIME, ssl.OPENSSL_VERSION))
        return 0
    if not (a.preflight or a.deploy_report) and not os.path.isdir(cfg["state_dir"]):         # a check must not create anything on the host; --check-tls and --preflight returned above
        try:
            os.makedirs(cfg["state_dir"], 0o700)
        except OSError as e:
            log.error("cannot create the state directory %s: %s", cfg["state_dir"], e)
            return 2
    if a.preflight or a.deploy_report:
        tok = os.environ.get("SIEM_ENROLL_TOKEN", "")
        if a.preflight:
            return run_preflight(cfg, transport, tok, a.mode, a.expect_platform, a.expect_arch)
        ans = report_deploy(transport, tok, a.deploy_report, a.code, a.detail)
        return 0 if ans is not None and ans.get("next") != "abort" else (4 if ans and ans.get("next") == "abort" else 0)
    try:
        ident = load_identity(cfg)
    except IdentityError as e:
        log.error("%s", e)
        return 2
    token = (a.enroll if a.enroll not in (None, "-") else None) or os.environ.get("SIEM_ENROLL_TOKEN") or cfg.get("enrollment_token")
    if ident is None:
        if not token:
            log.error("not enrolled: provide --enroll TOKEN (create one in the console: Admin > Enrollment)")
            return 2
        if transport is None:
            log.error("cannot enroll without secure transport (enroll from a modern host with --hostname and copy %s)", identity_path(cfg))
            return 2
        try:
            ident = enroll(cfg, token, transport)
        except Exception as e:                       # a refused token, an unreachable server or a certificate problem: one readable line, not a stack trace
            if isinstance(e, RuntimeError):
                log.error("%s", e)
            else:
                log.error("enrollment failed: cannot complete the request to %s: %s", cfg["server_url"], send_error_text(e))
            return 6
        log.info("enrolled as %s", ident["agent_id"])
        if cfg.get("enrollment_token") and a.config:
            scrub_token_from_config(a.config)
    if a.enroll:
        return 0
    if transport is not None:
        transport.identity = ident
    agent = Agent(cfg, ident, transport)
    if a.once:
        agent.stop.set()
        for fn in (agent.inventory_collector,):
            c = cfg["collectors"]["inventory"]
            pk = collect_packages()
            if pk is not None:
                agent.emit("inventory.software", {"snapshot_id": "sw-" + uuid.uuid4().hex[:12], "packages": pk[:20000]}, "inventory")
            procs, conns = collect_processes(c)
            if procs is not None:
                agent.emit("inventory.process", {"snapshot_id": "pr-" + uuid.uuid4().hex[:12], "processes": procs, "connections": conns}, "/proc")
        agent.drain_once()
        return 0
    signal.signal(signal.SIGTERM, lambda *_: agent.stop.set())
    signal.signal(signal.SIGINT, lambda *_: agent.stop.set())
    agent.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
