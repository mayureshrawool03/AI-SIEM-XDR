#!/usr/bin/env python3
"""KAVACH responder (docs/response-channel-design.md, docs/responder.md). A SEPARATE, OPTIONAL program that runs as root on a host you choose and does exactly one thing: when the SIGNER has
signed a command for THIS host, and an approved action asked for it, it collects read-only triage data and sends it back. It is built as ONE file by scripts/build-responder.py (this source plus
the verifier siemcommon/cmdenv.py and the agent's command-line redaction), so the code that decides whether to obey is the same code the server tests.

What it will and will not do
  * It only ever calls OUT (polls the ingest server over TLS). It opens no port.
  * It obeys a command only if: the signature verifies against a public key in ITS OWN configuration (never fetched from the server), the command names this responder, it has not expired,
    it has not been seen before (remembered on disk before anything runs), the action is enabled in ITS OWN configuration (default: none) and the parameters match a closed schema.
  * The only action is `collect_triage`. It reads files under /proc, /etc, /var and the home directories; it runs NO other program and NO shell, and nothing the server sends is ever run or opened
    as a path. It never reads /etc/shadow, never sends file contents, and redacts command lines on the host before they leave it.
  * It reports every refusal with a reason from a fixed list.
Unverified on real hosts (like the auditd reader): the /proc, utmp, crontab and authorized_keys formats were written from their documentation; tests use synthetic files."""
from __future__ import print_function

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import signal
import socket
import ssl
import struct
import sys
import time

try:
    from urllib.request import Request, urlopen, build_opener, HTTPSHandler
    from urllib.error import HTTPError, URLError
except ImportError:                                                  # Python 2
    from urllib2 import Request, urlopen, build_opener, HTTPSHandler, HTTPError, URLError

VERSION = "0.1.0"
DEFAULT_CONFIG = "/etc/kavach-responder/config.json"
SECTIONS = ("processes", "sockets", "logins", "scheduled", "accounts", "ssh_keys", "tmp")

# @@EMBED:cmdenv@@

# @@EMBED:redact@@


# ------------------------------------------------------------------ small helpers
def now_iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


def clean(v, n=1024):
    """a value that is safe to send: text without control characters, cut to n; numbers and booleans as they are"""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, bytes) and not isinstance(v, str):                  # Python 3 bytes
        v = v.decode("utf-8", "replace")
    return re.sub(r"[\x00-\x1f\x7f]", " ", v)[:n]


def log(msg):
    sys.stderr.write("%s kavach-responder: %s\n" % (now_iso(), msg))
    sys.stderr.flush()


# ------------------------------------------------------------------ the host: files only
class Host(object):
    """Every path the collectors read goes through here, so tests can point `root` at a synthetic tree. Nothing is ever executed."""

    def __init__(self, root="", clk_tck=None):
        self.root = root.rstrip("/")
        self.clk_tck = clk_tck

    def p(self, path):
        return self.root + path

    def read(self, path, limit=2 * 1024 * 1024):
        with open(self.p(path), "rb") as f:
            return f.read(limit).decode("utf-8", "replace")

    def try_read(self, path, limit=2 * 1024 * 1024):
        try:
            return self.read(path, limit)
        except (IOError, OSError):
            return None

    def listdir(self, path):
        try:
            return sorted(os.listdir(self.p(path)))
        except (IOError, OSError):
            return []

    def hz(self):
        if self.clk_tck:
            return self.clk_tck
        try:
            return os.sysconf("SC_CLK_TCK")
        except (ValueError, OSError, AttributeError):
            return 100


def _passwd(host):
    """/etc/passwd -> {uid: name} and the full rows. (Never /etc/shadow.)"""
    rows = []
    for ln in (host.try_read("/etc/passwd") or "").splitlines():
        f = ln.split(":")
        if len(f) >= 7 and f[2].isdigit() and f[3].isdigit():
            rows.append({"name": f[0], "uid": int(f[2]), "gid": int(f[3]), "home": f[5], "shell": f[6].strip()})
    return rows


def _names(host):
    out = {}
    for r in _passwd(host):
        out.setdefault(r["uid"], r["name"])
    return out


# ------------------------------------------------------------------ collectors: each returns (rows, truncated, note)
def collect_processes(host, cap, deadline):
    names, rows, truncated = _names(host), [], False
    btime = 0
    for ln in (host.try_read("/proc/stat") or "").splitlines():
        if ln.startswith("btime "):
            try:
                btime = int(ln.split()[1])
            except (ValueError, IndexError):
                pass
    hz = float(host.hz())
    for pid in sorted((x for x in host.listdir("/proc") if x.isdigit()), key=int):
        if time.time() > deadline:
            truncated = True
            break
        if len(rows) >= cap:
            truncated = True
            break
        stat = host.try_read("/proc/%s/stat" % pid)
        if not stat or ")" not in stat or "(" not in stat:
            continue                                             # the process ended while we looked
        comm = stat[stat.index("(") + 1:stat.rindex(")")]
        f = stat[stat.rindex(")") + 2:].split()
        try:
            ppid, started = int(f[1]), int(f[19])
        except (ValueError, IndexError):
            continue
        uid = None
        for ln in (host.try_read("/proc/%s/status" % pid) or "").splitlines():
            if ln.startswith("Uid:"):
                try:
                    uid = int(ln.split()[1])
                except (ValueError, IndexError):
                    pass
        cmd = (host.try_read("/proc/%s/cmdline" % pid, 65536) or "").replace("\x00", " ").strip()
        try:
            exe = os.readlink(host.p("/proc/%s/exe" % pid))
        except (IOError, OSError):
            exe = ""
        rows.append({"pid": int(pid), "ppid": ppid, "uid": uid, "user": names.get(uid, "") if uid is not None else "", "name": comm, "exe": exe, "cmdline": redact_cmdline(cmd)[:1024],
                     "state": f[0], "started": now_iso(btime + started / hz) if btime else ""})
    return rows, truncated, "" if rows else "no processes could be read (is /proc available?)"


_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _addr(hexaddr, v6):
    """/proc/net addresses are 32-bit words in the machine's byte order"""
    raw = binascii.unhexlify(hexaddr)
    words = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    if sys.byteorder == "little":
        words = [w[::-1] for w in words]
    packed = b"".join(words)
    return socket.inet_ntop(socket.AF_INET6 if v6 else socket.AF_INET, packed)


def collect_sockets(host, cap, deadline):
    names, inode_owner = _names(host), {}
    for pid in sorted((x for x in host.listdir("/proc") if x.isdigit()), key=int):           # numeric order: when two processes share a socket the LOWEST pid (normally the parent) is reported
        if time.time() > deadline:
            break
        fddir = "/proc/%s/fd" % pid
        for fd in host.listdir(fddir):
            try:
                link = os.readlink(host.p("%s/%s" % (fddir, fd)))
            except (IOError, OSError):
                continue
            if link.startswith("socket:["):
                inode_owner.setdefault(link[8:-1], pid)
    rows, truncated, timewait = [], False, 0
    for proto, v6 in (("tcp", False), ("tcp6", True), ("udp", False), ("udp6", True)):
        text = host.try_read("/proc/net/" + proto)
        for ln in (text or "").splitlines()[1:]:
            f = ln.split()
            if len(f) < 10 or ":" not in f[1] or ":" not in f[2]:
                continue
            try:
                lh, lp = f[1].split(":")
                rh, rp = f[2].split(":")
                lip, rip = _addr(lh, v6), _addr(rh, v6)
                lport, rport, uid = int(lp, 16), int(rp, 16), int(f[7])
            except (ValueError, binascii.Error, socket.error):
                continue
            state = _TCP_STATES.get(f[3].upper(), f[3]) if proto.startswith("tcp") else ("ESTABLISHED" if f[3] == "01" else "UNCONN")
            if state == "TIME_WAIT":
                timewait += 1
                continue
            if len(rows) >= cap or time.time() > deadline:
                truncated = True
                break
            pid = inode_owner.get(f[9])
            pname = ""
            if pid:
                pname = (host.try_read("/proc/%s/comm" % pid) or "").strip()
            listening = state in ("LISTEN", "UNCONN")
            rows.append({"proto": proto, "state": state, "local_ip": lip, "local_port": lport, "remote_ip": "" if listening else rip, "remote_port": 0 if listening else rport, "uid": uid,
                         "user": names.get(uid, ""), "pid": int(pid) if pid else None, "process": pname})
    return rows, truncated, ("%d TIME_WAIT sockets were not listed" % timewait) if timewait else ""


_UTMP = struct.Struct("<h2xi32s4s32s256shhiii16s20s")               # glibc struct utmp on Linux, 384 bytes
assert _UTMP.size == 384


def _utmp_rows(data, source, want_types, cap):
    rows = []
    for off in range(0, len(data) - _UTMP.size + 1, _UTMP.size):
        t, pid, line, _id, user, hostname, _e1, _e2, _sess, sec, _usec, addr, _unused = _UTMP.unpack_from(data, off)
        if t not in want_types:
            continue
        txt = lambda b: b.split(b"\x00", 1)[0].decode("utf-8", "replace")               # noqa: E731
        ip = ""
        if addr[4:] == b"\x00" * 12 and addr[:4] != b"\x00" * 4:
            ip = socket.inet_ntop(socket.AF_INET, addr[:4])
        elif addr != b"\x00" * 16:
            ip = socket.inet_ntop(socket.AF_INET6, addr)
        rows.append({"source": source, "user": txt(user), "tty": txt(line), "host": txt(hostname), "remote_ip": ip, "pid": pid, "time": now_iso(sec) if sec > 0 else ""})
    return rows


def collect_logins(host, cap, deadline):
    rows, note = [], ""
    for path, source, take_last in (("/var/run/utmp", "utmp", False), ("/run/utmp", "utmp", False), ("/var/log/wtmp", "wtmp", True)):
        if source == "utmp" and any(r["source"] == "utmp" for r in rows):
            continue
        try:
            with open(host.p(path), "rb") as f:
                data = f.read(8 * 1024 * 1024)
        except (IOError, OSError):
            continue
        got = _utmp_rows(data, source, (7,), cap)
        rows += got[-50:][::-1] if take_last else got
    if not rows:
        note = "no login records could be read"
    return rows[:cap], len(rows) > cap, note


_NOLOGIN = ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/halt", "/sbin/shutdown")
_PRIV_GROUPS = ("sudo", "wheel", "admin", "root", "docker", "adm")


def collect_accounts(host, cap, deadline):
    groups = {}
    for ln in (host.try_read("/etc/group") or "").splitlines():
        f = ln.split(":")
        if len(f) >= 4 and f[0] in _PRIV_GROUPS and f[2].isdigit():
            groups[f[0]] = (int(f[2]), [m for m in f[3].split(",") if m])
    rows = []
    for r in _passwd(host)[:cap]:
        mine = [g for g, (gid, members) in sorted(groups.items()) if r["name"] in members or r["gid"] == gid]
        rows.append({"name": r["name"], "uid": r["uid"], "gid": r["gid"], "home": r["home"], "shell": r["shell"], "login_shell": r["shell"] not in _NOLOGIN and bool(r["shell"]), "uid_zero": r["uid"] == 0,
                     "privileged_groups": ",".join(mine)})
    return rows, len(_passwd(host)) > cap, "password hashes are never read"


_KEY_TYPES = ("ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
_TOKEN = re.compile(r'(?:[^\s"]|"(?:\\.|[^"\\])*")+')


def parse_authorized_key(line):
    """one authorized_keys line -> {key_type, fingerprint, comment, options} or None. The key itself is NOT returned: only its SHA256 fingerprint (what ssh-keygen -l prints)."""
    toks = _TOKEN.findall(line.strip())
    for i, t in enumerate(toks):
        if t in _KEY_TYPES and i + 1 < len(toks):
            try:
                blob = base64.b64decode(toks[i + 1].encode("ascii"))
            except (TypeError, ValueError, binascii.Error):
                return None
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
            opts = " ".join(toks[:i])
            return {"key_type": t, "fingerprint": fp, "comment": " ".join(toks[i + 2:])[:100], "options": opts}
    return None


def collect_ssh_keys(host, cap, deadline):
    rows, truncated = [], False
    seen = set()
    homes = [r["home"] for r in _passwd(host) if r["home"].startswith("/")] + ["/root"]
    for home in homes:
        for fn in ("authorized_keys", "authorized_keys2"):
            path = "%s/.ssh/%s" % (home.rstrip("/"), fn)
            if path in seen:
                continue
            seen.add(path)
            text = host.try_read(path, 256 * 1024)
            if text is None:
                continue
            try:
                st = os.stat(host.p(path))
                owner, mode, mtime = st.st_uid, "%o" % (st.st_mode & 0o7777), now_iso(st.st_mtime)
            except OSError:
                owner, mode, mtime = None, "", ""
            for n, ln in enumerate(text.splitlines(), 1):
                if not ln.strip() or ln.lstrip().startswith("#"):
                    continue
                if len(rows) >= cap:
                    truncated = True
                    break
                k = parse_authorized_key(ln)
                opts = redact_cmdline(k["options"])[:200] if k else ""
                rows.append({"path": path, "line": n, "owner_uid": owner, "file_mode": mode, "file_mtime": mtime, "key_type": k["key_type"] if k else "unparsed", "fingerprint": k["fingerprint"] if k else "",
                             "comment": k["comment"] if k else "", "options": opts, "has_forced_command": "command=" in (k["options"] if k else "")})
    return rows, truncated, "keys are never sent: only their SHA256 fingerprints"


def collect_scheduled(host, cap, deadline):
    rows, truncated = [], False
    files = [("/etc/crontab", None)] + [("/etc/cron.d/" + n, None) for n in host.listdir("/etc/cron.d")]
    for d in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        files += [("%s/%s" % (d, n), n) for n in host.listdir(d) if not n.startswith(".")]
    for path, owner in files:
        text = host.try_read(path, 256 * 1024)
        if text is None:
            continue
        for ln in text.splitlines():
            s = ln.strip()
            if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
                continue
            f = s.split(None, 6 if owner is None else 5)
            if s.startswith("@"):
                sched, rest = f[0], f[1:]
            else:
                sched, rest = " ".join(f[:5]), f[5:]
            user = owner or ""
            if owner is None and rest:
                user, rest = rest[0], rest[1:]
            if len(rows) >= cap:
                truncated = True
                break
            rows.append({"source": path, "kind": "cron", "user": user, "schedule": sched, "command": redact_cmdline(" ".join(rest))[:512]})
    for n in host.listdir("/etc/systemd/system"):
        if n.endswith(".timer"):
            try:
                st = os.stat(host.p("/etc/systemd/system/" + n))
                rows.append({"source": "/etc/systemd/system/" + n, "kind": "systemd-timer-unit", "user": "", "schedule": "", "command": "", "mtime": now_iso(st.st_mtime), "size": st.st_size})
            except OSError:
                pass
    for n in host.listdir("/var/spool/cron/atjobs"):
        if not n.startswith("."):
            rows.append({"source": "/var/spool/cron/atjobs/" + n, "kind": "at", "user": "", "schedule": "", "command": ""})
    return rows[:cap], truncated or len(rows) > cap, "job commands are shown with secrets redacted; unit files and at jobs are listed by name only"


def collect_tmp(host, cap, deadline):
    rows, truncated = [], False
    for d in ("/tmp", "/var/tmp", "/dev/shm"):
        names = host.listdir(d)
        for n in names[:cap // 3 + 1]:
            try:
                st = os.lstat(host.p("%s/%s" % (d, n)))
            except OSError:
                continue
            m = st.st_mode
            kind = "dir" if (m & 0o170000) == 0o040000 else "symlink" if (m & 0o170000) == 0o120000 else "file" if (m & 0o170000) == 0o100000 else "other"
            rows.append({"dir": d, "name": n, "type": kind, "size": st.st_size, "mode": "%o" % (m & 0o7777), "uid": st.st_uid, "mtime": now_iso(st.st_mtime), "executable": bool(m & 0o111) and kind == "file",
                         "hidden": n.startswith(".")})
        if len(names) > cap // 3 + 1:
            truncated = True
    return rows, truncated, "names, sizes and times only: no file contents"


COLLECTORS = {"processes": collect_processes, "sockets": collect_sockets, "logins": collect_logins, "scheduled": collect_scheduled, "accounts": collect_accounts, "ssh_keys": collect_ssh_keys, "tmp": collect_tmp}
assert tuple(sorted(COLLECTORS)) == tuple(sorted(SECTIONS)) and tuple(sorted(SECTIONS)) == tuple(sorted(TRIAGE_SECTIONS)), "the collectors must match the command format's section list"


# ------------------------------------------------------------------ chunking
def chunk_rows(rows, max_chars=5500, max_rows=100):
    """rows -> lists that each serialise below max_chars (the server stores an event's data in 8000 characters): never a row cut in half"""
    out, cur, size = [], [], 0
    for r in rows:
        n = len(json.dumps(r))
        if cur and (size + n > max_chars or len(cur) >= max_rows):
            out.append(cur)
            cur, size = [], 0
        cur.append(r)
        size += n + 2
    if cur or not out:
        out.append(cur)
    return out


# ------------------------------------------------------------------ files
def write_private(path, text):
    """atomic, mode 0600"""
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, 0o700)
    tmp = path + ".tmp%d" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)


class SeenStore(object):
    """Commands already obeyed, remembered on DISK before anything runs, so a restart cannot make a replay work. Fails closed: if it cannot be written, nothing runs."""

    def __init__(self, path, now=time.time):
        self.path, self.now, self.seen = path, now, {}
        try:
            with open(path) as f:
                d = json.load(f)
            self.seen = {k: int(v) for k, v in d.items() if isinstance(k, str)}
        except (IOError, OSError, ValueError, AttributeError):
            self.seen = {}

    def claim(self, cmd_id, not_after):
        if cmd_id in self.seen:
            return False
        keep = int(self.now()) - 3600
        self.seen = {k: v for k, v in self.seen.items() if v + E_SKEW() >= keep}
        self.seen[cmd_id] = int(not_after)
        write_private(self.path, json.dumps(self.seen))              # raises if it cannot be stored: the caller refuses to run
        return True


def E_SKEW():
    return CLOCK_SKEW_S + MAX_LIFETIME_S


# ------------------------------------------------------------------ configuration
class ConfigError(Exception):
    pass


def load_config(path):
    try:
        with open(path) as f:
            raw = json.load(f)
    except (IOError, OSError) as e:
        raise ConfigError("cannot read %s: %s" % (path, e))
    except ValueError as e:
        raise ConfigError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(raw, dict):
        raise ConfigError("the configuration must be a JSON object")
    known = {"server", "ca_file", "state_dir", "pinned_keys", "enabled_actions", "allowed_sections", "poll_interval_s", "max_rows_per_section", "allow_insecure_http", "hostname"}
    extra = set(raw) - known
    if extra:
        raise ConfigError("unknown setting(s): %s" % ", ".join(sorted(extra)))
    cfg = {"server": "", "ca_file": "", "state_dir": "/var/lib/kavach-responder", "pinned_keys": [], "enabled_actions": [], "allowed_sections": list(SECTIONS), "poll_interval_s": 15,
           "max_rows_per_section": 2000, "allow_insecure_http": False, "hostname": ""}
    cfg.update(raw)
    if not isinstance(cfg["server"], str) or not cfg["server"]:
        raise ConfigError("server is required (the ingest address, https://...)")
    if not cfg["server"].startswith("https://") and not (cfg["allow_insecure_http"] is True and cfg["server"].startswith("http://")):
        raise ConfigError("server must be https:// (allow_insecure_http exists for tests only)")
    keys = {}
    if not isinstance(cfg["pinned_keys"], list):
        raise ConfigError("pinned_keys must be a list")
    for k in cfg["pinned_keys"]:
        try:
            pub = base64.b64decode(k["public_b64"].encode("ascii"))
            if len(pub) != 32 or key_id_of(pub) != k["key_id"]:
                raise ValueError("key id does not match the key")
        except Exception as e:
            raise ConfigError("a pinned key is not valid (%s): give key_id and public_b64 exactly as the signer printed them" % e)
        keys[k["key_id"]] = pub
    cfg["_keys"] = keys
    if not isinstance(cfg["enabled_actions"], list) or any(a not in ACTIONS for a in cfg["enabled_actions"]):
        raise ConfigError("enabled_actions may only name: %s" % ", ".join(sorted(ACTIONS)))
    if not isinstance(cfg["allowed_sections"], list) or any(s not in SECTIONS for s in cfg["allowed_sections"]):
        raise ConfigError("allowed_sections may only name: %s" % ", ".join(SECTIONS))
    if not isinstance(cfg["poll_interval_s"], int) or not 5 <= cfg["poll_interval_s"] <= 300:
        raise ConfigError("poll_interval_s must be 5..300")
    if not isinstance(cfg["max_rows_per_section"], int) or not 10 <= cfg["max_rows_per_section"] <= 10000:
        raise ConfigError("max_rows_per_section must be 10..10000")
    return cfg


# ------------------------------------------------------------------ transport
class Transport(object):
    """HTTPS to ingest, authenticated with this responder's own credential. The server certificate must verify against ca_file."""

    def __init__(self, cfg, identity):
        self.base = cfg["server"].rstrip("/")
        self.auth = "Bearer %s.%s" % (identity["agent_id"], identity["api_key"]) if identity else ""
        handlers = []
        if self.base.startswith("https://"):
            ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
            ctx.verify_mode = ssl.CERT_REQUIRED
            handlers.append(HTTPSHandler(context=ctx))
        self.opener = build_opener(*handlers)

    def call(self, method, path, body=None, auth=True):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(self.base + path, data=data)
        req.get_method = lambda: method
        req.add_header("Content-Type", "application/json")
        if auth and self.auth:
            req.add_header("Authorization", self.auth)
        try:
            r = self.opener.open(req, timeout=30)
            raw, code = r.read(), r.getcode()
        except HTTPError as e:
            raw, code = e.read(), e.code
        try:
            return code, json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            return code, {}

    def get(self, path):
        return self.call("GET", path)

    def post(self, path, body, auth=True):
        return self.call("POST", path, body, auth)


# ------------------------------------------------------------------ the responder
class Responder(object):
    def __init__(self, cfg, identity, transport, host=None, now=time.time, platform_ok=None, seen=None):
        self.cfg, self.identity, self.tr, self.now = cfg, identity, transport, now
        self.host = host or Host()
        self.platform_ok = (sys.platform.startswith("linux")) if platform_ok is None else platform_ok
        self.seen = seen or SeenStore(os.path.join(cfg["state_dir"], "seen.json"), now)
        self.hostname = cfg.get("hostname") or socket.gethostname()
        self.stats = {"polls": 0, "commands": 0, "completed": 0, "rejected": 0, "failed": 0}

    # ---- reporting
    def report(self, cmd_id, status, reason="", detail=""):
        if not isinstance(cmd_id, str) or not re.match(r"^[0-9a-f]{32}$", cmd_id):
            return None
        body = {"cmd_id": cmd_id, "status": status, "detail": detail[:480]}
        if status == "rejected":
            body["reason"] = reason
        for attempt in range(3):
            try:
                code, _ = self.tr.post("/v1/responder/results", body)
                if code == 200:
                    return True
                if code in (400, 404, 409):
                    return False                                           # the server will not take it: retrying changes nothing
            except Exception as e:
                log("could not report %s: %s" % (cmd_id[:8], e))
            time.sleep(min(2 ** attempt, 4) if self.now is time.time else 0)
        return False

    def send_events(self, env, section, rows, truncated, note, total):
        parts = chunk_rows(rows)
        for i, part in enumerate(parts, 1):
            payload = {"cmd_id": env["cmd_id"], "action_id": env["action_id"], "action": env["action"], "section": section, "chunk": i, "chunks": len(parts), "rows": part, "total_rows": total}
            if truncated:
                payload["truncated"] = True
            if note and i == 1:
                payload["note"] = note[:300]
            ev = {"schema_version": "1.0", "event_id": "resp-%s-%s-%d" % (env["cmd_id"], section, i), "family": "response.result", "timestamp": now_iso(self.now()),
                  "agent": {"id": self.identity["agent_id"], "version": VERSION, "runtime": "python%d.%d" % sys.version_info[:2], "type": "responder"},
                  "asset": {"id": env["asset_id"], "hostname": self.hostname, "kind": "host"},
                  "provenance": {"collector": "kavach-responder", "source": "command " + env["cmd_id"], "sequence": i}, "payload": payload}
            last = None
            for attempt in range(3):
                try:
                    code, body = self.tr.post("/v1/events", {"events": [ev]})
                except Exception as e:
                    code, body = 0, {"error": str(e)}
                if code in (200, 202) and not body.get("rejected"):
                    break
                last = (code, body)
                if code == 400 or body.get("rejected"):
                    break
                time.sleep(min(2 ** attempt, 4) if self.now is time.time else 0)
            else:
                raise IOError("the server did not take the results (%s)" % (last,))
            if last and (last[1].get("rejected")):
                raise IOError("the server refused the results: %s" % json.dumps(last[1].get("rejected"))[:200])

    # ---- one command
    def handle(self, wire):
        self.stats["commands"] += 1
        cmd_id = wire.get("envelope", {}).get("cmd_id") if isinstance(wire, dict) and isinstance(wire.get("envelope"), dict) else None
        try:
            v = verify_command(wire, self.cfg["_keys"], self.identity["agent_id"], int(self.now()), tuple(self.cfg["enabled_actions"]), self.seen)
        except (IOError, OSError) as e:
            self.stats["rejected"] += 1
            log("refused: the replay record cannot be written (%s)" % e)
            self.report(cmd_id, "rejected", "error", "the replay record could not be written, so nothing was run")
            return "rejected:error"
        if not v.ok:
            self.stats["rejected"] += 1
            log("refused command %s: %s" % (str(cmd_id)[:8], v.reason))
            self.report(cmd_id, "rejected", v.reason, "")
            return "rejected:" + v.reason
        env = v.envelope
        if not self.platform_ok:
            self.stats["rejected"] += 1
            self.report(env["cmd_id"], "rejected", "unsupported", "this responder collects from Linux hosts only")
            return "rejected:unsupported"
        sections = env["params"]["sections"]
        if any(s not in self.cfg["allowed_sections"] for s in sections):
            self.stats["rejected"] += 1
            self.report(env["cmd_id"], "rejected", "bad_params", "a requested section is not allowed on this host")
            return "rejected:bad_params"
        cap, started, total_rows, notes = self.cfg["max_rows_per_section"], self.now(), 0, []
        try:
            for s in sections:
                rows, truncated, note = COLLECTORS[s](self.host, cap, time.time() + 25)
                total_rows += len(rows)
                self.send_events(env, s, [dict((k, clean(val)) for k, val in r.items()) for r in rows], truncated, note, len(rows))
                if truncated:
                    notes.append("%s truncated at %d rows" % (s, cap))
        except Exception as e:
            self.stats["failed"] += 1
            log("command %s failed: %s" % (env["cmd_id"][:8], e))
            self.report(env["cmd_id"], "failed", "", ("%s: %s" % (type(e).__name__, e))[:300])
            return "failed"
        self.stats["completed"] += 1
        self.report(env["cmd_id"], "completed", "", ("%d section(s), %d row(s)%s" % (len(sections), total_rows, "; " + "; ".join(notes) if notes else ""))[:300])
        return "completed"

    def poll_once(self):
        self.stats["polls"] += 1
        code, body = self.tr.get("/v1/responder/commands")
        if code == 429:
            return "slow_down"
        if code != 200:
            raise IOError("the server answered %s" % code)
        results = [self.handle(w) for w in (body.get("commands") or [])[:1]]
        return results[0] if results else "idle"

    def run(self, stop):
        backoff = 0
        while not stop["now"]:
            try:
                r = self.poll_once()
                backoff = 0
                wait = self.cfg["poll_interval_s"] * (4 if r == "slow_down" else 1)
            except Exception as e:
                backoff = min(max(backoff * 2, 5), 120)
                log("poll failed: %s (retry in %ds)" % (e, backoff))
                wait = backoff
            for _ in range(int(wait * 2)):
                if stop["now"]:
                    break
                time.sleep(0.5)


# ------------------------------------------------------------------ command line
def load_identity(cfg):
    try:
        with open(os.path.join(cfg["state_dir"], "identity.json")) as f:
            d = json.load(f)
        if d.get("agent_id") and d.get("api_key"):
            return d
    except (IOError, OSError, ValueError):
        pass
    return None


def enroll(cfg, token, force=False):
    if load_identity(cfg) and not force:
        raise ConfigError("this host already has a responder identity (use --force to replace it; the old one stays valid until revoked)")
    tr = Transport(cfg, None)
    code, body = tr.post("/v1/enroll", {"token": token, "hostname": cfg.get("hostname") or socket.gethostname(), "agent_version": VERSION, "runtime": "python%d.%d" % sys.version_info[:2]}, auth=False)
    if code != 200 or "api_key" not in body:
        raise ConfigError("enrolment was refused (HTTP %s): the token may be used, expired or for another host" % code)
    write_private(os.path.join(cfg["state_dir"], "identity.json"), json.dumps({"agent_id": body["agent_id"], "api_key": body["api_key"]}))
    return body["agent_id"]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="kavach_responder", description="KAVACH host responder: read-only triage on a signed, approved command")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--enroll", metavar="TOKEN", help="enrol this host's responder with the single-use token from the console, then exit")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--once", action="store_true", help="poll once and exit")
    ap.add_argument("--status", action="store_true", help="print what is configured (no secrets) and exit")
    ap.add_argument("--check-command", metavar="FILE", help="offline: say whether this command file would be obeyed here, run nothing")
    ap.add_argument("--collect", metavar="SECTIONS", help="offline: collect these sections (comma separated) on THIS host and print row counts; sends nothing")
    ap.add_argument("--version", action="store_true")
    a = ap.parse_args(argv)
    if a.version:
        print("kavach-responder " + VERSION)
        return 0
    try:
        cfg = load_config(a.config)
        if a.status:
            ident = load_identity(cfg)
            print(json.dumps({"version": VERSION, "server": cfg["server"], "enrolled_as": ident["agent_id"] if ident else None, "enabled_actions": cfg["enabled_actions"], "allowed_sections": cfg["allowed_sections"],
                              "pinned_key_ids": sorted(cfg["_keys"]), "poll_interval_s": cfg["poll_interval_s"], "platform_supported": sys.platform.startswith("linux")}, indent=2))
            return 0
        if a.enroll:
            print("enrolled as " + enroll(cfg, a.enroll, a.force))
            return 0
        if a.check_command:
            ident = load_identity(cfg) or {"agent_id": "(not enrolled)"}
            with open(a.check_command) as f:
                wire = json.load(f)
            v = verify_command(wire, cfg["_keys"], ident["agent_id"], int(time.time()), tuple(cfg["enabled_actions"]), None)
            print(json.dumps({"would_obey": v.ok, "reason": v.reason, "sections": v.envelope["params"]["sections"] if v.ok else None}))
            return 0 if v.ok else 2
        if a.collect:
            names = [x for x in a.collect.split(",") if x]
            if any(x not in SECTIONS for x in names):
                raise ConfigError("sections: " + ", ".join(SECTIONS))
            for s in names:
                rows, trunc, note = COLLECTORS[s](Host(), cfg["max_rows_per_section"], time.time() + 25)
                print("%-10s %5d rows%s%s" % (s, len(rows), " (truncated)" if trunc else "", "  " + note if note else ""))
            return 0
        ident = load_identity(cfg)
        if not ident:
            raise ConfigError("this host's responder is not enrolled: run with --enroll TOKEN (the single-use token comes from the console)")
        if not cfg["enabled_actions"]:
            log("no action is enabled in the configuration: every command will be refused (enabled_actions is empty by default)")
        try:
            os.nice(10)
        except (OSError, AttributeError):
            pass
        r = Responder(cfg, ident, Transport(cfg, ident))
        if a.once:
            print(r.poll_once())
            return 0
        stop = {"now": False}
        for sg in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sg, lambda *x: stop.update(now=True))
        log("started: %s, polling %s every %ds, actions enabled: %s" % (ident["agent_id"], cfg["server"], cfg["poll_interval_s"], ",".join(cfg["enabled_actions"]) or "none"))
        r.run(stop)
        return 0
    except ConfigError as e:
        sys.stderr.write("kavach-responder: %s\n" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
