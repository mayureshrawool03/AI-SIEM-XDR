#!/usr/bin/env python3
"""Enrolls many devices without creating tokens by hand. Standard library only (Python 3.8+).

It signs in to the console as an administrator, creates ONE enrollment token limited to the number of devices and a short time, uses it, and cancels it again.

  Roll out over SSH (Linux and macOS):
      python3 scripts/rollout.py --console https://siem.example.com --user admin ssh --hosts hosts.txt --kit dist/siem-enroll-kit.tar.gz
      add --check to only test the hosts (no sign-in, no token, nothing installed)

  A token for a tool that does the rollout itself (Ansible, Jamf, Intune): only the token is written to standard output
      export KAVACH_ENROLL_TOKEN="$(python3 scripts/rollout.py --console https://siem.example.com --user admin token --devices 25 --hours 8 --label 'finance laptops')"

  See and cancel tokens:
      python3 scripts/rollout.py --console ... --user admin list
      python3 scripts/rollout.py --console ... --user admin revoke t-1a2b3c4d

The password is asked for with the input hidden, or read from KAVACH_PASSWORD (use a secret store, not a file in the repository). It is never written anywhere.
"""
import argparse
import concurrent.futures
import getpass
import http.cookiejar
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

MAX_DEVICES = 100
MAX_HOURS = 168
# user@host, host, IPv4, or a bracket-free IPv6 address. It can never start with "-" (ssh would read it as an option) and holds no space or shell character.
HOST = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9_.:\-]{0,252}$")
REMOTE_DIR = re.compile(r"^/[A-Za-z0-9_./+@=,%:~\-]{1,250}$")          # what mktemp can return (macOS puts + and _ in TMPDIR); it is quoted wherever it is used


class Problem(Exception):
    pass


def say(*parts):
    print(*parts, file=sys.stderr, flush=True)


# ------------------------------------------------------------------ the console API
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # never send the password or the session anywhere else
        return None


class Console:
    def __init__(self, url, cafile=None, opener=None):
        url = url.rstrip("/")
        local = re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$", url)
        if not (url.startswith("https://") or local):
            raise Problem("--console must be an https:// address (plain http is accepted only for localhost)")
        self.url = url
        handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), _NoRedirect()]
        if url.startswith("https://"):
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cafile)))       # certificate and host name are always checked
        self.opener = opener or urllib.request.build_opener(*handlers)

    def call(self, path, body=None, method=None):
        req = urllib.request.Request(self.url + "/api" + path, data=None if body is None else json.dumps(body).encode(),
                                     method=method or ("GET" if body is None else "POST"), headers={"Content-Type": "application/json", "X-Requested-With": "siem-ui"})
        try:
            with self.opener.open(req, timeout=30) as r:
                return json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode()).get("error") or e.reason
            except Exception:
                msg = e.reason
            raise Problem("the console answered %s: %s" % (e.code, msg))
        except (urllib.error.URLError, OSError) as e:
            raise Problem("cannot reach the console at %s: %s" % (self.url, getattr(e, "reason", e)))

    def sign_in(self, user, password):
        me = self.call("/auth/login", {"username": user, "password": password})
        if me.get("must_change_password"):
            raise Problem("this account must set a new password first: sign in to the console in a browser")
        if "admin" not in (me.get("permissions") or []):
            raise Problem("this account is not an administrator, so it cannot create enrollment tokens")

    def sign_out(self):
        try:
            self.call("/auth/logout", {})
        except Problem:
            pass

    def create_token(self, devices, hours, label):
        if not 1 <= devices <= MAX_DEVICES:
            raise Problem("a token can register 1 to %d devices; split a larger rollout into batches" % MAX_DEVICES)
        if not 1 <= hours <= MAX_HOURS:
            raise Problem("a token can be valid for 1 to %d hours" % MAX_HOURS)
        r = self.call("/admin/tokens", {"kind": "agent", "label": label, "max_uses": devices, "ttl_hours": hours})
        if not r.get("token"):
            raise Problem("the console did not return a token")
        if r.get("max_uses") not in (None, devices):
            raise Problem("the server made a token for %s devices instead of %d: update the API and ingest images" % (r.get("max_uses"), devices))
        return r

    def tokens(self):
        return self.call("/admin/tokens")["tokens"]

    def revoke(self, token_id):
        return self.call("/admin/tokens/%s/revoke" % token_id, {})


# ------------------------------------------------------------------ SSH
def read_hosts(path):
    hosts = []
    try:
        with open(path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                h = line.split("#", 1)[0].strip()
                if not h:
                    continue
                if not HOST.match(h):
                    raise Problem("%s line %d is not a host name or user@host: %r" % (path, n, h[:80]))
                if h not in hosts:
                    hosts.append(h)
    except OSError as e:
        raise Problem("cannot read the host list: %s" % e)
    if not hosts:
        raise Problem("the host list is empty")
    return hosts


class Ssh:
    def __init__(self, user="", use_sudo=True, run=subprocess.run):
        self.user, self.use_sudo, self._run = user, use_sudo, run

    def run(self, host, command, data=None, timeout=300):
        """-> (exit code, output). `data` goes to the remote command's standard input: it never appears in a command line on either machine."""
        target = host if "@" in host or not self.user else "%s@%s" % (self.user, host)
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", target, command]
        try:
            p = self._run(argv, input=data if data is not None else b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "timed out after %d s" % timeout
        except OSError as e:
            return 127, "could not start ssh: %s" % e
        return p.returncode, p.stdout.decode("utf-8", "replace").strip()

    def upload(self, host, kit):
        """unpacks the kit into a new private folder on the host -> the folder"""
        # if unpacking fails, the folder just made by mktemp is removed on the spot: nothing is left behind
        code, out = self.run(host, 'd=$(mktemp -d) && { tar xzf - -C "$d" || { rm -rf -- "$d"; false; }; } && printf "%s\\n" "$d"', data=kit)
        folder = out.splitlines()[-1].strip() if out else ""
        if code != 0 or not REMOTE_DIR.match(folder):
            raise Problem("could not copy the kit: %s" % last_lines(out))
        return folder

    def remove(self, host, folder):
        self.run(host, "rm -rf -- %s" % shlex.quote(folder), timeout=60)

    def check(self, host, folder):
        return self.run(host, "sh %s --check" % shlex.quote(folder + "/siem-enroll-kit/enroll.sh"), timeout=120)

    def enroll(self, host, folder, token):
        # the token is read from standard input INSIDE the root shell, so it is not an argument of ssh, sudo or sh, which every local user could see in the process list
        inner = 'IFS= read -r SIEM_ENROLL_TOKEN && export SIEM_ENROLL_TOKEN && exec sh "$0"'
        command = "%ssh -c %s %s" % ("sudo -n " if self.use_sudo else "", shlex.quote(inner), shlex.quote(folder + "/siem-enroll-kit/enroll.sh"))
        return self.run(host, command, data=(token + "\n").encode(), timeout=600)

    def can_install(self, host):
        return self.run(host, "sudo -n true" if self.use_sudo else '[ "$(id -u)" = 0 ]', timeout=60)[0] == 0


def last_lines(text, n=4):
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    return " | ".join(lines[-n:])[:400] or "no output"


def redact(text, token):
    return text.replace(token, "[token]") if token else text


def preflight(ssh, host, kit):
    """-> (state, detail, folder). state: ready | enrolled | failed. Changes nothing on the host beyond the temporary folder."""
    try:
        folder = ssh.upload(host, kit)
    except Problem as e:
        return "failed", str(e), ""
    code, out = ssh.check(host, folder)
    if code == 3:
        return "enrolled", "an agent is already installed: left as it is", folder
    if code != 0:
        return "failed", "check failed: " + last_lines(out), folder
    if not ssh.can_install(host):
        return "failed", "cannot become root without a password (sudo -n); use --no-sudo with a root login, or allow passwordless sudo for this user", folder
    return "ready", "checks passed", folder


def roll_out(console_factory, ssh, hosts, kit, hours, label, check_only=False, assume_yes=False, parallel=4, keep_token=False, ask=input):
    results, folders = {}, {}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(parallel, 10)))
    try:
        say("Checking %d host(s). Nothing is installed in this step." % len(hosts))
        for host, (state, detail, folder) in zip(hosts, pool.map(lambda h: preflight(ssh, h, kit), hosts)):
            folders[host] = folder
            results[host] = (state, detail)
            say("  %-9s %s: %s" % (state.upper(), host, detail))
        ready = [h for h in hosts if results[h][0] == "ready"]
        if check_only or not ready:
            return results
        if len(ready) > MAX_DEVICES:
            raise Problem("%d hosts are ready, more than one token can register (%d). Split the host list." % (len(ready), MAX_DEVICES))
        say("\nPlan: create one token for %d device(s), valid %d hour(s); install the agent on: %s" % (len(ready), hours, ", ".join(ready)))
        if not assume_yes and ask("Type yes to continue: ").strip().lower() != "yes":
            say("Stopped. No token was created and nothing was installed.")
            return results
        console = console_factory()                       # signed in only now: nothing needed the password until this point
        made = None
        try:
            made = console.create_token(len(ready), hours, label)
            token = made["token"]
            say("Token %s created. Installing..." % made.get("id", ""))

            def one(host):
                code, out = ssh.enroll(host, folders[host], token)
                if code == 0:
                    return "installed", "agent installed and running"
                if code == 3:
                    return "enrolled", "an agent is already installed: left as it is"
                if code == 4:
                    return "warning", "installed, but the service is not running: " + redact(last_lines(out), token)
                return "failed", "exit %d: %s" % (code, redact(last_lines(out), token))
            for host, outcome in zip(ready, pool.map(one, ready)):
                results[host] = outcome
                say("  %-9s %s: %s" % (outcome[0].upper(), host, outcome[1]))
        finally:
            # cancelled however the run ends, also after an error or Ctrl+C: an unused use must not stay open
            if made and made.get("id") and not keep_token:
                try:
                    console.revoke(made["id"])
                    say("Token %s cancelled." % made["id"])
                except Problem as e:
                    say("WARNING: the token could NOT be cancelled (%s). Cancel it in the console: Administration > Agents & enrollment." % e)
            elif made and keep_token:
                say("Token %s kept (--keep-token). It stays valid until used up or expired." % made.get("id", ""))
            console.sign_out()
        return results
    finally:
        list(pool.map(lambda h: ssh.remove(h, folders[h]) if folders.get(h) else None, hosts))
        pool.shutdown()


# ------------------------------------------------------------------ command line
def parser():
    ap = argparse.ArgumentParser(description="Enroll many devices without creating tokens by hand.", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--console", help="console address, for example https://siem.example.com")
    ap.add_argument("--user", help="an administrator account")
    ap.add_argument("--cacert", help="CA file, only if the console certificate is not publicly trusted")
    sub = ap.add_subparsers(dest="command", required=True)
    t = sub.add_parser("token", help="create a limited token and print only the token")
    t.add_argument("--devices", type=int, required=True)
    t.add_argument("--hours", type=int, default=8)
    t.add_argument("--label", default="rollout.py")
    sub.add_parser("list", help="list enrollment tokens")
    r = sub.add_parser("revoke", help="cancel a token")
    r.add_argument("token_id")
    s = sub.add_parser("ssh", help="install and enroll over SSH (Linux, macOS)")
    s.add_argument("--hosts", required=True, help="file with one host or user@host per line")
    s.add_argument("--kit", required=True, help="siem-enroll-kit.tar.gz from scripts/make-enroll-kit.sh")
    s.add_argument("--ssh-user", default="", help="login for hosts written without user@")
    s.add_argument("--no-sudo", action="store_true", help="the SSH login is root")
    s.add_argument("--hours", type=int, default=2)
    s.add_argument("--label", default="ssh rollout")
    s.add_argument("--parallel", type=int, default=4, help="hosts at once (1-10)")
    s.add_argument("--check", action="store_true", help="only test the hosts: no sign-in, no token, nothing installed")
    s.add_argument("--yes", action="store_true", help="do not ask before installing")
    s.add_argument("--keep-token", action="store_true", help="do not cancel the token afterwards")
    return ap


def signed_in(a):
    if not a.console or not a.user:
        raise Problem("--console and --user are required")
    console = Console(a.console, a.cacert)
    password = os.environ.get("KAVACH_PASSWORD") or getpass.getpass("Console password for %s: " % a.user)
    console.sign_in(a.user, password)
    return console


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        if a.command == "ssh":
            if not 1 <= a.hours <= MAX_HOURS:
                raise Problem("--hours must be 1 to %d" % MAX_HOURS)
            if not a.check and (not a.console or not a.user):
                raise Problem("--console and --user are required (not needed with --check)")
            hosts = read_hosts(a.hosts)
            with open(a.kit, "rb") as f:
                kit = f.read()
            results = roll_out(lambda: signed_in(a), Ssh(a.ssh_user, not a.no_sudo), hosts, kit, a.hours, a.label, a.check, a.yes, a.parallel, a.keep_token)
            counts = {}
            for state, _ in results.values():
                counts[state] = counts.get(state, 0) + 1
            say("\nSummary: " + ", ".join("%d %s" % (n, s) for s, n in sorted(counts.items())))
            if a.check:
                return 1 if counts.get("failed") else 0
            return 1 if counts.get("failed") or counts.get("warning") or counts.get("ready") else 0
        console = signed_in(a)
        try:
            if a.command == "token":
                made = console.create_token(a.devices, a.hours, a.label)
                say("Token %s: up to %d device(s), valid %d hour(s). Cancel it when the rollout is done: ... revoke %s" % (made.get("id", "?"), a.devices, a.hours, made.get("id", "?")))
                print(made["token"])
            elif a.command == "list":
                for t in console.tokens():
                    print("%s  %-9s used %d of %d  %s" % (t["id"], t["state"], t["uses"], t["max_uses"], t["label"]))
            else:
                if not re.match(r"^t-[0-9a-f]{8}$", a.token_id):
                    raise Problem("a token id looks like t-1a2b3c4d (see: list)")
                say("Cancelled %s after %s use(s). Devices already registered keep working." % (a.token_id, console.revoke(a.token_id).get("uses", "?")))
        finally:
            console.sign_out()
        return 0
    except Problem as e:
        say("ERROR: %s" % e)
        return 2
    except OSError as e:
        say("ERROR: %s" % e)
        return 2
    except KeyboardInterrupt:
        say("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
