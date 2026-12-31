"""Downloading an operator-configured threat-intelligence feed, hardened against SSRF (docs/threat-intel.md).

Unlike the vulnerability feeds (fixed public URLs written in the code), the address here is typed by an administrator, so every request is treated as hostile input:

  * https only, on port 443 or 8443; no user:password@ in the address; no IP literals; no single-label, internal or local names (localhost, *.internal, *.local, *.svc, *.cluster.local, metadata hosts);
  * the host name is resolved ONCE per connection and EVERY address it resolves to must be a public one (not private, loopback, link-local, CGNAT, multicast, reserved, or the cloud metadata
    address 169.254.169.254); the connection is then made to that vetted address, so a DNS answer that changes between the check and the connect (DNS rebinding) cannot redirect it;
  * a redirect is followed at most 3 times, each hop is checked again, and credentials are dropped when a redirect leaves the host;
  * proxies from the environment are ignored (a proxy would be the thing that connects, and the check above could no longer see the real destination);
  * connect and read timeouts, a job deadline, and a hard size limit applied to the DECODED body (a compression bomb is cut off as well);
  * errors and logs name the address without its query string, and never contain a header value.

`allow_private` / `allow_http` exist for the automated tests (a local server on 127.0.0.1); nothing reads them from the environment, so a deployment cannot switch them on.
"""
import hashlib
import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import connection as u3connection

import feedlib
from feedlib import FetchError, safe_text, safe_url

UA = "siemxdr-ti/1"
ALLOWED_PORTS = (None, 443, 8443)
MAX_URL = 2000
MAX_REDIRECTS = 3
BAD_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".home.arpa", ".corp", ".svc", ".cluster.local", ".intranet", ".private", ".test", ".invalid", ".example", ".onion")
BAD_NAMES = ("localhost", "metadata", "metadata.google.internal", "instance-data", "kubernetes", "kubernetes.default")
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,40}$")
ENV_NAME = re.compile(r"^TI_FEED_[A-Z0-9_]{1,40}$")
ALLOWED_AUTH_HEADERS = ("Authorization", "X-API-Key", "Auth-Key", "X-OTX-API-KEY", "API-Key")


def public_ip(text):
    """True when `text` is an address a feed may legitimately live at."""
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and (ip.sixtofour or ip.teredo):
        return False
    return ip.is_global and not ip.is_multicast                  # is_global is False for private, loopback, link-local, CGNAT (100.64/10), reserved and documentation ranges


def check_url(url, allow_http=False, allow_private=False):
    """(error, parts). error is '' when the address may be fetched. Pure: it does not resolve anything."""
    if not isinstance(url, str) or not url.strip():
        return "the address is empty", None
    if len(url) > MAX_URL:
        return "the address is longer than %d characters" % MAX_URL, None
    if re.search(r"[\x00-\x20\x7f]", url):
        return "the address contains spaces or control characters", None
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        return "the address is not a valid URL", None
    ok_schemes = ("https", "http") if allow_http else ("https",)
    if p.scheme not in ok_schemes:
        return "the address must start with https://", None
    if p.username is not None or p.password is not None or "@" in p.netloc:
        return "the address must not contain a user name or password: put a credential in a secret and name it in the feed settings", None
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return "the address has no host name", None
    if not allow_private:
        if port not in ALLOWED_PORTS:
            return "only ports 443 and 8443 are allowed", None
        try:
            ipaddress.ip_address(host)
            return "use a host name, not an IP address", None
        except ValueError:
            pass
        if host in BAD_NAMES or host.endswith(BAD_SUFFIXES) or "." not in host:
            return "the host name looks internal (localhost, .local, .internal, .svc, a single name, or a metadata host)", None
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return "the host name is not valid", None
        labels = ascii_host.split(".")
        if not all(re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", x) for x in labels) or not re.match(r"^[a-z]{2,24}$|^xn--[a-z0-9-]{2,59}$", labels[-1]):
            return "the host name is not valid (a numeric or odd-looking name is refused)", None
    return "", p


def check_auth(env_name, header):
    """(error). The credential is never typed into the console: only the NAME of an environment variable of the worker, and the header it is sent in."""
    if env_name:
        if not isinstance(env_name, str) or not ENV_NAME.match(env_name):
            return "the credential name must look like TI_FEED_MYFEED (capital letters, digits and underscores)"
        if header not in ALLOWED_AUTH_HEADERS:
            return "the credential header must be one of: " + ", ".join(ALLOWED_AUTH_HEADERS)
    return ""


def _vet(host, port, resolver=socket.getaddrinfo, allow_private=False):
    """The addresses to try, in resolver order. Every resolved address must be public: one private answer refuses the host (a DNS-rebinding answer mixes both)."""
    try:
        infos = resolver(host, port, 0, socket.SOCK_STREAM)
    except OSError as e:
        raise FetchError("could not resolve %s: %s" % (host, safe_text(str(e)[:100])))
    addrs = [i[4][0] for i in infos]
    if not addrs:
        raise FetchError("%s did not resolve" % host)
    if not allow_private:
        bad = [a for a in addrs if not public_ip(a)]
        if bad:
            raise FetchError("%s resolves to a non-public address (%s): refused" % (host, bad[0]))
    return addrs


def _connection(base, allow_private, resolver):
    class Vetted(base):
        def _new_conn(self):
            host = getattr(self, "_dns_host", self.host)
            extra = {}
            if getattr(self, "source_address", None):
                extra["source_address"] = self.source_address
            if getattr(self, "socket_options", None):
                extra["socket_options"] = self.socket_options
            last = None
            for ip in _vet(host, self.port, resolver, allow_private):       # a vetted address only; the next one is tried when the first is unreachable (an IPv6 address on an IPv4-only network)
                try:
                    return u3connection.create_connection((ip, self.port), self.timeout, **extra)
                except OSError as e:
                    last = e
            raise last
    return Vetted


class _Adapter(HTTPAdapter):
    def __init__(self, allow_private, resolver):
        self._ap, self._res = allow_private, resolver
        HTTPAdapter.__init__(self, max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        HTTPAdapter.init_poolmanager(self, connections, maxsize, block=block, **kw)
        ap, res = self._ap, self._res
        http_pool = type("VettedHTTPPool", (HTTPConnectionPool,), {"ConnectionCls": _connection(HTTPConnection, ap, res)})
        https_pool = type("VettedHTTPSPool", (HTTPSConnectionPool,), {"ConnectionCls": _connection(HTTPSConnection, ap, res)})
        self.poolmanager.pool_classes_by_scheme = {"http": http_pool, "https": https_pool}


class SafeFetcher(object):
    def __init__(self, max_bytes=64 * 1024 * 1024, timeout=(10, 60), deadline=None, clock=time.monotonic, resolver=socket.getaddrinfo, allow_private=False, allow_http=False, session=None):
        self.max_bytes, self.timeout, self.deadline, self.clock = int(max_bytes), timeout, deadline, clock
        self.allow_private, self.allow_http = allow_private, allow_http
        self.s = session or requests.Session()
        self.s.trust_env = False                                   # no HTTP(S)_PROXY: see the module comment
        if session is None:
            for scheme in ("http://", "https://"):
                self.s.mount(scheme, _Adapter(allow_private, resolver))

    def _check_deadline(self):
        if self.deadline is not None and self.clock() > self.deadline:
            raise FetchError("the job timeout was reached: the download was abandoned")

    def get(self, url, headers=None, etag=None, last_modified=None):
        """{'status': 'ok'|'not_modified', 'etag', 'last_modified', 'bytes', 'sha256', 'text'}. Raises FetchError. `headers` (a credential) never appears in an error."""
        hdrs = {"User-Agent": UA, "Accept": "text/plain, text/csv, application/json, */*;q=0.5", "Accept-Encoding": "gzip"}
        secret = dict(headers or {})
        cur = url
        first_host = None
        for hop in range(MAX_REDIRECTS + 1):
            self._check_deadline()
            err, p = check_url(cur, allow_http=self.allow_http, allow_private=self.allow_private)
            if err:
                raise FetchError("%s: %s" % (safe_url(cur), err))
            first_host = first_host or p.hostname
            send = dict(hdrs)
            if p.hostname == first_host:
                send.update(secret)                                # a credential is sent to the configured host only, never to wherever a redirect leads
                if etag:
                    send["If-None-Match"] = etag
                if last_modified:
                    send["If-Modified-Since"] = last_modified
            try:
                with self.s.get(cur, headers=send, stream=True, timeout=self.timeout, allow_redirects=False) as r:
                    if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                        if hop == MAX_REDIRECTS:
                            raise FetchError("%s: too many redirects" % safe_url(url))
                        cur = urljoin(cur, r.headers["Location"])
                        continue
                    if r.status_code == 304:
                        return {"status": "not_modified", "etag": etag, "last_modified": last_modified, "bytes": 0, "sha256": "", "text": None}
                    if r.status_code in (401, 403):
                        raise FetchError("HTTP %d from %s: the feed refused the credential (check the secret named in the feed settings)" % (r.status_code, safe_url(cur)), r.status_code)
                    if r.status_code != 200:
                        raise FetchError("HTTP %d from %s" % (r.status_code, safe_url(cur)), r.status_code)
                    declared = r.headers.get("Content-Length")
                    if declared and declared.isdigit() and int(declared) > self.max_bytes:
                        raise FetchError("%s is %s bytes, over the %d byte limit" % (safe_url(cur), declared, self.max_bytes))
                    got, chunks, h = 0, [], hashlib.sha256()
                    for chunk in r.iter_content(65536):
                        self._check_deadline()
                        got += len(chunk)
                        if got > self.max_bytes:
                            raise FetchError("%s exceeded the %d byte limit" % (safe_url(cur), self.max_bytes))
                        h.update(chunk)
                        chunks.append(chunk)
                    return {"status": "ok", "etag": r.headers.get("ETag"), "last_modified": r.headers.get("Last-Modified"), "bytes": got, "sha256": h.hexdigest(), "text": b"".join(chunks).decode("utf-8", "replace")}
            except FetchError:
                raise
            except requests.exceptions.RequestException as e:
                raise FetchError("%s: %s" % (safe_url(cur), safe_text(_scrub(str(e), secret))[:200]))
        raise FetchError("%s: too many redirects" % safe_url(url))


def _scrub(text, secret):
    for v in secret.values():
        if v and len(str(v)) >= 4:
            text = text.replace(str(v), "***")
    return text


__all__ = ["SafeFetcher", "check_url", "check_auth", "public_ip", "FetchError", "ALLOWED_AUTH_HEADERS", "ENV_NAME", "feedlib"]
