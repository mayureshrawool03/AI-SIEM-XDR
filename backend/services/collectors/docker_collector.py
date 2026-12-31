"""Docker host collector: container configuration, image inventory and runtime events.

Reads the Docker Engine API over the unix socket (mount is root-equivalent: only enable this profile on hosts you
own, see docs/security.md). Image package lists come from optional SBOM files (e.g. produced by syft):
$IMAGE_SBOM_DIR/<image with / and : replaced by _>.json  ->  [{"name": "...", "version": "..."}]
"""
import http.client
import json
import os
import re
import socket
import threading
import time
import urllib.parse

from base import Client
from siemcommon.config import env


class UnixConn(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


SOCK = env("DOCKER_SOCKET", "/var/run/docker.sock")
SBOM = env("IMAGE_SBOM_DIR", "/sbom")
EXCLUDE = [x for x in env("COLLECTOR_EXCLUDE_NAME_REGEX", "").split(",") if x]


def api(path, timeout=30):
    c = UnixConn(SOCK, timeout)
    c.request("GET", path)
    r = c.getresponse()
    data = r.read()
    c.close()
    return json.loads(data)


def main():
    host = env("DOCKER_HOST_LABEL", socket.gethostname())
    cl = Client("docker-collector", "1.0.0", "COLLECTOR_ENROLL_TOKEN", "/data/identity.json", "container:")
    asset = "container:" + host
    cfg_cache = {}

    def mk(family, payload, ts=None):
        return cl.event(family, asset, host, payload, "container", "docker.sock", ts)

    def excluded(name):
        return any(re.search(x, name) for x in EXCLUDE)

    def inventory():
        evs = []
        used = {}
        for c in api("/containers/json?all=1"):
            ins = api("/containers/%s/json" % c["Id"])
            name = ins["Name"].lstrip("/")
            if excluded(name):
                continue
            hc = ins.get("HostConfig", {})
            cfg = {"container_id": c["Id"], "name": name, "image": ins["Config"].get("Image", ""), "privileged": bool(hc.get("Privileged")),
                   "user": ins["Config"].get("User", ""), "host_network": hc.get("NetworkMode") == "host", "host_pid": hc.get("PidMode") == "host",
                   "read_only_rootfs": bool(hc.get("ReadonlyRootfs")), "cap_add": hc.get("CapAdd") or [],
                   "mounts": ["%s:%s" % (m.get("Source", ""), m.get("Destination", "")) for m in ins.get("Mounts", [])][:50],
                   "state": ins.get("State", {}).get("Status", "")}
            cfg_cache[c["Id"]] = cfg
            used.setdefault(c["ImageID"], []).append(name)
            evs.append(mk("container.config", cfg))
        for im in api("/images/json"):
            tags = im.get("RepoTags") or ["<none>:<none>"]
            for t in tags:
                pk = []
                p = os.path.join(SBOM, re.sub(r"[/:]", "_", t) + ".json")
                if os.path.exists(p):
                    try:
                        pk = [x for x in json.load(open(p)) if "name" in x and "version" in x][:20000]
                    except Exception:
                        pass
                evs.append(mk("container.image", {"image": t, "digest": (im.get("RepoDigests") or [""])[0].split("@")[-1] or im["Id"],
                                                  "size": im.get("Size", 0), "packages": pk, "used_by": used.get(im["Id"], [])}))
        cl.send(evs)
        cl.log.info("inventory sent: %d events", len(evs))

    def events():
        since = int(time.time())
        while True:
            try:
                c = UnixConn(SOCK, 3600)
                q = urllib.parse.quote(json.dumps({"type": ["container"]}))
                c.request("GET", "/events?since=%d&filters=%s" % (since, q))
                r = c.getresponse()
                buf = b""
                while True:
                    chunk = r.read1(65536) if hasattr(r, "read1") else r.read(1)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line.strip():
                            continue
                        e = json.loads(line)
                        since = e.get("time", since)
                        act = e.get("Action", "").split(":")[0]
                        attrs = e.get("Actor", {}).get("Attributes", {})
                        cid = e["Actor"]["ID"]
                        name = attrs.get("name", "")
                        if excluded(name) or act not in ("start", "die", "exec_create", "exec_start", "oom", "kill", "destroy"):
                            continue
                        cfg = cfg_cache.get(cid) or {}
                        cmd = e.get("Action", "").split(":", 1)[1].strip() if act.startswith("exec") and ":" in e.get("Action", "") else ""
                        p = {"action": act, "container_id": cid, "name": name, "image": attrs.get("image", ""),
                             "command": cmd, "process": cmd.split(" ")[0] if cmd else ""}
                        if cfg.get("privileged") is not None:      # schema: omit unknown fields, never send null
                            p["privileged"] = bool(cfg["privileged"])
                        if "exitCode" in attrs:
                            p["exit_code"] = int(attrs["exitCode"])
                        cl.send([mk("container.runtime", p)])
            except Exception as ex:
                cl.log.warning("event stream error: %s", ex)
            time.sleep(5)

    threading.Thread(target=events, daemon=True).start()
    interval = int(env("COLLECTOR_INTERVAL_S", "300"))
    while True:
        try:
            inventory()
        except Exception as ex:
            cl.log.error("inventory failed: %s", ex)
        time.sleep(interval)


if __name__ == "__main__":
    main()
