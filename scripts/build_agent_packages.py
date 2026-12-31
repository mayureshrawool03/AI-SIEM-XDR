#!/usr/bin/env python3
"""Builds the agent's installation packages from backend/agent (docs/agent.md).

  python3 scripts/build_agent_packages.py [--version 1.6.2] [--ca server-ca.pem] [--out dist] [--formats deb,pkg,linux-tar,macos-tar,windows-zip]

Output: <out>/agent-<version>/  (the folder earlier releases already use) with one file per format and SHA256SUMS.

  deb          siem-agent_<v>_all.deb          Debian, Ubuntu and derivatives; built here in pure Python (no dpkg needed), reproducible
  rpm          siem-agent-<v>-1.noarch.rpm     RHEL family; OPT-IN and UNTESTED (no rpm has been built or installed); needs rpmbuild or --rpm-docker
  pkg          siem-agent-<v>-macos.pkg        macOS; needs Apple's pkgbuild, so it is built on a Mac. NOT signed or notarized
  linux-tar    siem-agent-<v>-linux.tar.gz     installer scripts + systemd unit + SysV script (also the package the deployment console signs)
  macos-tar    siem-agent-<v>-macos.tar.gz
  windows-zip  siem-agent-<v>-windows.zip

Nothing secret is ever packaged: --ca takes the server's PUBLIC certificate and is refused if it holds a private key. Packages are not signed here; the console's package signer
(scripts/sign-agent-manifest.cjs) signs a manifest entry with a key you hold, and SHA256SUMS only detects corruption.
The tar.gz, zip and deb outputs are reproducible: the same sources give byte-identical files (times come from SOURCE_DATE_EPOCH, else the last commit). pkg and rpm are not guaranteed to be.
"""
import argparse
import gzip
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
AG = os.path.join(ROOT, "backend", "agent")
PK = os.path.join(AG, "packaging")
ALL_FORMATS = ("deb", "rpm", "pkg", "linux-tar", "macos-tar", "windows-zip")
DEFAULT_FORMATS = ("deb", "pkg", "linux-tar", "macos-tar", "windows-zip")      # rpm is opt-in: it has not been built or tested (see docs/agent.md)
LINUX_FILES = ["siem_agent.py", "install.sh", "uninstall.sh", "deploy.sh", "siem-agent.service", "siem-agent.initd", "config.example.json", "docker-collector/docker-access.conf"]
MAC_FILES = ["siem_agent.py", "install-macos.sh", "uninstall-macos.sh", "deploy.sh", "config.macos.example.json"]
WIN_FILES = ["siem_agent.py", "install-windows.ps1", "uninstall-windows.ps1", "deploy.ps1", "config.windows.example.json"]


class BuildError(Exception):
    pass


def agent_version():
    with open(os.path.join(AG, "siem_agent.py"), encoding="utf-8") as f:
        m = re.search(r'^VERSION = "([^"]+)"', f.read(), re.M)
    if not m:
        raise BuildError("cannot read VERSION from siem_agent.py")
    return m.group(1)


def source_date_epoch():
    if os.environ.get("SOURCE_DATE_EPOCH", "").isdigit():
        return int(os.environ["SOURCE_DATE_EPOCH"])
    try:
        out = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%ct"], capture_output=True, text=True, timeout=20).stdout.strip()
        if out.isdigit():
            return max(int(out), 315532800)
    except (OSError, subprocess.SubprocessError):
        pass
    return 315532800                     # 1980-01-01: the earliest time a zip can hold


def read(path):
    with open(path, "rb") as f:
        return f.read()


def check_ca(path):
    data = read(path)
    if b"PRIVATE KEY" in data:
        raise BuildError("REFUSING: %s contains a private key. Package only the server's public CA certificate." % path)
    if b"BEGIN CERTIFICATE" not in data:
        raise BuildError("%s is not a PEM certificate" % path)
    return data


def tree(version, files, ca, extra=()):
    """-> {relative path: (bytes, executable)} for one platform; always sorted by path when written."""
    out = {}
    for f in files:
        out[f] = (read(os.path.join(AG, f)), f.endswith((".sh", ".initd")) or f == "siem_agent.py")
    for f in sorted(os.listdir(os.path.join(AG, "profiles"))):
        if f.endswith(".json"):
            out["profiles/" + f] = (read(os.path.join(AG, "profiles", f)), False)
    out["VERSION"] = (("%s\n" % version).encode(), False)
    guide = os.path.join(ROOT, "docs", "agent.md")
    if os.path.exists(guide):
        out["README.md"] = (read(guide), False)
    if ca:
        out["ca.pem"] = (ca, False)
    for rel, data, ex in extra:
        out[rel] = (data, ex)
    return out


# ----------------------------------------------------------------------------- deterministic archives
def _tarinfo(name, data, mode, mtime, isdir=False):
    ti = tarfile.TarInfo(name)
    ti.mtime = mtime
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    if isdir:
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
    else:
        ti.size = len(data)
        ti.mode = mode
    return ti


def make_tar(entries, mtime, prefix=""):
    """entries: {path: (bytes, executable)} -> uncompressed, sorted, root-owned tar bytes. Directories are added explicitly."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        dirs = set()
        for p in entries:
            parts = p.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                dirs.add("/".join(parts[:i]))
        for d in sorted(dirs):
            tf.addfile(_tarinfo(prefix + d + "/", b"", 0o755, mtime, True))
        for p in sorted(entries):
            data, ex = entries[p]
            tf.addfile(_tarinfo(prefix + p, data, 0o755 if ex else 0o644, mtime), io.BytesIO(data))
    return buf.getvalue()


def gz(data):
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=buf, mode="wb", compresslevel=9, mtime=0) as g:
        g.write(data)
    return buf.getvalue()


def build_tar_gz(path, version, files, ca, mtime):
    name = "siem-agent-%s" % version
    entries = tree(version, files, ca)
    data = make_tar(dict(("%s/%s" % (name, k), v) for k, v in entries.items()), mtime)
    with open(path, "wb") as f:
        f.write(gz(data))


def build_zip(path, version, files, ca, mtime):
    import time
    name = "siem-agent-%s" % version
    t = time.gmtime(mtime)[:6]
    entries = tree(version, files, ca)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(entries):
            zi = zipfile.ZipInfo("%s/%s" % (name, p), date_time=t)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zi.create_system = 3
            z.writestr(zi, entries[p][0])


# ----------------------------------------------------------------------------- Linux native layout (shared by .deb and .rpm)
def linux_payload(version, ca):
    """The files a Linux package puts on disk: the program and installers under /opt/siem-agent (owned by the package manager), the enrollment command, the docs."""
    out = {}
    for rel, (data, ex) in tree(version, LINUX_FILES, ca).items():
        if rel == "README.md":
            out["usr/share/doc/siem-agent/README.md"] = (data, False)
        else:
            out["opt/siem-agent/" + rel] = (data, ex)
    out["usr/sbin/siem-agent-enroll"] = (read(os.path.join(PK, "siem-agent-enroll")), True)
    return out


def ar_member(name, data, mtime):
    hdr = ("%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name + "/", mtime, 0, 0, "100644", len(data))).encode("ascii")
    assert len(hdr) == 60
    return hdr + data + (b"\n" if len(data) % 2 else b"")


def build_deb(path, version, ca, mtime):
    payload = linux_payload(version, ca)
    installed_kb = max(1, sum(len(d) for d, _ in payload.values()) // 1024)
    control = ("Package: siem-agent\nVersion: %s\nSection: admin\nPriority: optional\nArchitecture: all\nDepends: python3\nRecommends: systemd\n"
               "Maintainer: KAVACH project <root@localhost>\nInstalled-Size: %d\n"
               "Description: KAVACH SIEM/XDR monitoring agent\n Collects logs, file integrity, inventory and endpoint telemetry and sends it over verified TLS\n"
               " to the KAVACH ingest service. Installing the package does not enroll the host: run siem-agent-enroll with a one-time token from the console.\n") % (version, installed_kb)
    md5 = "".join("%s  %s\n" % (hashlib.md5(d).hexdigest(), p) for p, (d, _) in sorted(payload.items()))
    ctl = {"control": (control.encode(), False), "md5sums": (md5.encode(), False)}
    for src, dst in (("deb-postinst", "postinst"), ("deb-prerm", "prerm"), ("deb-postrm", "postrm")):
        ctl[dst] = (read(os.path.join(PK, src)), True)
    ctl_tar = make_tar(ctl, mtime, prefix="./")
    data_tar = make_tar(payload, mtime, prefix="./")
    deb = b"!<arch>\n" + ar_member("debian-binary", b"2.0\n", mtime) + ar_member("control.tar.gz", gz(ctl_tar), mtime) + ar_member("data.tar.gz", gz(data_tar), mtime)
    with open(path, "wb") as f:
        f.write(deb)


def build_rpm(path_dir, version, ca, mtime, use_docker):
    payload = linux_payload(version, ca)
    work = tempfile.mkdtemp(prefix="agent-rpm-")
    try:
        stage = os.path.join(work, "stage")
        for rel, (data, ex) in payload.items():
            p = os.path.join(stage, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            os.chmod(p, 0o755 if ex else 0o644)
        spec = read(os.path.join(PK, "rpm.spec.in")).decode().replace("@VERSION@", version).replace("@STAGE@", "/work/stage" if use_docker else stage)
        with open(os.path.join(work, "siem-agent.spec"), "w") as f:
            f.write(spec)
        defs = ["--define", "_topdir /work/rpmbuild" if use_docker else "_topdir " + os.path.join(work, "rpmbuild"), "--define", "_build_id_links none",
                "--define", "source_date_epoch_from_changelog 0", "--define", "use_source_date_epoch_as_buildtime 1", "--define", "clamp_mtime_to_source_date_epoch 1"]
        if use_docker:
            cmd = ["docker", "run", "--rm", "-e", "SOURCE_DATE_EPOCH=%d" % mtime, "-v", work + ":/work", "rockylinux:9-minimal", "sh", "-c",
                   "microdnf install -y rpm-build >/dev/null && rpmbuild -bb %s /work/siem-agent.spec" % " ".join("'%s'" % d if " " in d else d for d in defs)]
        else:
            if not shutil.which("rpmbuild"):
                raise BuildError("rpmbuild is not installed here; use --rpm-docker (needs Docker and the rockylinux:9-minimal image)")
            cmd = ["rpmbuild", "-bb"] + defs + [os.path.join(work, "siem-agent.spec")]
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(mtime))
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise BuildError("rpmbuild failed:\n" + (r.stdout + r.stderr)[-2000:])
        found = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(work, "rpmbuild", "RPMS")) for f in fs if f.endswith(".rpm")]
        if len(found) != 1:
            raise BuildError("expected one rpm, found %d" % len(found))
        dest = os.path.join(path_dir, os.path.basename(found[0]))
        shutil.copyfile(found[0], dest)
        return dest
    finally:
        shutil.rmtree(work, ignore_errors=True)


def build_pkg(path, version, ca, mtime):
    if sys.platform != "darwin" or not shutil.which("pkgbuild"):
        raise BuildError("the macOS .pkg needs Apple's pkgbuild: build it on a Mac")
    work = tempfile.mkdtemp(prefix="agent-pkg-")
    try:
        stage = os.path.join(work, "root")
        scripts = os.path.join(work, "scripts")
        os.makedirs(scripts)
        files = dict(("opt/siem-agent/" + k, v) for k, v in tree(version, MAC_FILES, ca).items() if k != "README.md")
        files["usr/local/sbin/siem-agent-enroll"] = (read(os.path.join(PK, "mac-enroll")), True)
        doc = tree(version, MAC_FILES, ca).get("README.md")
        if doc:
            files["opt/siem-agent/README.md"] = doc
        for rel, (data, ex) in files.items():
            p = os.path.join(stage, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            os.chmod(p, 0o755 if ex else 0o644)
            os.utime(p, (mtime, mtime))
        sp = os.path.join(scripts, "postinstall")
        with open(sp, "wb") as f:
            f.write(read(os.path.join(PK, "mac-postinstall")))
        os.chmod(sp, 0o755)
        r = subprocess.run(["pkgbuild", "--root", stage, "--scripts", scripts, "--identifier", "com.kavach.siem-agent", "--version", version, "--install-location", "/",
                            "--ownership", "recommended", path], capture_output=True, text=True)
        if r.returncode != 0:
            raise BuildError("pkgbuild failed: " + (r.stdout + r.stderr)[-1500:])
    finally:
        shutil.rmtree(work, ignore_errors=True)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--version", default="")
    ap.add_argument("--ca", default="", help="the server's PUBLIC CA certificate (PEM) to include as ca.pem")
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"))
    ap.add_argument("--formats", default=",".join(DEFAULT_FORMATS), help="comma list of: " + ", ".join(ALL_FORMATS))
    ap.add_argument("--rpm-docker", action="store_true", help="run rpmbuild in a rockylinux:9-minimal container")
    a = ap.parse_args(argv)
    ver = agent_version()
    if a.version and a.version != ver:
        raise BuildError("siem_agent.py reports version %s but --version is %s: bump VERSION in siem_agent.py first (the console confirms a deployment only when they match)" % (ver, a.version))
    if not re.match(r"^[0-9A-Za-z._+-]+$", ver):
        raise BuildError("unusable version " + ver)
    fmts = [x.strip() for x in a.formats.split(",") if x.strip()]
    bad = [x for x in fmts if x not in ALL_FORMATS]
    if bad:
        raise BuildError("unknown format(s): %s (choose from %s)" % (", ".join(bad), ", ".join(ALL_FORMATS)))
    ca = check_ca(a.ca) if a.ca else None
    out = os.path.join(os.path.abspath(a.out), "agent-%s" % ver)
    os.makedirs(out, exist_ok=True)
    mtime = source_date_epoch()
    built = []
    for fmt in fmts:
        try:
            if fmt == "deb":
                p = os.path.join(out, "siem-agent_%s_all.deb" % ver)
                build_deb(p, ver, ca, mtime)
            elif fmt == "rpm":
                p = build_rpm(out, ver, ca, mtime, a.rpm_docker)
            elif fmt == "pkg":
                p = os.path.join(out, "siem-agent-%s-macos.pkg" % ver)
                build_pkg(p, ver, ca, mtime)
            elif fmt == "linux-tar":
                p = os.path.join(out, "siem-agent-%s-linux.tar.gz" % ver)
                build_tar_gz(p, ver, LINUX_FILES, ca, mtime)
            elif fmt == "macos-tar":
                p = os.path.join(out, "siem-agent-%s-macos.tar.gz" % ver)
                build_tar_gz(p, ver, MAC_FILES, ca, mtime)
            else:
                p = os.path.join(out, "siem-agent-%s-windows.zip" % ver)
                build_zip(p, ver, WIN_FILES, ca, mtime)
            built.append(p)
            print("built %s" % p)
        except BuildError as e:
            print("SKIPPED %s: %s" % (fmt, e), file=sys.stderr)
    if not built:
        raise BuildError("nothing was built")
    # SHA256SUMS covers every package in the folder (earlier builds of the same version included), sorted
    names = sorted(f for f in os.listdir(out) if f != "SHA256SUMS" and os.path.isfile(os.path.join(out, f)))
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in names:
            f.write("%s  %s\n" % (sha256(os.path.join(out, n)), n))
    print("wrote %s" % os.path.join(out, "SHA256SUMS"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        sys.exit(2)
