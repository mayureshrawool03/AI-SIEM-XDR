"""Server configuration checks (docs/configuration-assessment.md). Pure: the agent reports what it READ; the pass/fail decision is made here and nowhere else.

 * Every check ends as pass, fail or not_evaluated. A value that could not be read, or whose meaning when missing is not certain, is not_evaluated: never a pass, never a fail.
 * Only the operating systems listed in `platform_of` are assessed. Anything else produces no result at all.
 * Passes are stored too: a later pass is the evidence that verifies a fix.
The official documentation behind each check is in api/src/configcheck/sources.json."""

SUPPORTED_LINUX = {"ubuntu": ("20.04", "22.04", "24.04", "26.04"), "debian": ("11", "12", "13"), "rhel": ("8", "9", "10"), "rocky": ("8", "9", "10"), "almalinux": ("8", "9", "10"), "centos": ("8", "9", "10")}
SUPPORTED_WINDOWS_BUILDS = {"14393": "2016", "17763": "2019", "20348": "2022", "26100": "2025"}


def platform_of(os_info):
    """-> ("linux" | "windows", label) for a supported server, else (None, why not)."""
    o = os_info if isinstance(os_info, dict) else {}
    oid, version = str(o.get("id", "")).lower(), str(o.get("version_id", ""))
    if oid == "windows":
        if str(o.get("installation", "")).lower() not in ("server", "server core"):
            return None, "not Windows Server (installation type %r)" % o.get("installation", "")
        if version not in SUPPORTED_WINDOWS_BUILDS:
            return None, "Windows Server build %s is not in the supported list" % version
        return "windows", "Windows Server %s" % SUPPORTED_WINDOWS_BUILDS[version]
    known = SUPPORTED_LINUX.get(oid)
    if known and (version in known or version.split(".")[0] in known):
        return "linux", o.get("name") or "%s %s" % (oid, version)
    return None, "%s %s is not a supported distribution and version" % (oid or "unknown", version or "")


def _same(expected):
    return lambda v: v in expected


def _int(v):
    try:
        return int(str(v).strip())
    except ValueError:
        return None


# check id -> (platform, setting key, title, severity, expected (words), passes(value) -> bool or None, meaning of a missing value: ("pass"|"fail", words) or None, short remediation)
CHECKS = [
    ("LNX-SYS-001", "linux", "kernel.randomize_va_space", "Address space layout randomisation is not fully enabled", "medium", "2", _same(("2",)), None, "Set kernel.randomize_va_space = 2."),
    ("LNX-SYS-002", "linux", "fs.protected_symlinks", "Symlink race protection is off", "medium", "1", _same(("1",)), None, "Set fs.protected_symlinks = 1."),
    ("LNX-SYS-003", "linux", "fs.protected_hardlinks", "Hardlink race protection is off", "medium", "1", _same(("1",)), None, "Set fs.protected_hardlinks = 1."),
    ("LNX-SYS-004", "linux", "net.ipv4.tcp_syncookies", "TCP SYN cookies are off", "low", "1 or 2", _same(("1", "2")), None, "Set net.ipv4.tcp_syncookies = 1."),
    ("LNX-SYS-005", "linux", "net.ipv4.conf.all.accept_redirects", "ICMP redirects are accepted", "low", "0", _same(("0",)), None, "Set net.ipv4.conf.all.accept_redirects = 0 after confirming this host does not rely on redirects."),
    ("LNX-SSH-001", "linux", "sshd.permitemptypasswords", "SSH allows empty passwords", "critical", "no", _same(("no",)), ("pass", "not set; the OpenSSH default is no"), "Set PermitEmptyPasswords no."),
    ("LNX-SSH-002", "linux", "sshd.permitrootlogin", "SSH allows root to sign in with a password", "high", "no, prohibit-password or forced-commands-only", _same(("no", "prohibit-password", "without-password", "forced-commands-only")),
     ("pass", "not set; the OpenSSH default is prohibit-password"), "Set PermitRootLogin prohibit-password (or no)."),
    ("LNX-PERM-001", "linux", "file.shadow_mode", "/etc/shadow can be read or changed by other users", "critical", "no permission for others", lambda v: (int(v, 8) & 0o007) == 0, None, "Remove all permissions for others from /etc/shadow."),
    # A missing SMB1 value does not say whether SMBv1 is on: the default is enabled where the feature is installed, and recent Windows Server versions do not install it
    ("WIN-CFG-001", "windows", "win.smb1_server", "SMBv1 is enabled on the SMB server", "high", "0", _same(("0",)), None, "Disable SMBv1 on the server after confirming no client needs it."),
    ("WIN-CFG-002", "windows", "win.rdp_nla", "Remote Desktop does not require Network Level Authentication", "high", "1", _same(("1",)), None, "Require Network Level Authentication for Remote Desktop."),
    ("WIN-CFG-003", "windows", "win.uac_enable_lua", "User Account Control (Admin Approval Mode) is off", "high", "1", _same(("1",)), None, "Enable 'Run all administrators in Admin Approval Mode'."),
    ("WIN-CFG-004", "windows", "win.firewall_domain", "Windows Firewall is off for the Domain profile", "high", "1", _same(("1",)), None, "Turn the Domain firewall profile on."),
    ("WIN-CFG-005", "windows", "win.firewall_standard", "Windows Firewall is off for the Private profile", "high", "1", _same(("1",)), None, "Turn the Private firewall profile on."),
    ("WIN-CFG-006", "windows", "win.firewall_public", "Windows Firewall is off for the Public profile", "high", "1", _same(("1",)), None, "Turn the Public firewall profile on."),
]


def evaluate(payload):
    """-> {"platform", "label", "results": [...]} or {"platform": None, "label": why, "results": []}."""
    platform, label = platform_of(payload.get("os"))
    if platform is None:
        return {"platform": None, "label": label, "results": []}
    settings = {s["key"]: s for s in payload.get("settings") or [] if isinstance(s, dict) and isinstance(s.get("key"), str)}
    forwarding = (settings.get("net.ipv4.ip_forward") or {}).get("value")
    results = []
    for check_id, wanted, key, title, severity, expected, passes, missing, fix in CHECKS:
        if wanted != platform:
            continue
        s = settings.get(key) or {"state": "error", "note": "the agent did not report this setting"}
        state, value, status, observed = s.get("state"), s.get("value"), "not_evaluated", ""
        if check_id == "WIN-CFG-002" and (settings.get("win.rdp_enabled_deny") or {}).get("value") == "1":
            observed = "Remote Desktop connections are turned off, so the requirement does not apply"
        elif state == "read" and value is not None:
            observed = value
            try:
                status = "pass" if passes(value) else "fail"
            except ValueError:
                observed = "unreadable value %r" % value[:40]
        elif state == "absent" and missing:
            status, observed = missing
        else:
            observed = {"absent": "the setting is not present, and what applies then is not certain", "denied": "the agent is not allowed to read it", "error": s.get("note") or "it could not be read"}.get(state, "not reported")
        if check_id == "LNX-SYS-005" and status == "fail" and forwarding == "1":
            observed += " (this host forwards IPv4 packets: a router needs separate review)"
        results.append({"check_id": check_id, "title": title, "severity": severity, "status": status, "setting": key, "observed": str(observed)[:200], "expected": expected,
                        "source": str(s.get("source", ""))[:200], "note": str(s.get("note", ""))[:200], "remediation": fix})
    return {"platform": platform, "label": label, "results": results}
