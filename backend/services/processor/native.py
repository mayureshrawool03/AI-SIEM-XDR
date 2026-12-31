"""Deterministic native detections (rule ids sx-*) for families the Wazuh log ruleset does not cover,
plus configuration-risk checks for containers and Kubernetes. No AI is involved here."""
import json
import ntpath
import os
import re

_MITRE = {}
try:
    _MITRE = json.load(open(os.environ.get("MITRE_MAP", "/srv/ruleset/mitre_map.json")))
except Exception:
    pass


def tactics_for(ids):
    out = []
    for i in ids:
        for t in _MITRE.get(i, {}).get("tactics", []):
            nm = t.replace("-", " ").title()
            if nm not in out:
                out.append(nm)
    return out


FIM_GROUPS = ["syscheck", "pci_dss_11.5", "gdpr_II_5.1.f", "hipaa_164.312.c.1", "hipaa_164.312.c.2", "nist_800_53_SI.7"]

# (regex, level, description, mitre)
FIM_CRITICAL = [
    (r"^/etc/(passwd|group)$", 10, "Identity database modified", ["T1136.001"]),
    (r"^/etc/(shadow|gshadow)$", 12, "Credential store modified", ["T1003.008"]),
    (r"^/etc/sudoers(\.d/.*)?$", 12, "Privilege configuration (sudoers) modified", ["T1548.003"]),
    (r"(^|/)\.ssh/authorized_keys2?$", 12, "SSH authorized_keys modified", ["T1098.004"]),
    (r"^/etc/ssh/sshd_config$", 10, "SSH daemon configuration modified", ["T1098"]),
    (r"^/etc/(cron\.[a-z]+/.*|crontab|cron\.d/.*)$", 9, "Scheduled task configuration modified", ["T1053.003"]),
    (r"^/(usr/)?(s?bin)/.+|^/usr/local/s?bin/.+", 11, "System binary changed", ["T1554"]),
    (r"^/etc/(ld\.so\.preload|profile|bash\.bashrc)$", 11, "Shell/loader startup file modified", ["T1574.006"]),
    (r"^/etc/systemd/system/.+|^/lib/systemd/system/.+", 9, "systemd unit modified", ["T1543.002"]),
]
# macOS and Windows (agent 1.1). Windows paths are matched case-insensitively with either slash.
FIM_CRITICAL += [
    (r"^/Library/Launch(Daemons|Agents)/.+", 10, "launchd job modified", ["T1543.004"]),
    (r"^/etc/(pam\.d/.+|zshrc|paths)$", 10, "Authentication or shell startup configuration modified", ["T1556.003"]),
    (r"(?i)^[a-z]:[\\/]windows[\\/]system32[\\/]drivers[\\/]etc[\\/]hosts$", 9, "Hosts file modified", ["T1565.001"]),
    (r"(?i)[\\/]start menu[\\/]programs[\\/]startup[\\/]", 10, "Startup folder modified", ["T1547.001"]),
    (r"(?i)^[a-z]:[\\/]windows[\\/]system32[\\/]tasks[\\/]", 9, "Scheduled task definition modified", ["T1053.005"]),
    (r"(?i)^[a-z]:[\\/]windows[\\/]system32[\\/]grouppolicy[\\/]machine[\\/]scripts[\\/]", 10, "Group Policy startup script modified", ["T1037.001"]),
]
FIM_CRITICAL = [(re.compile(a), b, c, d) for a, b, c, d in FIM_CRITICAL]


def dirname(path):
    """Directory of a file path from any platform: a Windows path ("C:\\Windows\\x.exe") must not be split with POSIX rules."""
    return ntpath.dirname(path) if ("\\" in path or re.match(r"^[A-Za-z]:", path)) else os.path.dirname(path)


def fim_detect(p):
    """Returns dict(rule_id, level, description, groups, mitre) or None. Baseline events never alert."""
    ct = p.get("change_type")
    path = p.get("path", "")
    if ct == "baseline":
        return {"level": 0}
    for rx, lvl, desc, mitre in FIM_CRITICAL:
        if rx.search(path):
            if ct == "deleted":
                lvl = max(lvl - 2, 7)
            return {"rule_id": "sx-fim-100", "level": lvl, "description": "FIM: %s (%s)" % (desc, ct),
                    "groups": FIM_GROUPS + ["fim_critical"], "mitre": mitre}
    if ct == "created" and re.match(r"^/(tmp|var/tmp|dev/shm)/", path):
        return {"rule_id": "sx-fim-101", "level": 7, "description": "FIM: file created in world-writable staging directory",
                "groups": FIM_GROUPS, "mitre": ["T1074.001"]}
    new = p.get("new") or {}
    mode = new.get("mode") or ""
    if ct in ("created", "modified") and mode and mode[-1] in "2367" and not path.startswith(("/tmp", "/var/tmp", "/dev/shm")):
        return {"rule_id": "sx-fim-102", "level": 6, "description": "FIM: file is world-writable after change",
                "groups": FIM_GROUPS, "mitre": ["T1222.002"]}
    if ct == "deleted":
        return {"rule_id": "sx-fim-103", "level": 4, "description": "FIM: monitored file deleted", "groups": FIM_GROUPS, "mitre": []}
    return {"rule_id": "sx-fim-104", "level": 3 if ct == "modified" else 3, "description": "FIM: monitored file %s" % ct,
            "groups": FIM_GROUPS, "mitre": []}


SUSPICIOUS_PROCS = re.compile(r"^(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing|ncat|nc\.traditional|socat|masscan|hydra|john|mimikatz|chisel|frpc|rubeus|sharphound|lazagne|procdump)(\.exe)?$", re.I)
STAGING_EXE = re.compile(r"^/(tmp|var/tmp|dev/shm|private/tmp|private/var/tmp)/|^/Users/Shared/|^(?i:[a-z]:[\\/](windows[\\/]temp|users[\\/]public|programdata|users[\\/][^\\/]+[\\/]appdata[\\/]local[\\/]temp))[\\/]")
SHELLS = re.compile(r"^(sh|bash|dash|zsh|ash|ksh)$")


def process_detect(proc):
    name = proc.get("name", "")
    exe = proc.get("exe", "") or ""
    if SUSPICIOUS_PROCS.match(name):
        return {"rule_id": "sx-proc-100", "level": 10, "description": "Process with a known offensive/miner tool name: %s" % name,
                "groups": ["process", "suspicious_process"], "mitre": ["T1496" if "miner" in name or name == "xmrig" else "T1059"]}
    if STAGING_EXE.match(exe):
        return {"rule_id": "sx-proc-101", "level": 8, "description": "Process executing from a world-writable directory: %s" % exe,
                "groups": ["process", "suspicious_process"], "mitre": ["T1036.005"]}
    return None


def container_runtime_detect(p):
    act = (p.get("action") or "").lower()
    cmd = p.get("command") or ""
    proc = p.get("process") or ""
    g = ["container", "docker"]
    if p.get("privileged") and act in ("start", "create", "run"):
        return {"rule_id": "sx-ctr-100", "level": 9, "description": "Privileged container started: %s" % (p.get("name") or p.get("container_id", "")[:12]),
                "groups": g + ["privileged"], "mitre": ["T1611"]}
    if SUSPICIOUS_PROCS.match(proc.split("/")[-1] if proc else ""):
        return {"rule_id": "sx-ctr-101", "level": 12, "description": "Suspicious process %s inside container" % proc,
                "groups": g + ["suspicious_process"], "mitre": ["T1496"]}
    if re.search(r"(curl|wget)[^|;]*\|\s*(sh|bash)", cmd):
        return {"rule_id": "sx-ctr-102", "level": 11, "description": "Download-and-execute pattern inside container",
                "groups": g, "mitre": ["T1105", "T1059.004"]}
    toks = cmd.split()
    first = (proc or (toks[0] if toks else "")).split("/")[-1]
    # `sh -c <script>` is what Docker HEALTHCHECKs and orchestrators run; only a shell without -c is interactive.
    if act.startswith("exec") and SHELLS.match(first) and "-c" not in toks:
        return {"rule_id": "sx-ctr-103", "level": 7, "description": "Interactive shell started in container via exec",
                "groups": g, "mitre": ["T1609"]}
    if act in ("die", "oom") and p.get("exit_code") in (137,):
        return {"rule_id": "sx-ctr-104", "level": 4, "description": "Container killed (exit 137, SIGKILL/OOM)", "groups": g, "mitre": []}
    return None


def k8s_audit_detect(p):
    verb, res, sub = p.get("verb", ""), p.get("resource", ""), p.get("subresource", "")
    user = p.get("user", "")
    code = p.get("response_code", 0) or 0
    g = ["kubernetes", "k8s_audit"]
    human = not (user.startswith("system:") or user.endswith("kube-system") or "serviceaccount:kube-system" in user)
    if res == "pods" and sub in ("exec", "attach") and verb in ("create", "get") and code < 400:
        return {"rule_id": "sx-k8s-100", "level": 8, "description": "kubectl exec/attach into pod by %s" % user, "groups": g, "mitre": ["T1609"]}
    if user in ("system:anonymous",) and code < 400:
        return {"rule_id": "sx-k8s-101", "level": 12, "description": "Anonymous request succeeded against the API server", "groups": g, "mitre": ["T1190"]}
    if res in ("clusterrolebindings", "rolebindings") and verb in ("create", "update", "patch") and code < 400:
        return {"rule_id": "sx-k8s-102", "level": 9, "description": "RBAC binding %s by %s" % (verb, user), "groups": g + ["rbac"], "mitre": ["T1098"]}
    if res == "secrets" and verb in ("get", "list") and human and code < 400:
        return {"rule_id": "sx-k8s-103", "level": 7, "description": "Secret read by non-system user %s" % user, "groups": g + ["secrets"], "mitre": ["T1552.007"]}
    if code in (401, 403) and human:
        return {"rule_id": "sx-k8s-104", "level": 5, "description": "API request denied (%d) for %s on %s" % (code, user, res or "API"), "groups": g, "mitre": ["T1078"]}
    if res == "pods" and verb == "create" and human and code < 400:
        return {"rule_id": "sx-k8s-105", "level": 3, "description": "Pod created by %s" % user, "groups": g, "mitre": []}
    return None


# ----------------------------------------------------------------- config risk checks
def _risk(check, title, sev, ev, rem, ref):
    return {"check_id": check, "title": title, "severity": sev, "evidence": ev, "remediation": rem, "reference": ref}


def container_risks(p):
    out = []
    img = p.get("image", "")
    if p.get("privileged"):
        out.append(_risk("CTR-001", "Container runs privileged", "critical", "privileged=true", "Drop --privileged; grant only required capabilities.", "CIS Docker 5.4"))
    if any("docker.sock" in m for m in p.get("mounts", [])):
        out.append(_risk("CTR-002", "Docker socket mounted into container", "critical", ", ".join(m for m in p["mounts"] if "docker.sock" in m)[:200], "Remove the socket mount; use a scoped proxy if API access is required.", "CIS Docker 5.31"))
    if p.get("host_pid"):
        out.append(_risk("CTR-003", "Host PID namespace shared", "high", "host_pid=true", "Remove --pid=host.", "CIS Docker 5.15"))
    if p.get("host_network"):
        out.append(_risk("CTR-004", "Host network namespace shared", "medium", "host_network=true", "Use a bridge network and publish only needed ports.", "CIS Docker 5.9"))
    risky = [c for c in p.get("cap_add", []) if c.upper() in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "ALL", "DAC_READ_SEARCH")]
    if risky:
        out.append(_risk("CTR-005", "Dangerous Linux capabilities added", "high", ",".join(risky), "Drop capabilities and add back only what is needed.", "CIS Docker 5.3"))
    if p.get("user", "") in ("", "root", "0", "0:0"):
        out.append(_risk("CTR-006", "Container runs as root", "medium", "user=%s" % (p.get("user") or "<default root>"), "Set a non-root USER in the image or --user at run time.", "CIS Docker 4.1"))
    if not p.get("read_only_rootfs"):
        out.append(_risk("CTR-007", "Root filesystem is writable", "low", "read_only_rootfs=false", "Run with --read-only and tmpfs for scratch paths.", "CIS Docker 5.12"))
    if re.search(r":latest$|^[^:@]+$", img):
        out.append(_risk("CTR-008", "Image uses a mutable tag", "low", img[:200], "Pin images by digest or an immutable version tag.", "Supply-chain best practice"))
    return out


def k8s_resource_risks(p):
    out = []
    if p.get("kind") not in ("Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob", "ReplicaSet"):
        return out
    if p.get("privileged"):
        out.append(_risk("K8S-001", "Privileged container in workload", "critical", "securityContext.privileged=true", "Remove privileged; use specific capabilities.", "Pod Security Standards: Baseline"))
    if p.get("host_network"):
        out.append(_risk("K8S-002", "Workload uses hostNetwork", "high", "hostNetwork=true", "Disable hostNetwork.", "Pod Security Standards: Baseline"))
    if p.get("host_pid"):
        out.append(_risk("K8S-003", "Workload shares host PID namespace", "high", "hostPID=true", "Disable hostPID.", "Pod Security Standards: Baseline"))
    if p.get("host_path"):
        out.append(_risk("K8S-004", "Workload mounts hostPath volume", "high", "volumes[].hostPath", "Use PVCs/emptyDir instead of hostPath.", "Pod Security Standards: Baseline"))
    if p.get("run_as_root"):
        out.append(_risk("K8S-005", "Workload may run as root", "medium", "runAsNonRoot not enforced", "Set runAsNonRoot: true and a non-zero runAsUser.", "Pod Security Standards: Restricted"))
    if not p.get("has_limits"):
        out.append(_risk("K8S-006", "No resource limits", "low", "resources.limits missing", "Set CPU/memory limits to bound blast radius.", "CIS Kubernetes (resource management)"))
    for im in p.get("images", []):
        if re.search(r":latest$", im) or not re.search(r"[:@]", im.split("/")[-1]):
            out.append(_risk("K8S-007", "Image uses a mutable tag", "low", im[:200], "Pin by digest or immutable tag.", "Supply-chain best practice"))
            break
    return out


def k8s_rbac_risks(p):
    out = []
    name = p.get("name", "")
    role = p.get("role_ref", "")
    subjects = p.get("subjects", [])
    for s in subjects:
        sn = s.get("name", "")
        if role == "cluster-admin" and not sn.startswith("system:"):
            out.append(_risk("K8S-RBAC-001", "cluster-admin bound to %s" % sn, "high", "%s -> cluster-admin" % sn, "Replace with a least-privilege role.", "CIS Kubernetes 5.1.1"))
        if sn in ("system:anonymous", "system:unauthenticated") or (s.get("kind") == "Group" and sn == "system:unauthenticated"):
            out.append(_risk("K8S-RBAC-005", "Role granted to anonymous/unauthenticated subject", "critical", "%s -> %s" % (sn, role), "Remove the binding.", "CIS Kubernetes 5.1.x"))
    for r in p.get("rules", []):
        verbs, res = r.get("verbs", []), r.get("resources", [])
        if "*" in verbs and "*" in res:
            out.append(_risk("K8S-RBAC-002", "Role grants wildcard verbs and resources", "high", "%s: verbs=* resources=*" % name, "Enumerate specific verbs/resources.", "CIS Kubernetes 5.1.3"))
        elif "secrets" in res and set(verbs) & {"get", "list", "watch", "*"} and p.get("kind") in ("ClusterRole", "ClusterRoleBinding"):
            out.append(_risk("K8S-RBAC-003", "Cluster-wide read access to secrets", "medium", "%s: %s secrets" % (name, ",".join(verbs)), "Scope to a namespace and named secrets.", "CIS Kubernetes 5.1.2"))
        if any(x in res for x in ("pods/exec", "pods/attach")) and ("create" in verbs or "*" in verbs):
            out.append(_risk("K8S-RBAC-004", "Role allows exec/attach into pods", "medium", "%s: pods/exec" % name, "Restrict to break-glass roles.", "CIS Kubernetes 5.1.4"))
    seen, uniq = set(), []
    for r in out:
        if (r["check_id"], r["title"]) not in seen:
            seen.add((r["check_id"], r["title"]))
            uniq.append(r)
    return uniq


# ------------------------------------------------------------------ Windows Event Log and macOS authentication events (agent 1.1)
class FailTracker(object):
    """Counts events per key inside a sliding window (in memory, per processor): the burst detector for repeated authentication failures."""

    def __init__(self, window_s=120):
        self.window_s = window_s
        self.hits = {}

    def hit(self, key, now):
        q = [t for t in self.hits.get(key, []) if now - t <= self.window_s] + [now]
        self.hits[key] = q[-200:]
        if len(self.hits) > 20000:                       # bound memory: forget keys that have gone quiet
            for k in [k for k, v in self.hits.items() if not v or now - v[-1] > self.window_s]:
                self.hits.pop(k, None)
        return len(q)


WIN_PRIV_GROUPS = re.compile(r"(?i)^(administrators|domain admins|enterprise admins|schema admins|backup operators|account operators|server operators|remote desktop users|dnsadmins)$")
SUSPICIOUS_PS = re.compile(r"(?i)(invoke-mimikatz|invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient|frombase64string|-enc(odedcommand)?\b|invoke-shellcode|amsiutils|"
                           r"set-mppreference\s+-disable|add-mppreference\s+-exclusion)")
SUSPICIOUS_SERVICE_PATH = re.compile(r"(?i)(\\temp\\|\\appdata\\|\\users\\public\\|cmd(\.exe)?\s+/c|powershell|%comspec%|\\\\[^\\]+\\)")
_NO_IP = ("", "-", "::1", "127.0.0.1", "0.0.0.0", "::")


def _is_private(ip):
    return bool(re.match(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:|fe80:)", ip or "", re.I))


def _win(rule, level, desc, groups, mitre, **extra):
    d = {"rule_id": "sx-win-" + rule, "level": level, "description": desc, "groups": ["windows"] + groups, "mitre": mitre}
    d.update(extra)
    return d


def windows_event_detect(w, tracker=None, now=0.0):
    """Detections for one Windows event. w = the agent's payload['windows']: {channel, event_id, data{allow-listed fields}}. Returns a detection dict (with the
    user / source address to show on the event) or None. Ordinary logons and routine events are not alerts."""
    eid, d, ch = int(w.get("event_id", 0)), w.get("data") or {}, w.get("channel", "")
    user = d.get("TargetUserName") or d.get("SubjectUserName") or ""
    ip = d.get("IpAddress", "")
    ip = "" if ip in _NO_IP else ip
    ctx = {"user": user, "src_ip": ip}
    if ch == "Security":
        if eid == 4625:
            n = tracker.hit("4625|" + (ip or user), now) if tracker else 1
            if tracker and n >= 5 and (n - 5) % 5 == 0:
                return _win("110", 10, "Windows: multiple failed logons (%d in 2 minutes) for %s%s" % (n, user or "?", " from " + ip if ip else ""), ["authentication_failed", "authentication_failures"], ["T1110"], **ctx)
            return _win("100", 5, "Windows: failed logon for %s%s (logon type %s)" % (user or "?", " from " + ip if ip else "", d.get("LogonType", "?")), ["authentication_failed"], ["T1110"], **ctx)
        if eid == 4624 and d.get("LogonType") in ("3", "10") and ip and not _is_private(ip):
            return _win("120", 8, "Windows: remote %s logon for %s from an external address" % ("desktop" if d.get("LogonType") == "10" else "network", user or "?"),
                        ["authentication_success"], ["T1078"] + (["T1021.001"] if d.get("LogonType") == "10" else []), **ctx)
        if eid == 4720:
            return _win("130", 8, "Windows: user account %s created" % (d.get("TargetUserName") or "?"), ["account_changed"], ["T1136.001"], **ctx)
        if eid in (4722, 4724, 4726, 4740):
            nm = {4722: "enabled", 4724: "password reset attempted", 4726: "deleted", 4740: "locked out"}[eid]
            return _win("131", 6 if eid != 4722 else 5, "Windows: user account %s %s" % (d.get("TargetUserName") or "?", nm), ["account_changed"], ["T1098"] if eid != 4740 else ["T1110"], **ctx)
        if eid in (4728, 4732, 4756) and WIN_PRIV_GROUPS.match(d.get("TargetUserName", "")):
            return _win("140", 10, "Windows: member added to the privileged group %s" % d["TargetUserName"], ["account_changed"], ["T1098"], **ctx)
        if eid == 4719:
            return _win("145", 9, "Windows: system audit policy changed", ["policy_changed"], ["T1562.002"], **ctx)
        if eid == 1102:
            return _win("150", 12, "Windows: the Security audit log was cleared", ["log_cleared"], ["T1070.001"], **ctx)
        if eid == 4697:
            bad = bool(SUSPICIOUS_SERVICE_PATH.search(d.get("ServiceFileName", "")))
            return _win("160", 11 if bad else 9, "Windows: service %s installed%s" % (d.get("ServiceName") or "?", " from a suspicious location" if bad else ""), ["service_installed"], ["T1543.003"], **ctx)
        if eid in (4698, 4702):
            return _win("170", 8 if eid == 4698 else 6, "Windows: scheduled task %s %s" % (d.get("TaskName") or "?", "created" if eid == 4698 else "updated"), ["scheduled_task"], ["T1053.005"], **ctx)
    elif ch == "System":
        if eid == 7045:
            bad = bool(SUSPICIOUS_SERVICE_PATH.search(d.get("ImagePath", "")))
            return _win("160", 11 if bad else 9, "Windows: service %s installed%s" % (d.get("ServiceName") or "?", " from a suspicious location" if bad else ""), ["service_installed"], ["T1543.003"], **ctx)
        if eid == 104:
            return _win("150", 12, "Windows: an event log was cleared", ["log_cleared"], ["T1070.001"], **ctx)
    elif ch == "PowerShell":
        if eid == 4104 and SUSPICIOUS_PS.search(d.get("ScriptBlockText", "")):
            return _win("180", 9, "Windows: suspicious PowerShell script block", ["powershell"], ["T1059.001"], **ctx)
    elif ch == "Defender":
        if eid == 1116:
            return _win("190", 10, "Windows: Defender detected %s" % (d.get("Threat Name") or "malware"), ["malware"], ["T1204.002"], **ctx)
        if eid == 1117:
            return _win("191", 6, "Windows: Defender took action against %s" % (d.get("Threat Name") or "malware"), ["malware"], [], **ctx)
        if eid == 5001:
            return _win("192", 11, "Windows: Defender real-time protection was disabled", ["defense_impairment"], ["T1562.001"], **ctx)
        if eid == 5007 and re.search(r"(?i)exclusions", (d.get("New Value", "") + d.get("Old Value", ""))):
            return _win("193", 9, "Windows: Defender exclusion list changed", ["defense_impairment"], ["T1562.001"], **ctx)
    return None


_MAC_AUTH_FAIL = re.compile(r"(?i)(authentication failed for|VerifyPassword failed|Failed SecureToken authentication)")


def macos_log_detect(line, tracker=None, now=0.0):
    """macOS authentication failures that the Wazuh ruleset has no decoder for (opendirectoryd). sshd and sudo lines are handled by the Wazuh rules."""
    m = re.match(r"^\S+\s+\d+\s+\S+\s+\S+\s+opendirectoryd\[\d+\]: (.*)$", line or "")
    if not m or not _MAC_AUTH_FAIL.search(m.group(1)):
        return None
    n = tracker.hit("macos-auth", now) if tracker else 1
    if tracker and n >= 5 and (n - 5) % 5 == 0:
        return {"rule_id": "sx-mac-110", "level": 10, "description": "macOS: multiple authentication failures (%d in 2 minutes)" % n, "groups": ["macos", "authentication_failed", "authentication_failures"], "mitre": ["T1110"]}
    return {"rule_id": "sx-mac-100", "level": 5, "description": "macOS: authentication failure", "groups": ["macos", "authentication_failed"], "mitre": ["T1110"]}


# Sensor and tamper health (Phase 3f, health.py, docs/sensor-health.md): the ONLY two detections that module can raise. Both are about a change seen while the agent kept reporting.
HEALTH_DETECTIONS = {
    "audit_stopped": {"rule_id": "sx-hlth-100", "level": 10, "mitre": ["T1562.001"], "groups": ["agent_health", "audit_tampering_indicator"],
                      "description": "Audit collection stopped on a host whose agent kept reporting: auditd was running and no longer is"},
    "audit_rules_missing": {"rule_id": "sx-hlth-101", "level": 10, "mitre": ["T1562.001"], "groups": ["agent_health", "audit_tampering_indicator"],
                            "description": "Audit rules for the endpoint sensor are no longer loaded on a host whose agent kept reporting"},
}
