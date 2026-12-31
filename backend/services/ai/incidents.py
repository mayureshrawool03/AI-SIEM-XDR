"""Incident correlation, scoring and alert policy (docs/incidents.md). PURE functions: no database, no model, no clock, so every rule is unit-tested.

Everything here is DETERMINISTIC and derived from alerts the platform already stored. Nothing in this module is a model's opinion; the optional model analysis lives in
incident_llm.py and is always labelled separately. Scores are ordering heuristics, not probabilities, and each one returns the reasons that produced it."""
import hashlib
import re
from collections import Counter, defaultdict
from datetime import datetime

SEV = ("low", "medium", "high", "critical")
CONF = ("low", "medium", "high")
KILL_CHAIN = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion", "stealth", "defense-impairment", "credential-access",
              "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact")
DETECTION = {"wazuh-ruleset": "Wazuh rule", "native": "Native rule", "ioc": "Threat intel match", "ai-detector": "AI detector", "ueba": "UEBA anomaly", "custom-rule": "Custom rule"}
LOOPBACK = frozenset(("", "-", "0.0.0.0", "127.0.0.1", "::1", "::"))
WEAK_USERS = frozenset(("", "-", "n/a", "unknown", "(unknown)", "root", "system", "nobody", "daemon", "www-data"))
# Account names attackers GUESS in brute-force attempts and that exist on many hosts. A shared "admin" or "test" says nothing about a shared identity, and linking on it merges
# unrelated attempts into one incident. They stay visible as entities; they just never link alerts by themselves (a real personal account such as "alice" still does).
GUESSED_USERS = frozenset(("admin", "administrator", "test", "test1", "guest", "user", "oracle", "ubuntu", "postgres", "mysql", "ftp", "pi", "ec2-user", "git", "support", "operator",
                           "tomcat", "jenkins", "nagios", "ansible", "vagrant", "centos", "debian", "default", "demo", "info", "webmaster", "service"))
MAX_MEMBERS = 200          # members stored per incident (alert_count still counts all)

_IDENTITY = frozenset(("authentication_failed", "authentication_failures", "authentication_success", "invalid_login", "sshd", "pam", "sudo", "adduser", "account_changed",
                       "win_authentication_failed", "login", "ssh", "su", "passwd"))
_APP = frozenset(("web", "accesslog", "web_scan", "sql_injection", "xss", "nginx", "apache", "appsec", "attack"))
_NET = frozenset(("firewall", "ids", "ips", "suricata", "dns", "network", "scan", "portscan", "connection"))
_CLOUD = frozenset(("docker", "container", "kubernetes", "k8s", "cloud", "aws", "azure", "gcp"))
_ENDPOINT = frozenset(("syscheck", "rootcheck", "fim", "malware", "process", "audit", "sca", "vulnerability-detector", "ossec"))


# ------------------------------------------------------------------ small helpers
def parse_ts(v):
    """ClickHouse 'YYYY-MM-DD HH:MM:SS[.fff]' (UTC) or an ISO string or a datetime -> naive UTC datetime."""
    if isinstance(v, datetime):
        return v.replace(tzinfo=None)
    s = str(v).replace("T", " ").rstrip("Z")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    raise ValueError("unparseable timestamp %r" % (v,))


def fmt_ts(d):
    return d.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (d.microsecond // 1000)


def level_band(level):
    level = int(level or 0)
    return "critical" if level >= 13 else "high" if level >= 10 else "medium" if level >= 7 else "low"


def sev_index(s):
    return SEV.index(s) if s in SEV else 0


def tactic_key(t):
    return re.sub(r"[\s_]+", "-", str(t or "").strip().lower())


def incident_id_for(first_alert_id):
    return "inc-" + hashlib.sha1(str(first_alert_id).encode()).hexdigest()[:12]


# ------------------------------------------------------------------ classification
def categories(a):
    """Which telemetry area an alert comes from, judged only from its own fields. An alert can belong to several. A host log with no more specific signal is 'endpoint'.
    The deployment ingests host-agent logs, file integrity, inventory, container and Kubernetes telemetry; there is no cloud-provider or identity-provider API feed,
    so 'identity' means authentication activity seen in host logs and 'cloud' means containers and Kubernetes."""
    g = set(x.lower() for x in (a.get("groups") or []))
    rid = (a.get("rule_id") or "").lower()
    desc = a.get("description") or ""
    out = set()
    if g & _IDENTITY or (a.get("user") and re.search(r"login|logon|password|authentic|sudo|account|privilege", desc, re.I)):
        out.add("identity")
    if g & _APP:
        out.add("application")
    if g & _NET or (a.get("src_ip") and a.get("dst_ip")) or (a.get("source") == "ioc" and (a.get("src_ip") or a.get("dst_ip"))):
        out.add("network")
    if g & _CLOUD or rid.startswith(("sx-ctr", "sx-k8s")):
        out.add("cloud")
    if g & _ENDPOINT or rid.startswith("sx-fim"):
        out.add("endpoint")
    return sorted(out or {"endpoint"})


def link_keys(a):
    """Entities that connect alerts into one incident. Loopback addresses, generic accounts (root, www-data ...) and commonly guessed names (admin, test, oracle ...) never link anything by themselves.
    The destination address links only for threat-intel matches (where it IS the indicator): otherwise a shared gateway or DNS server would merge unrelated hosts."""
    k = []
    if a.get("asset_id"):
        k.append("host:" + a["asset_id"])
    u = (a.get("user") or "").strip().lower()
    if u not in WEAK_USERS and u not in GUESSED_USERS:
        k.append("user:" + u)
    src = (a.get("src_ip") or "").strip()
    if src not in LOOPBACK:
        k.append("ip:" + src)
    dst = (a.get("dst_ip") or "").strip()
    if a.get("source") == "ioc" and dst not in LOOPBACK:
        k.append("ip:" + dst)
    return k


# ------------------------------------------------------------------ correlation
def cluster(alerts, gap_s=1800, hub_limit=10):
    """Group alerts that share an entity and are close in time. Two alerts join when they share a link key and the later one is within gap_s of the previous alert
    carrying that key. An address or user seen on more than hub_limit different hosts is treated as background and ignored for linking (a scanner hitting the whole
    fleet is its own story, not a reason to merge every host's alerts). Returns lists of alerts, each ordered by time, oldest group first."""
    alerts = sorted(alerts, key=lambda a: (a["_ts"], a["alert_id"]))
    keys = [link_keys(a) for a in alerts]
    spread = defaultdict(set)
    for a, ks in zip(alerts, keys):
        for k in ks:
            spread[k].add(a.get("asset_id") or "")
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    last = {}
    for i, (a, ks) in enumerate(zip(alerts, keys)):
        for k in ks:
            if not k.startswith("host:") and len(spread[k]) > hub_limit:
                continue
            j = last.get(k)
            if j is not None and (a["_ts"] - alerts[j]["_ts"]).total_seconds() <= gap_s:
                ri, rj = find(i), find(j)
                if ri != rj:
                    parent[max(ri, rj)] = min(ri, rj)
            last[k] = i
    groups = defaultdict(list)
    for i, a in enumerate(alerts):
        groups[find(i)].append(a)
    return sorted(groups.values(), key=lambda g: (g[0]["_ts"], g[0]["alert_id"]))


def dedupe(members):
    """Collapse repeated identical detections (same rule, host, user and addresses) into one timeline line with a count and first/last time."""
    by = {}
    for a in members:
        k = (a.get("rule_id"), a.get("asset_id"), a.get("user"), a.get("src_ip"), a.get("dst_ip"))
        g = by.get(k)
        if g is None:
            g = by[k] = {"rule_id": a.get("rule_id"), "asset_id": a.get("asset_id"), "hostname": a.get("hostname") or a.get("asset_id"), "user": a.get("user") or "",
                         "src_ip": a.get("src_ip") or "", "dst_ip": a.get("dst_ip") or "", "description": a.get("description") or "", "level": int(a.get("level") or 0),
                         "source": a.get("source"), "first_ts": a["_ts"], "last_ts": a["_ts"], "count": 0, "alert_ids": [], "categories": categories(a),
                         "mitre_ids": list(a.get("mitre_ids") or []), "mitre_tactics": list(a.get("mitre_tactics") or [])}
        g["count"] += 1
        g["level"] = max(g["level"], int(a.get("level") or 0))
        g["first_ts"] = min(g["first_ts"], a["_ts"])
        g["last_ts"] = max(g["last_ts"], a["_ts"])
        if len(g["alert_ids"]) < 5:
            g["alert_ids"].append(a["alert_id"])
    return sorted(by.values(), key=lambda g: (g["first_ts"], g["rule_id"] or ""))


def match_existing(cluster_alert_ids, membership):
    """membership: {alert_id: incident_id} for alerts already stored. Returns (survivor_id or None, [other incident ids to merge into it]).
    The survivor is the existing incident holding the most of this cluster's alerts (ties: the lexicographically smallest id, which is stable)."""
    c = Counter(membership[i] for i in cluster_alert_ids if i in membership)
    if not c:
        return None, []
    best = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    return best, sorted(i for i in c if i != best)


# ------------------------------------------------------------------ scoring
def score(members):
    """Severity, risk, confidence, stage and the reasons for each, from the member alerts alone.
    Severity starts at the highest alert's band and moves up at most ONE band for progression across several ATT&CK tactics, a threat-intel match corroborated by other
    activity, or the same activity on several hosts. Confidence measures how well independent evidence supports 'something real happened here': corroboration by
    different rules and different telemetry areas raises it; a single alert, or AI-detector alerts alone, lowers it. Neither is a probability."""
    rules = Counter(a.get("rule_id") for a in members)
    cats = Counter(c for a in members for c in categories(a))
    dets = Counter(a.get("source") for a in members)
    tactics = []
    for a in members:
        for t in a.get("mitre_tactics") or []:
            k = tactic_key(t)
            if k and k not in tactics:
                tactics.append(k)
    hosts = sorted(set(a.get("asset_id") for a in members if a.get("asset_id")))
    max_level = max(int(a.get("level") or 0) for a in members)
    base = level_band(max_level)
    reasons = ["highest alert level %d (%s)" % (max_level, base)]
    bump = 0
    if len(tactics) >= 3:
        bump = 1
        reasons.append("activity spans %d ATT&CK tactics (%s), a progression rather than a single event" % (len(tactics), ", ".join(tactics[:5])))
    if dets.get("ioc") and (len(members) > dets["ioc"] or len(cats) > 1):
        bump = 1
        reasons.append("a threat-intel indicator match is corroborated by other activity")
    if len(hosts) >= 3 and sev_index(base) >= 1:
        bump = 1
        reasons.append("related activity on %d hosts (possible spread)" % len(hosts))
    severity = SEV[min(3, sev_index(base) + bump)]
    n_rules = len(rules)
    risk = max_level * 5 + 6 * min(4, n_rules - 1) + 5 * min(3, len(cats) - 1) + (10 if bump else 0)
    risk = int(max(1, min(100, risk)))
    conf = 20
    c_reasons = []
    if n_rules > 1:
        conf += 15 * min(2, n_rules - 1)
        c_reasons.append("%d different rules fired" % n_rules)
    if len(cats) > 1:
        conf += 10 * min(2, len(cats) - 1)
        c_reasons.append("evidence from %d telemetry areas (%s)" % (len(cats), ", ".join(sorted(cats))))
    if dets.get("ioc"):
        conf += 20
        c_reasons.append("matches a threat-intel indicator")
    if len(tactics) >= 3:
        conf += 10
        c_reasons.append("multiple ATT&CK tactics")
    if len(members) >= 5:
        conf += 5
        c_reasons.append("%d alerts, so it is persistent rather than a one-off" % len(members))
    if dets and set(dets) <= {"ai-detector", "ueba"}:
        conf -= 15
        c_reasons.append("only AI-detector / UEBA findings, which are unconfirmed statistical judgements about unusual behaviour (reduces confidence)")
    if len(members) == 1:
        conf -= 10
        c_reasons.append("a single alert (reduces confidence)")
    conf = int(max(5, min(95, conf)))
    cband = "high" if conf >= 70 else "medium" if conf >= 40 else "low"
    stage = ""
    for t in tactics:
        if t in KILL_CHAIN and (not stage or KILL_CHAIN.index(t) > KILL_CHAIN.index(stage)):
            stage = t
    return {"severity": severity, "base_severity": base, "risk_score": risk, "confidence": cband, "confidence_score": conf, "stage": stage, "tactics": tactics,
            "categories": sorted(cats), "detections": sorted(DETECTION.get(d, d or "?") for d in dets), "rules": sorted(r for r in rules if r), "hosts": hosts,
            "severity_reasons": reasons, "confidence_reasons": c_reasons or ["no corroborating evidence beyond the alert itself"]}


def entities(members):
    """Affected hosts / users / addresses / processes, observed in the member alerts (ordered by how many alerts mention them)."""
    def top(vals, n=10):
        return [v for v, _ in Counter(v for v in vals if v and v not in LOOPBACK).most_common(n)]
    hosts = {}
    for a in members:
        if a.get("asset_id"):
            hosts[a["asset_id"]] = a.get("hostname") or a["asset_id"]
    return {"hosts": [{"asset_id": k, "hostname": v} for k, v in hosts.items()][:20], "users": top(a.get("user") for a in members),
            "src_ips": top(a.get("src_ip") for a in members), "dst_ips": top(a.get("dst_ip") for a in members), "processes": top((a.get("process") for a in members), 6)}


def title_for(members, sc, ents):
    top = sorted(members, key=lambda a: (-int(a.get("level") or 0), a["_ts"]))[0]
    where = (ents["hosts"][0]["hostname"] if ents["hosts"] else "") or (ents["src_ips"][0] if ents["src_ips"] else "")
    t = (top.get("description") or top.get("rule_id") or "Security activity").strip()
    t = t[:90]
    if where:
        t += " on " + where
    n = len(members) - 1
    return (t + " (+%d related alert%s)" % (n, "" if n == 1 else "s")) if n > 0 else t


# ------------------------------------------------------------------ alert policy
def alert_decision(sc, prior, cfg):
    """Create or update an incident ALERT only when BOTH configurable thresholds are met. One alert per incident: later evidence updates it, it never duplicates.
    prior: {state, severity, confidence, alert_count}; cfg: min_severity, min_confidence, update_min_new. Returns (new_state, reason)."""
    meets_sev = sev_index(sc["severity"]) >= sev_index(cfg["min_severity"])
    meets_conf = CONF.index(sc["confidence"]) >= CONF.index(cfg["min_confidence"])
    if not (meets_sev and meets_conf):
        why = []
        if not meets_sev:
            why.append("severity %s is below the %s threshold" % (sc["severity"], cfg["min_severity"]))
        if not meets_conf:
            why.append("confidence %s is below the %s threshold" % (sc["confidence"], cfg["min_confidence"]))
        return prior.get("state") or "none", "; ".join(why)
    if prior.get("state") in ("raised", "updated"):
        grew = sc.get("alert_count", 0) - int(prior.get("alert_count") or 0)
        if sev_index(sc["severity"]) > sev_index(prior.get("severity")) or CONF.index(sc["confidence"]) > CONF.index(prior.get("confidence") or "low") or grew >= cfg["update_min_new"]:
            return "updated", "new evidence: severity/confidence rose or %d more alerts" % max(0, grew)
        return prior["state"], "no material change since the last alert update"
    return "raised", "severity %s and confidence %s meet the thresholds (%s / %s)" % (sc["severity"], sc["confidence"], cfg["min_severity"], cfg["min_confidence"])


def alert_payload(inc, members_dedup):
    """The content of an incident alert: concise, evidence-backed, and the next step is a RECOMMENDATION for an analyst, never an action the system takes."""
    ev = [{"alert_id": g["alert_ids"][0], "rule_id": g["rule_id"], "host": g["hostname"], "count": g["count"], "first": fmt_ts(g["first_ts"]), "last": fmt_ts(g["last_ts"])} for g in
          sorted(members_dedup, key=lambda g: -g["level"])[:5]]
    return {"title": inc["title"], "severity": inc["severity"], "confidence": inc["confidence"], "affected": inc["detail"]["entities"], "evidence": ev,
            "rationale": inc["detail"]["severity_reasons"] + inc["detail"]["confidence_reasons"], "next_step": inc["detail"]["guidance"]["investigate"][0] if inc["detail"]["guidance"]["investigate"] else "Review the incident timeline."}


# ------------------------------------------------------------------ analyst feedback -> prioritisation
def feedback_factor(confirmed, dismissed, min_samples=5):
    """Bounded multiplier for ordering incidents that involve a rule, from how analysts handled past incidents with it. Below min_samples it is exactly 1.0 (no learning from
    noise). It reorders the queue and explains itself; it never hides an incident, never changes severity or confidence and never suppresses an alert."""
    n = confirmed + dismissed
    if n < min_samples:
        return 1.0
    return round(max(0.6, min(1.4, 1.0 + 0.5 * (confirmed - dismissed) / (n + 5.0))), 3)


# ------------------------------------------------------------------ asset criticality (docs/assets.md)
CRIT_ORDER = ("low", "normal", "high", "critical")
CRIT_FACTOR = {"low": 0.9, "normal": 1.0, "high": 1.15, "critical": 1.3}


def apply_criticality(priority, ctx):
    """A bounded factor on PRIORITY only: it orders the queue and explains itself, and never changes severity, confidence, risk or any alert. `ctx` lists the affected hosts whose criticality an
    administrator has set ([{asset_id, hostname, criticality, ...}]); a host nobody has classified has no effect (unknown is not 'normal'). The highest factor among the hosts wins; the priority is
    lowered (x0.9) only when EVERY classified affected host is 'low'. Returns (priority, [explanations])."""
    fs = [(CRIT_FACTOR[c["criticality"]], c) for c in ctx if c.get("criticality") in CRIT_FACTOR]
    if not fs:
        return priority, []
    up = max(f for f, _ in fs)
    if up > 1.0:
        f, c = max(fs, key=lambda x: x[0])
        note = "host %s is marked %s criticality, so its priority is raised x%.2f" % (c.get("hostname") or c.get("asset_id"), c["criticality"], f)
    elif all(f < 1.0 for f, _ in fs):
        f, note = 0.9, "every classified affected host is marked low criticality, so its priority is lowered x0.90"
    else:
        return priority, []
    return int(round(max(1, min(100, priority * f)))), [note]


def top_criticality(ctx):
    """The highest criticality among the affected hosts ('' when none is classified)."""
    best = ""
    for c in ctx:
        k = c.get("criticality")
        if k in CRIT_ORDER and (not best or CRIT_ORDER.index(k) > CRIT_ORDER.index(best)):
            best = k
    return best


def priority(risk_score, rules, stats, min_samples=5):
    """Priority = risk x the mean factor of the incident's rules. Returns (priority, [explanations])."""
    fs, notes = [], []
    for r in rules:
        c, d = stats.get(r, (0, 0))
        f = feedback_factor(c, d, min_samples)
        fs.append(f)
        if f != 1.0:
            notes.append("rule %s: analysts confirmed %d and dismissed %d past incidents, so its priority is %s" % (r, c, d, "raised x%.2f" % f if f > 1 else "lowered x%.2f" % f))
    mean = sum(fs) / len(fs) if fs else 1.0
    return int(round(max(1, min(100, risk_score * mean)))), notes


# ------------------------------------------------------------------ deterministic guidance (generic, rule-based; clearly not the model)
IMPACT = {
    "reconnaissance": "the environment is being probed; this evidence shows no access gained",
    "initial-access": "an outside party may have gained a foothold",
    "execution": "unexpected code may have run on the affected hosts",
    "persistence": "an attacker may be able to keep access after a reboot or password change",
    "privilege-escalation": "an account may have more privileges than intended",
    "defense-evasion": "logging or protections on the affected hosts may have been weakened",
    "credential-access": "credentials of the affected accounts may be exposed or guessable",
    "discovery": "the actor may be mapping the environment for a next step",
    "lateral-movement": "the activity may extend to other hosts or accounts",
    "collection": "data may have been gathered for removal",
    "command-and-control": "a host may be communicating with an external controller",
    "exfiltration": "data may have left the environment",
    "impact": "availability or integrity of affected systems may be affected",
}
_GUIDE = {
    "identity": (["Review the failed and successful logins for the affected accounts around the alert times", "Check whether the source addresses belong to known users, VPN or admin networks"],
                 ["If a compromised account is confirmed, an authorized admin may consider disabling it or forcing a password reset"], ["Reset credentials and review recent privilege or group changes for the affected accounts"]),
    "network": (["Review connections to and from the listed addresses in the same period", "Check the addresses against your asset inventory and threat intelligence"],
                ["If the address is confirmed malicious, an authorized analyst may consider a firewall block after checking it is not a business partner or scanner"], ["Review perimeter rules for the ports involved"]),
    "endpoint": (["Review the process and file-integrity changes on the affected hosts", "Compare changed files against expected change windows and deployments"],
                 ["If a host is confirmed compromised, an authorized analyst may consider isolating it after checking what it serves"], ["Restore changed files from a trusted source and re-baseline once verified"]),
    "application": (["Review the web or application logs for the requests that triggered the alerts", "Check whether the paths, parameters or clients are expected"],
                    ["If an attack on the application is confirmed, an authorized analyst may consider a WAF rule or rate limit after checking legitimate traffic"], ["Patch or reconfigure the targeted application and review error logs for successful requests"]),
    "cloud": (["Review the container or Kubernetes events for the affected workload", "Check the image, user and commands against what the deployment expects"],
              ["If a workload is confirmed compromised, an authorized analyst may consider stopping it after checking dependent services"], ["Rebuild from a trusted image and rotate any credentials the workload could read"]),
}


def guidance(cats, stage):
    """Generic, rule-based next steps by telemetry area. Every contain step is a recommendation for an authorized analyst to weigh; none is performed by this system."""
    inv, con, rem = [], [], []
    for c in cats:
        a = _GUIDE.get(c)
        if a:
            inv += a[0]
            con += a[1]
            rem += a[2]
    if stage in ("lateral-movement", "exfiltration"):
        inv.append("Check other hosts that talk to the affected hosts for the same indicators")
    seen = set()

    def uniq(xs):
        return [x for x in xs if not (x in seen or seen.add(x))]
    return {"investigate": uniq(inv)[:5], "contain": uniq(con)[:3], "remediate": uniq(rem)[:3],
            "verify_before_disruptive_action": ["Confirm the activity is not an authorized scan, deployment, backup or admin task", "Confirm the affected asset's role and what depends on it",
                                                "Confirm the evidence above is current: look for newer alerts in this incident"],
            "note": "Generic guidance from the telemetry areas involved. It is not model output and not a finding about this specific incident."}
