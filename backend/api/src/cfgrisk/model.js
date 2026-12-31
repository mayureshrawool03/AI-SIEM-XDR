'use strict';
// Server Configuration Risk (docs/config-risk.md). PURE: no database, no network, no clock except the `now` argument. The same input always gives the same output.
//
// What this is: a configuration RISK ASSESSMENT built from evidence the platform already stores. It is not proof that a host is exploitable or compromised, and a model never
// assigns or changes a score. Honesty rules everything below follows:
//   * only a check that FAILED on fresh evidence adds to the score. A check that could not run, whose evidence is old, or whose source sent nothing adds NOTHING and is listed
//     separately ("checks that could not run"). Missing telemetry is never read as a vulnerable configuration, and never as a clean one.
//   * coverage is its own figure: it says how much of what could be checked was checked recently, and the score is then a lower bound.
//   * one underlying issue counts once, however many records describe it (dedupe by issue key).
const crypto = require('crypto');
const M = require('../recommend/model');
const P = require('../configcheck/playbooks');
const VF = require('../recommend/vulnfindings');
const SRC = require('../configcheck/sources.json');

const METHOD = {
  version: '1.0',
  statement: 'A configuration risk assessment from stored evidence. It is not a guarantee that a host can be exploited or has been compromised, and it is not a vulnerability scan of everything on the host.',
  scale: '0 to 100. 0 = nothing failing in the evidence that was checked. Higher = more, or more severe, confirmed problems. The score is capped at 100.',
  formula: 'host score = min(100, round(sum of finding points) x criticality factor).  finding points = severity points x confidence factor x exploitability factor.',
  severity_points: { critical: 40, high: 25, medium: 12, low: 5 },
  confidence: { misconfiguration: 1.0, policy_deviation: 0.6, vulnerability: 0.8 },
  confidence_why: {
    misconfiguration: 'a scan of this host read the setting and it failed the check (1.0)',
    policy_deviation: 'a listener is bound beyond loopback and the port policy rates it risky or sensitive; firewalls and NAT are not known, so reachability is not shown (0.6)',
    vulnerability: 'a package on the host matches a known vulnerability by name and version; vendor back-ports and mitigations are not known (0.8)',
  },
  exploitability: { exploit_known: 1.3, listening: 1.15, none: 1.0 },
  exploitability_why: { exploit_known: 'the vulnerability feed marks a public exploit as known (x1.3)', listening: 'a process with the package name is listening on this host (x1.15; name match only)', none: 'no extra context (x1.0)' },
  criticality: { low: 0.8, normal: 1.0, high: 1.15, critical: 1.3 },
  criticality_why: 'applied only when an administrator set the host\'s criticality. A host with none set is scored as 1.0; criticality is never assumed.',
  levels: [['critical', 70], ['high', 40], ['medium', 15], ['low', 1], ['none', 0]],
  stale_hours: { config: 48, software: 48, ports: 24, agent: 1 },
  not_counted: 'A check that is stale, not evaluated, unsupported or from a source that sent nothing contributes 0 and lowers coverage and confidence.',
};
const LEVELS = ['critical', 'high', 'medium', 'low', 'none'];
const levelOf = (score) => { for (const [name, min] of METHOD.levels) if (score >= min) return name; return 'none'; };

const CATEGORIES = {
  exposed_services: { label: 'Exposed services and ports', source: 'Listening-port snapshot + port policy; Windows SMB1 check' },
  permissions: { label: 'Insecure permissions', source: 'Configuration scan (only /etc/shadow mode is read)' },
  updates: { label: 'Missing security updates', source: 'Software inventory matched to the vulnerability feed' },
  authentication: { label: 'Weak authentication settings', source: 'Configuration scan (SSH empty passwords and root login; Windows RDP NLA and UAC)' },
  firewall: { label: 'Firewall and network controls', source: 'Configuration scan (Windows Firewall profiles only)' },
  logging: { label: 'Logging and monitoring', source: 'Agent heartbeat (which collectors the agent reports)' },
  encryption: { label: 'Encryption', source: 'Agent heartbeat (whether the agent sends over TLS)' },
  hardening: { label: 'Operating-system hardening', source: 'Configuration scan (Linux kernel settings)' },
  agent_health: { label: 'Agent health', source: 'Agent heartbeat' },
};
// categories nobody can say anything about with the telemetry that exists today: shown as "not collected", never as passing
const NOT_COLLECTED = [
  ['Password policy, account lockout, MFA', 'The agent does not read password or lockout policy, or MFA settings.'],
  ['Disk and data-at-rest encryption', 'The agent does not read disk encryption state.'],
  ['TLS configuration of the services a host runs', 'Only whether the agent itself sends over TLS is known.'],
  ['Linux host firewall state', 'No Linux firewall (iptables, nftables, ufw, firewalld) setting is read.'],
  ['Operating-system patch level beyond package vulnerabilities', 'Pending OS updates are not read; only installed packages matched to the vulnerability feed.'],
  ['File and directory permissions other than /etc/shadow', 'No other path\'s permissions are read.'],
  ['Audit, logging and retention daemon configuration', 'Whether auditd, rsyslog or Windows auditing policy is set up is not read (the agent reports which of its own collectors run).'],
  ['macOS configuration', 'No macOS configuration checks exist; macOS hosts get only ports, vulnerabilities and agent health.'],
];

// config-scan check -> category. A check not listed is "hardening".
const CHECK_CATEGORY = { 'LNX-SSH-001': 'authentication', 'LNX-SSH-002': 'authentication', 'LNX-PERM-001': 'permissions', 'WIN-CFG-001': 'exposed_services', 'WIN-CFG-002': 'authentication', 'WIN-CFG-003': 'authentication',
  'WIN-CFG-004': 'firewall', 'WIN-CFG-005': 'firewall', 'WIN-CFG-006': 'firewall' };
// port -> official source key (configcheck/sources.json) and the OS family it applies to. Nothing else is cited for a port: no URL is made up.
const PORT_DOCS = { 22: ['sshd', 'linux'], 3389: ['ms_nla', 'windows'], 445: ['ms_smb1', 'windows'], 139: ['ms_smb1', 'windows'], 2375: ['docker_security', ''], 2376: ['docker_security', ''] };

const STATUS = {
  open: ['Open', 'Fresh evidence shows the problem. It counts toward the score.'],
  stale: ['Evidence is old', 'It failed once, but the host has not been checked again recently. Its current state is not known; it is NOT counted.'],
  not_evaluated: ['Could not be evaluated', 'The latest scan could not evaluate this check. Not counted, not treated as a pass.'],
  unverifiable: ['Cannot be verified now', 'The later evidence needed to decide could not be read. Not counted.'],
  no_telemetry: ['No telemetry', 'The source that would answer this sent nothing (or is not supported on this host). Not counted.'],
  unsupported: ['Not supported here', 'This check does not exist for this operating system.'],
};
const KINDS = { misconfiguration: 'Confirmed misconfiguration', policy_deviation: 'Policy deviation', vulnerability: 'Vulnerability finding', telemetry: 'Check that could not run' };

const sev = (s) => (METHOD.severity_points[s] ? s : 'medium');
const ms = (t) => { const v = M.dbMs(t); return v === null ? 0 : v; };
const ageH = (t, now) => { const v = ms(t); return v ? Math.max(0, (now - v) / 3600000) : Infinity; };
const idOf = (key) => 'CRK-' + crypto.createHash('sha256').update(key).digest('hex').slice(0, 20);
const osFamily = (name) => { const s = String(name || ''); return /windows/i.test(s) ? 'windows' : /mac ?os|darwin/i.test(s) ? 'macos' : /linux|ubuntu|debian|centos|red ?hat|rhel|rocky|alma|suse|fedora|amazon|oracle|alpine|arch/i.test(s) ? 'linux' : 'unknown'; };

/** the points one finding adds. Pure arithmetic on the tables above. Returns { points, parts } so the page can show every factor */
function pointsOf(f) {
  const base = METHOD.severity_points[f.severity] || METHOD.severity_points.medium; const conf = METHOD.confidence[f.kind] || 1;
  const ex = f.exploit_known ? 'exploit_known' : f.listening ? 'listening' : 'none'; const exf = METHOD.exploitability[ex];
  return { points: Math.round(base * conf * exf * 100) / 100, parts: { severity: f.severity, severity_points: base, confidence_factor: conf, confidence_basis: METHOD.confidence_why[f.kind] || '', exploitability: ex, exploitability_factor: exf, exploitability_basis: METHOD.exploitability_why[ex] } };
}

const hostRef = (h) => ({ asset_id: h.asset_id, host: h.hostname || h.asset_id });
function base(h, fields) {
  const key = fields.issue_key;
  return { id: idOf(key), counts: false, status: 'open', exploit_known: false, listening: false, docs: [], links: [], limitations: [], ...hostRef(h), ...fields };
}

// ------------------------------------------------------------------ one source -> findings. Each returns { findings, notRun }
/** server configuration scan: only Linux and Windows server checks. `cfg` = the config findings of configcheck/findings.js */
function fromConfig(h, cfgFindings) {
  const findings = []; const notRun = [];
  for (const f of cfgFindings) {
    if (f.scope !== 'server' || f.state === 'verified_fixed') continue;
    const category = CHECK_CATEGORY[f.check_id] || 'hardening';
    const common = { issue_key: `cfg:${f.asset_id}:${f.check_id}`, category, check_id: f.check_id, title: f.title, severity: sev(f.severity), observed: f.observed, expected: f.expected, setting: f.setting || '',
      evidence_source: 'Configuration scan (agent)' + (f.setting_file ? `, read from ${f.setting_file}` : ''), last_checked: f.last_observed || f.last_failed, first_seen: f.first_seen, config_finding_id: f.id,
      exploitability: 'Context: this setting makes an attack easier if an attacker can already reach the host; it is not an exploit by itself.', os: f.os };
    if (f.state === 'failing') findings.push(base(h, { ...common, kind: 'misconfiguration', status: 'open', counts: true, confidence: { level: f.os && f.os.verified ? 'high' : 'medium', text: 'A scan read this setting and it failed the check.', limitations: f.os && f.os.verified ? [] : ['The operating system was not verified by the scan, so no change command is offered.'] } }));
    else notRun.push(base(h, { ...common, kind: 'telemetry', status: f.state === 'not_evaluated' ? 'not_evaluated' : f.state === 'stale' ? 'stale' : 'unverifiable',
      confidence: { level: 'none', text: f.state_text, limitations: [f.state_text] } }));
  }
  return { findings, notRun };
}

/** listening ports: a listener bound beyond loopback that the port policy rates risky (high) or sensitive/review (medium). An 'unknown' verdict is the POLICY having no opinion: not a finding */
function fromPorts(h, listeners, fam) {
  const findings = [];
  for (const l of listeners) {
    if (l.exposure === 'localhost' || !['risky', 'review'].includes(l.verdict)) continue;
    const docs = PORT_DOCS[l.port]; const useDoc = docs && (!docs[1] || docs[1] === fam);
    findings.push(base(h, { issue_key: `port:${l.asset_id}:${l.port}/${String(l.proto).replace(/6$/, '')}`, category: 'exposed_services', kind: 'policy_deviation', check_id: `PORT-${l.port}`,
      title: `${l.service || 'Service'} listens beyond loopback on ${l.port}/${String(l.proto).replace(/6$/, '')}`, severity: l.verdict === 'risky' ? 'high' : 'medium', counts: true,
      observed: `${l.process || (l.processes || [])[0] || 'unmapped process'} on ${(l.binds || [l.ip]).join(', ')}:${l.port}`, expected: l.verdict === 'risky' ? 'Not listening, or restricted to a private network' : 'Restricted to the networks that need it',
      evidence_source: 'Listening-port snapshot (agent) assessed by the port policy', last_checked: l.ts, why: l.why, action: l.recommendation, policy_rule: l.policy && l.policy.rule,
      exploitability: 'Context: bound beyond loopback. Firewalls, NAT and network paths are not known, so this does not show the port is reachable from the internet.',
      confidence: { level: 'medium', text: 'The listener is observed; the policy decides it is undesirable.', limitations: ['Reachability is not known (firewalls and NAT are not visible to the agent).', 'The policy, not a scan of the service, decides this verdict.'] },
      doc_keys: useDoc ? [docs[0]] : [], port: l.port, listening: false }));
  }
  return { findings, notRun: [] };
}

/** vulnerability findings, one per host and package (the CVEs of a package are one issue: fixing the package fixes them all) */
function fromVulns(h, rows, listeners, softwareAgeH) {
  const by = new Map();
  for (const r of rows) {
    if (r.scope && r.scope !== 'host') continue;
    if (r.manual_status && !['open', 'in_progress', 'acknowledged'].includes(r.manual_status)) continue;
    const k = r.package; const g = by.get(k) || { package: k, cves: [], severity: 'low', exploit: false, fixed: '', installed: r.installed, cvss: 0, last_seen: '' };
    g.cves.push(r.cve_id); if (M.rankSev(r.severity) < M.rankSev(g.severity)) g.severity = r.severity; if (Number(r.exploit_known)) g.exploit = true; if (r.fixed_version && !g.fixed) g.fixed = r.fixed_version;
    g.cvss = Math.max(g.cvss, Number(r.cvss) || 0); if (String(r.last_seen) > g.last_seen) g.last_seen = String(r.last_seen); by.set(k, g);
  }
  const findings = []; const notRun = [];
  for (const g of by.values()) {
    const exposure = VF.exposureOf(g.package, h.asset_id, 'host', listeners);
    const cves = [...new Set(g.cves)].sort();
    const stale = softwareAgeH > METHOD.stale_hours.software;
    const f = base(h, { issue_key: `pkg:${h.asset_id}:${g.package}`, category: 'updates', kind: stale ? 'telemetry' : 'vulnerability', check_id: 'VULN-PACKAGE', title: `${g.package} ${g.installed} has ${cves.length} known ${cves.length === 1 ? 'vulnerability' : 'vulnerabilities'}`,
      severity: sev(g.severity), counts: !stale, status: stale ? 'stale' : 'open', exploit_known: g.exploit && !stale, listening: exposure.state === 'listening' && !stale,
      observed: `${g.package} ${g.installed}`, expected: g.fixed ? `${g.package} ${g.fixed} or later` : 'No fixed version is recorded in the feed', evidence_source: 'Software inventory (agent) matched to the vulnerability feed',
      last_checked: g.last_seen, cves, cve_count: cves.length, cvss: g.cvss || null, fixed_version: g.fixed, exposure: exposure.state, exposure_text: exposure.text,
      exploitability: g.exploit ? 'A public exploit is recorded as known in the feed. That does not show it works against this host.' : exposure.state === 'listening' ? 'A process with the package name is listening on this host (name match only).' : 'No exploit is recorded as known.',
      confidence: { level: stale ? 'none' : 'medium', text: stale ? 'The host\'s software inventory is old, so the package may already have been updated.' : 'Name and version match; vendor back-ports and mitigations are not known.',
        limitations: stale ? ['The software inventory is older than ' + METHOD.stale_hours.software + ' hours.'] : ['A distribution may have back-ported the fix without changing the version.'] } });
    (stale ? notRun : findings).push(f);
  }
  return { findings, notRun };
}

/** the agent's own report: a failed encryption or collector fact is a finding; silence is a coverage gap, not a finding */
function fromAgent(h, ag, now) {
  const findings = []; const notRun = [];
  const common = { evidence_source: 'Agent heartbeat', severity: 'medium' };
  if (!ag) { notRun.push(base(h, { ...common, issue_key: `agent:${h.asset_id}:report`, category: 'agent_health', kind: 'telemetry', check_id: 'AGT-REPORT', title: 'No agent status stored for this host', status: 'no_telemetry', observed: 'Nothing stored', expected: 'A recent heartbeat',
    last_checked: '', confidence: { level: 'none', text: 'Nothing is stored.', limitations: ['Migration 022 may be missing, or the host never reported.'] } })); return { findings, notRun }; }
  const age = ageH(ag.reported_at, now);
  if (age > METHOD.stale_hours.agent) {
    notRun.push(base(h, { ...common, issue_key: `agent:${h.asset_id}:silent`, category: 'agent_health', kind: 'telemetry', check_id: 'AGT-SILENT', title: 'The agent has not reported recently', status: 'stale', observed: `Last heartbeat ${Number.isFinite(age) ? Math.round(age) + ' h ago' : 'never'}`,
      expected: 'A heartbeat within the last hour', last_checked: ag.reported_at, confidence: { level: 'none', text: 'Everything below is only as current as the last heartbeat.', limitations: ['The host may be off, asleep, offline, or the agent stopped.'] } }));
    return { findings, notRun };                // a silent agent: nothing it said last is current
  }
  if (Number(ag.has_tls) === 1 && Number(ag.tls_enabled) === 0) findings.push(base(h, { ...common, issue_key: `agent:${h.asset_id}:tls`, category: 'encryption', kind: 'misconfiguration', check_id: 'AGT-TLS', title: 'The agent has no secure transport and sends nothing',
    severity: 'high', counts: true, observed: 'tls.enabled = false (spool-only mode)', expected: 'TLS 1.2+ with certificate checks', last_checked: ag.reported_at, exploitability: 'Context: this is a monitoring gap (the host is not reporting), not an attack path.',
    confidence: { level: 'high', text: 'The agent reported it itself.', limitations: [] } }));
  if (Number(ag.has_collectors) === 1 && (!ag.collectors || !ag.collectors.length)) findings.push(base(h, { ...common, issue_key: `agent:${h.asset_id}:collectors`, category: 'logging', kind: 'misconfiguration', check_id: 'AGT-COLL', title: 'The agent reports that no collector is enabled',
    severity: 'medium', counts: true, observed: 'collectors = []', expected: 'Log, file-integrity and inventory collectors enabled', last_checked: ag.reported_at, exploitability: 'Context: this is a monitoring gap, not an attack path.',
    confidence: { level: 'high', text: 'The agent reported it itself.', limitations: ['An enabled collector is not proof that it works: see System Logs for source health.'] } }));
  return { findings, notRun };
}

/** the same issue reported twice counts once: the strongest record is kept, the others are named in also_reported_by */
function dedupe(list) {
  const by = new Map();
  for (const f of list) {
    const cur = by.get(f.issue_key);
    if (!cur) { by.set(f.issue_key, { ...f, also_reported_by: [] }); continue; }
    const [keep, drop] = pointsOf(f).points > pointsOf(cur).points || (pointsOf(f).points === pointsOf(cur).points && f.id < cur.id) ? [f, cur] : [cur, f];
    by.set(f.issue_key, { ...keep, also_reported_by: [...(cur.also_reported_by || []), drop.evidence_source].filter((x, i, a) => a.indexOf(x) === i && x !== keep.evidence_source) });
  }
  return [...by.values()];
}

/** -> a host's score and exactly which findings made it */
function scoreHost(findings, criticality = '') {
  const counted = dedupe(findings.filter((f) => f.counts)); const contributions = counted.map((f) => ({ id: f.id, title: f.title, category: f.category, kind: f.kind, ...pointsOf(f) })).sort((a, b) => b.points - a.points || a.id.localeCompare(b.id));
  const sum = contributions.reduce((a, c) => a + c.points, 0); const factor = METHOD.criticality[criticality] || 1;
  const baseScore = Math.min(100, Math.round(sum)); const score = Math.min(100, Math.round(sum * factor));
  return { score, base_score: baseScore, points_total: Math.round(sum * 100) / 100, criticality_factor: factor, criticality: criticality || '', contributions };
}

/** coverage of one host: which sources were checked recently. `unsupported` is not held against the host */
function coverageOf(h, ctx, now) {
  const fam = osFamily(h.os_name); const src = (id, label, state, at, detail) => ({ id, label, state, at: at || '', detail });
  const hrs = METHOD.stale_hours; const out = [];
  const cfgAt = ctx.configAt.get(h.asset_id); const cfgAge = ageH(cfgAt, now);
  out.push(ctx.configReadable === false ? src('config', 'Configuration scan', 'unavailable', '', 'The stored scan results could not be read.')
    : fam !== 'linux' && fam !== 'windows' ? src('config', 'Configuration scan', 'unsupported', '', 'Configuration checks exist for Linux and Windows servers only.')
    : !cfgAt ? src('config', 'Configuration scan', 'none', '', 'No scan result is stored for this host (needs agent 1.5.0 or later).')
    : src('config', 'Configuration scan', cfgAge > hrs.config ? 'stale' : 'fresh', cfgAt, cfgAge > hrs.config ? 'The newest scan is older than ' + hrs.config + ' hours.' : 'Scanned recently.'));
  const pAt = ctx.portAt.get(h.asset_id);
  out.push(ctx.portsReadable === false ? src('ports', 'Listening ports', 'unavailable', '', 'The listener data could not be read.') : !pAt ? src('ports', 'Listening ports', 'none', '', 'No listener snapshot in the last 24 hours.')
    : src('ports', 'Listening ports', ageH(pAt, now) > hrs.ports ? 'stale' : 'fresh', pAt, 'Snapshot received.'));
  const sAt = ctx.softwareAt.get(h.asset_id);
  out.push(ctx.vulnReadable === false ? src('software', 'Software inventory', 'unavailable', '', 'The vulnerability data could not be read.') : !sAt ? src('software', 'Software inventory', 'none', '', 'No software inventory is stored for this host.')
    : src('software', 'Software inventory', ageH(sAt, now) > hrs.software ? 'stale' : 'fresh', sAt, 'Inventory received.'));
  const ag = ctx.agents.get(h.asset_id); const aAge = ag ? ageH(ag.reported_at, now) : Infinity;
  out.push(ctx.agentsReadable === false ? src('agent', 'Agent heartbeat', 'unavailable', '', 'The agent status could not be read.') : !ag ? src('agent', 'Agent heartbeat', 'none', '', 'No agent status is stored.')
    : src('agent', 'Agent heartbeat', aAge > hrs.agent ? 'stale' : 'fresh', ag.reported_at, aAge > hrs.agent ? 'The agent has not reported for over an hour.' : 'Reporting.'));
  const applicable = out.filter((s) => s.state !== 'unsupported'); const fresh = applicable.filter((s) => s.state === 'fresh').length;
  const pct = applicable.length ? Math.round((fresh / applicable.length) * 100) : 0;
  return { sources: out, fresh, applicable: applicable.length, percent: pct, confidence: pct === 100 ? 'high' : pct >= 50 ? 'partial' : 'low' };
}

/** ctx: { hosts, attrs: Map, configFindings, configAt: Map, configReadable, portRows, portAt, portsReadable, vulnRows, softwareAt, vulnReadable, agents: Map, agentsReadable }. -> the whole assessment */
function assemble(ctx, now = Date.now()) {
  const cfgBy = group(ctx.configFindings, (f) => f.asset_id); const portBy = group(ctx.portRows, (l) => l.asset_id); const vulnBy = group(ctx.vulnRows, (r) => r.asset_id);
  const hosts = []; const findings = []; const notRun = [];
  for (const h of ctx.hosts) {
    const fam = osFamily(h.os_name); const attr = ctx.attrs.get(h.asset_id) || {}; const parts = [];
    const cov = coverageOf(h, ctx, now); const ports = portBy.get(h.asset_id) || []; const swAge = ageH(ctx.softwareAt.get(h.asset_id), now);
    if (ctx.configReadable !== false) parts.push(fromConfig(h, cfgBy.get(h.asset_id) || []));
    if (ctx.portsReadable !== false) parts.push(fromPorts(h, ports, fam));
    // the exposure check wants one row per listening PROCESS name (a consolidated listener can carry several)
    const procRows = ports.flatMap((l) => (l.processes && l.processes.length ? l.processes : [l.process || '']).map((p) => ({ asset_id: l.asset_id, process: p, port: l.port, proto: l.proto })));
    if (ctx.vulnReadable !== false) parts.push(fromVulns(h, vulnBy.get(h.asset_id) || [], ctx.portsReadable === false || !ctx.portAt.get(h.asset_id) ? null : procRows, swAge));
    if (ctx.agentsReadable !== false) parts.push(fromAgent(h, ctx.agents.get(h.asset_id), now));
    const mine = dedupe(parts.flatMap((p) => p.findings).map((f) => ({ ...f, criticality: attr.criticality || '', environment: attr.environment || '' })));
    const mineNot = dedupe(parts.flatMap((p) => p.notRun).map((f) => ({ ...f, criticality: attr.criticality || '', environment: attr.environment || '' })));
    for (const s of cov.sources) if (['none', 'unavailable'].includes(s.state) && s.id !== 'agent') mineNot.push(base(h, { issue_key: `cov:${h.asset_id}:${s.id}`, category: s.id === 'software' ? 'updates' : s.id === 'ports' ? 'exposed_services' : 'hardening', kind: 'telemetry',
      check_id: `COV-${s.id.toUpperCase()}`, title: `${s.label}: no usable data`, severity: 'low', status: 'no_telemetry', observed: s.detail, expected: 'Recent data from this source', evidence_source: s.label, last_checked: '',
      confidence: { level: 'none', text: s.detail, limitations: [s.detail] }, criticality: attr.criticality || '', environment: attr.environment || '' }));
    const sc = scoreHost(mine, attr.criticality || '');
    const noEvidence = cov.fresh === 0;
    hosts.push({ asset_id: h.asset_id, host: h.hostname || h.asset_id, os: [h.os_name, h.os_version].filter(Boolean).join(' '), os_family: fam, environment: attr.environment || '', criticality: attr.criticality || '', owner: attr.owner || '', synthetic: Number(h.synthetic || 0),
      score: noEvidence ? null : sc.score, base_score: noEvidence ? null : sc.base_score, level: noEvidence ? 'unknown' : levelOf(sc.score), points_total: sc.points_total, criticality_factor: sc.criticality_factor,
      confidence: cov.confidence, coverage: cov, contributions: noEvidence ? [] : sc.contributions, open: mine.length, not_run: mineNot.length,
      by_severity: Object.fromEntries(['critical', 'high', 'medium', 'low'].map((s) => [s, mine.filter((f) => f.severity === s).length])),
      note: noEvidence ? 'No source has fresh evidence for this host, so it is not scored. This is not a clean result.' : cov.percent < 100 ? `Coverage is ${cov.percent}%: the score counts only what was checked recently and is a lower bound.` : '' });
    findings.push(...mine.map((f) => ({ ...f, host_score: noEvidence ? null : sc.score }))); notRun.push(...mineNot);
  }
  hosts.sort((a, b) => (b.score === null) - (a.score === null) || (b.score ?? -1) - (a.score ?? -1) || a.host.localeCompare(b.host));
  return { method: METHOD, hosts, findings: sortFindings(findings), not_run: notRun, fleet: fleetOf(hosts, findings), not_collected: NOT_COLLECTED.map(([name, why]) => ({ name, why })) };
}

const group = (arr, key) => { const m = new Map(); for (const x of arr || []) { const k = key(x); (m.get(k) || m.set(k, []).get(k)).push(x); } return m; };
const sortFindings = (list) => list.sort((a, b) => pointsOf(b).points - pointsOf(a).points || M.rankSev(a.severity) - M.rankSev(b.severity) || a.host.localeCompare(b.host) || a.id.localeCompare(b.id));
function fleetOf(hosts, findings) {
  const levels = Object.fromEntries([...LEVELS, 'unknown'].map((l) => [l, hosts.filter((h) => h.level === l).length]));
  const cats = Object.entries(CATEGORIES).map(([id, c]) => ({ id, label: c.label, source: c.source, findings: findings.filter((f) => f.category === id).length, hosts: new Set(findings.filter((f) => f.category === id).map((f) => f.asset_id)).size }));
  return { hosts: hosts.length, levels, scored: hosts.filter((h) => h.score !== null).length, categories: cats, top_findings: sortFindings([...findings]).slice(0, 10).map((f) => f.id), full_coverage: hosts.filter((h) => h.coverage.percent === 100).length };
}

/** official documentation for one finding: only sources registered in configcheck/sources.json (each page was checked when it was added). `reason` says why it applies here. */
function docsFor(f, fam) {
  const out = [];
  const add = (key, reason, anchors) => { const s = SRC.sources[key]; if (s && !out.some((x) => x.key === key)) out.push({ key, publisher: s.publisher, title: s.title, url: s.url, applies_to: s.applies, version_note: s.applies, checked: 'Address and quoted wording verified by the project on 2026-11-26 (configcheck/sources.json); the page itself is not fetched by this view.', reason, anchors: anchors || [] }); };
  if (f.check_id && /^(LNX|WIN)-/.test(f.check_id)) {
    const pb = P.playbook(fam === 'windows' ? 'windows' : 'linux', f.check_id);
    for (const w of P.wantedSources(pb)) add(w.source, `Cited by the remediation playbook for check ${f.check_id} on ${fam === 'windows' ? 'Windows' : 'Linux'}, which is the platform this host reported.`, w.anchors.map((a) => a.text));
  }
  for (const k of f.doc_keys || []) add(k, `Registered for port ${f.port} (${k === 'sshd' ? 'OpenSSH' : k === 'ms_nla' ? 'Remote Desktop' : k === 'ms_smb1' ? 'SMB' : 'Docker Engine'}) and this host runs ${fam === 'unknown' ? 'an unidentified OS' : fam}.`);
  return out;
}

/** deterministic remediation text for one finding: what the risk is, a reversible fix, preconditions, impact, verification. No model. */
function adviceFor(f, fam) {
  const pb = f.check_id && /^(LNX|WIN)-/.test(f.check_id) ? P.playbook(fam === 'windows' ? 'windows' : 'linux', f.check_id) : null;
  const verify = f.kind === 'misconfiguration' && f.config_finding_id ? 'It is fixed only when a LATER configuration scan of this host records a pass for this check (Configuration Assessment shows it as "Fixed (verified by a later scan)").'
    : f.category === 'updates' ? 'It is fixed only when a later software inventory no longer contains the vulnerable version. Updating a package does not change the finding until the host reports again (up to an hour).'
    : f.category === 'exposed_services' ? 'Read the listener again (the next snapshot, within minutes) and confirm the port is gone or bound to a private address. Approve the port in the port policy only if it is intended.'
    : 'Wait for the next agent heartbeat and confirm the finding disappears.';
  const fix = pb ? pb.fix : f.category === 'updates' ? (f.fixed_version ? `Update ${f.observed.split(' ')[0]} to ${f.fixed_version} or later using the distribution's package manager, in a maintenance window.` : 'The feed records no fixed version: check the vendor advisory for a mitigation or a newer release.')
    : f.action || (f.check_id === 'AGT-TLS' ? 'Run the agent\'s own check (siem_agent.py --status), install a Python that can meet the TLS policy, and restart the agent (docs/agent.md).' : f.check_id === 'AGT-COLL' ? 'Enable the collectors in the agent configuration and restart it (docs/agent.md).' : 'No specific fix is written for this check.');
  return { risk: f.why || `${f.title}. Observed: ${f.observed}. Expected: ${f.expected}. ${f.kind === 'misconfiguration' ? 'Weak settings like this make an attack easier once an attacker can reach the host; they are not an attack by themselves.' : ''}`.trim(), fix, impact: pb ? pb.impact : f.category === 'updates' ? 'A package update can restart the service it belongs to and can change behaviour: test first.' : f.category === 'exposed_services' ? 'Closing or restricting a port stops anything that uses it.' : 'None known for this check.',
    preconditions: pb ? pb.backup || '' : 'Confirm the owner of the service or host and agree a maintenance window.', verify, reversible: pb ? true : null,
    note: 'Review before acting. KAVACH changes nothing on any host, and no AI output is executed.' };
}

/** the numbered evidence lines for an AI draft: the finding's own facts and the documentation METADATA. Never a secret, never anything the page does not show. */
function factsOf(f, hostOs, docs) {
  const facts = [['Host', f.host], ['Operating system', hostOs || 'not recorded'], ['Finding', f.title], ['Kind', KINDS[f.kind]], ['Severity', f.severity], ['Observed', f.observed], ['Expected', f.expected], ['Evidence source', f.evidence_source], ['Last checked', f.last_checked || 'not recorded', true]];
  if (f.cves && f.cves.length) facts.push(['CVEs', f.cves.slice(0, 8).join(', ') + (f.cves.length > 8 ? ` and ${f.cves.length - 8} more` : '')]);
  if (f.fixed_version) facts.push(['Fixed version', f.fixed_version]);
  if (f.exposure_text) facts.push(['Exposure', f.exposure_text]);
  for (const d of docs) facts.push(['Official source', `${d.publisher}, "${d.title}" (${d.applies_to})`]);
  return facts.map(([label, value, volatile], i) => ({ ref: `E${i + 1}`, label, value: M.clip(value, 240), volatile: !!volatile }));
}
const unknownOf = (f, docs) => [...(f.confidence ? f.confidence.limitations : []), ...(docs.length ? [] : ['No official source is registered for this finding: any guidance is general and not tied to a vendor page.'])];

module.exports = { METHOD, LEVELS, CATEGORIES, NOT_COLLECTED, STATUS, KINDS, CHECK_CATEGORY, PORT_DOCS, levelOf, pointsOf, fromConfig, fromPorts, fromVulns, fromAgent, dedupe, scoreHost, coverageOf, assemble, docsFor, adviceFor, factsOf, unknownOf, osFamily, idOf };
