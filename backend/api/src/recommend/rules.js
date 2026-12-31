'use strict';
// Recommendations: the fixed rules that turn query rows into recommendations, one function per category. Pure and deterministic: the same rows give the same result. No model is involved.
const net = require('net');
const M = require('./model');
const { clip, plural, iso, dbMs, bandOf, worst, rankSev, LINK, newRec, evidence, step, estimate, offer, baseUser } = M;

const nameOf = (ctx, id, fallback) => (ctx.assets.get(id) || {}).hostname || fallback || id;
const hostIn = (ctx, rec, id, hostname, why, count) => { if (id) rec.known.hosts.add(id, nameOf(ctx, id, hostname), why, count); };
const publicIp = (ip) => net.isIP(ip) > 0 && !/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|22[4-9]\.|23\d\.|255\.)/.test(ip) && !(ip === '::1' || ip === '::' || /^f[cd]/i.test(ip) || /^fe80/i.test(ip));
const addUsers = (rec, users, why) => { for (const u of users || []) if (baseUser(u)) rec.known.users.add(baseUser(u), baseUser(u), why); };
const addSources = (rec, ips, why) => { for (const ip of ips || []) if (ip) rec.known.sources.add(ip, ip, why); };
const alertLinks = (rec, rows) => { for (const a of rows) evidence(rec, 'alert', `${a.description} [${a.rule_id}]`, LINK.alert(a.alert_id), iso(a.ts), `level ${a.level} on ${a.hostname || a.asset_id}`); };
const stepsContain = (rec, ctx) => {
  for (const h of rec.known.hosts.list().slice(0, 3)) offer(rec, 'collect_forensics', h.id, { target_label: h.name, asset_id: h.id });
};

// ------------------------------------------------------------------ open incidents (written by the correlation engine)
function incidents(rows, ctx) {
  return rows.map((i) => {
    const members = ctx.members.get(i.incident_id) || [];
    const rec = newRec('incident', i.incident_id, { title: clip(i.title, 160), severity: M.SEVERITIES.includes(i.severity) ? i.severity : 'medium', severity_basis: 'The severity the correlation engine gave this incident.',
      confidence: ['low', 'medium', 'high'].includes(i.confidence) ? i.confidence : 'low', confidence_basis: `The correlation engine's confidence that these ${plural(i.alert_count, 'alert')} belong together. It is not a probability of compromise.`,
      first_ts: iso(i.first_ts), last_ts: iso(i.last_ts), links: { incident_id: i.incident_id } });
    for (const a of members) { hostIn(ctx, rec, a.asset_id, a.hostname, 'Named in the alerts of this incident', 1); addUsers(rec, [a.user], 'Named in an alert of this incident'); addSources(rec, [a.src_ip], 'Source address in an alert of this incident'); if (a.process) rec.known.services.add('process:' + a.process, 'Process ' + a.process, 'Named in an alert of this incident'); }
    rec.issue = `An incident groups ${plural(i.alert_count, 'related alert')} and is ${i.status === 'new' ? 'not yet reviewed' : i.status}.`;
    rec.why = 'Related alerts on shared hosts, users or addresses can be stages of one attack. While the incident is open, nobody has recorded that it was handled or explained.';
    rec.confirmed.push(`The correlation engine grouped ${plural(i.alert_count, 'stored alert')} into incident ${i.incident_id}.`, `Its status was "${i.status}" when this was read.`);
    rec.notConfirmed.push('That the activity is one attack, or that any step of it succeeded.');
    evidence(rec, 'incident', `Incident ${i.incident_id}: ${i.title}`, LINK.incident(i.incident_id), iso(i.last_ts));
    alertLinks(rec, members.slice(-12).reverse()); rec.evidence_total = 1 + Number(i.alert_count);
    if (!members.length) rec.unknown.push('No member alerts are stored for this incident, so the affected hosts and users cannot be listed.');
    else if (members.length < Number(i.alert_count)) rec.unknown.push(`Only ${members.length} of the incident's ${i.alert_count} alerts were read, so more hosts or users may be involved.`);
    step(rec, 'Open the incident, read its timeline and the member alerts, and record whether the activity is expected.');
    step(rec, 'Check each named host for the activity in the alerts: sign-in records, new processes, new accounts and changed files around the alert times.');
    step(rec, 'If it is not expected, preserve evidence first, then contain the affected host or account through your approved process.');
    step(rec, 'Record the outcome on the incident (resolve or dismiss, with a note).');
    estimate(rec, 'If the activity is malicious and not contained, it could continue on the named hosts and reach systems that the named accounts or hosts can access.', 'General estimate for open incidents; not measured from this data.');
    stepsContain(rec, ctx);
    for (const h of rec.known.hosts.list().slice(0, 2)) offer(rec, 'isolate_host', h.id, { target_label: h.name, asset_id: h.id, incident_id: i.incident_id });
    for (const s of rec.known.sources.list().filter((x) => publicIp(x.id)).slice(0, 2)) offer(rec, 'block_ip', s.id, { incident_id: i.incident_id });
    for (const u of rec.known.users.list().filter((x) => !M.isGenericUser(x.id)).slice(0, 2)) offer(rec, 'disable_account', u.id, { incident_id: i.incident_id });
    for (const a of rec.actions) a.incident_id = i.incident_id;
    return rec;
  });
}

// ------------------------------------------------------------------ credential-access alerts, per host (not already inside an open incident)
function authentication(rows, ctx, samples) {
  return rows.filter((r) => Number(r.n) >= 5 || Number(r.max_level) >= 10).map((r) => {
    const sev = worst([bandOf(Number(r.max_level)), Number(r.n) >= 20 ? 'medium' : 'low']); const host = nameOf(ctx, r.asset_id, r.hostname);
    const rec = newRec('authentication', r.asset_id, { title: `Repeated credential-access alerts on ${clip(host, 80)}`, severity: sev, severity_basis: `Highest alert level in the group is ${r.max_level} (${bandOf(Number(r.max_level))}).${Number(r.n) >= 20 ? ' 20 or more alerts raise it to at least medium.' : ''}`,
      confidence: Number(r.max_level) >= 10 ? 'medium' : 'low', confidence_basis: Number(r.max_level) >= 10 ? 'A rule that looks for a pattern (not a single failure) fired. It can still be a misconfigured service or a person mistyping.' : 'Only lower-level alerts, which often come from expired passwords or misconfigured services.',
      first_ts: iso(r.first_at), last_ts: iso(r.last_at) });
    hostIn(ctx, rec, r.asset_id, r.hostname, `${plural(r.n, 'credential-access alert')}`, r.n); addUsers(rec, r.users, 'Named in a credential-access alert on ' + host); addSources(rec, r.srcs, 'Source address of a credential-access alert on ' + host);
    rec.issue = `${plural(r.n, 'alert')} mapped to the MITRE ATT&CK "credential access" tactic ${Number(r.n) === 1 ? 'was' : 'were'} raised on this host.`;
    rec.why = 'Password guessing and credential theft are common first steps. A guessed or stolen credential gives access that looks like a normal sign-in.';
    rec.confirmed.push(`${plural(r.n, 'credential-access alert')} on ${host} between the first and latest time shown.`, `Rules that fired: ${(r.rules || []).map((x) => clip(x, 40)).join(', ')}.`);
    rec.notConfirmed.push('That any password was guessed or any sign-in by an attacker succeeded.');
    alertLinks(rec, samples.get(r.asset_id) || []); rec.evidence_total = Number(r.n);
    if (!(r.users || []).filter(Boolean).length) rec.unknown.push('These alerts name no user account.');
    if (!(r.srcs || []).filter(Boolean).length) rec.unknown.push('These alerts record no source address (for example local sign-in prompts).');
    step(rec, 'Look for a successful sign-in by the same account or from the same source around these alert times.', 'Start with the linked alerts and the host events.');
    step(rec, 'Ask the account owner or service owner whether the attempts are theirs (a stored old password is a common cause).');
    step(rec, 'Restrict remote sign-in to trusted networks, require multi-factor authentication or keys, and turn on lockout or rate limiting.');
    step(rec, 'If a sign-in succeeded and is not explained, reset the credential and end its sessions through your identity process.');
    estimate(rec, 'If a credential were obtained, an attacker could sign in to this host and to any other system that accepts the same credential.', 'Based on the kind of alert. No successful use is confirmed.');
    stepsContain(rec, ctx);
    for (const s of rec.known.sources.list().filter((x) => publicIp(x.id)).slice(0, 3)) offer(rec, 'block_ip', s.id);
    for (const u of rec.known.users.list().filter((x) => !M.isGenericUser(x.id)).slice(0, 3)) offer(rec, 'disable_account', u.id);
    return rec;
  });
}

// ------------------------------------------------------------------ other high and critical detections, per rule
function detections(rows, ctx, samples) {
  return rows.map((r) => {
    const sev = bandOf(Number(r.max_level));
    const rec = newRec('detection', r.rule_id, { title: clip(r.description || r.rule_id, 160), severity: sev, severity_basis: `Highest alert level of this rule is ${r.max_level} (${sev}).`,
      confidence: Number(r.n) >= 3 ? 'medium' : 'low', confidence_basis: Number(r.n) >= 3 ? 'The rule fired several times. A rule match shows that a pattern was seen, not that it was malicious.' : 'The rule fired only once or twice.',
      first_ts: iso(r.first_at), last_ts: iso(r.last_at), links: { rule_id: r.rule_id } });
    for (const [id, hn] of r.hosts || []) hostIn(ctx, rec, id, hn, `Alerts of rule ${r.rule_id}`);
    addUsers(rec, r.users, `Named in an alert of rule ${r.rule_id}`); addSources(rec, r.srcs, `Source address in an alert of rule ${r.rule_id}`);
    for (const p of r.processes || []) if (p) rec.known.services.add('process:' + p, 'Process ' + clip(p, 80), `Named in an alert of rule ${r.rule_id}`);
    rec.issue = `Rule ${r.rule_id} raised ${plural(r.n, sev + ' alert')} on ${plural(r.host_count, 'host')}. They are not triaged as resolved or false positive, and are not part of an open incident.`;
    rec.why = 'High-severity detections describe behaviour that often matters when it is real. Left untriaged, a true one can go unnoticed.';
    rec.confirmed.push(`${plural(r.n, 'alert')} of rule ${r.rule_id} on ${plural(r.host_count, 'host')}.`);
    rec.notConfirmed.push('That the behaviour was malicious or that it achieved anything.');
    evidence(rec, 'rule', `All alerts of rule ${r.rule_id}`, LINK.rule(r.rule_id, ctx.range), iso(r.last_at));
    alertLinks(rec, samples.get(r.rule_id) || []); rec.evidence_total = Number(r.n);
    if (Number(r.host_count) > (r.hosts || []).length) rec.unknown.push(`The rule fired on ${r.host_count} hosts; only ${(r.hosts || []).length} are listed here.`);
    if ((r.tactics || []).length) rec.confirmed.push(`The rule maps to the ATT&CK tactics: ${r.tactics.join(', ')}.`);
    step(rec, 'Open the newest alerts and read the source events: which account, process, command and time.');
    step(rec, 'Decide whether this is expected (deployment, scanner, administrator work). Record expected cases as false positive, with the reason.');
    step(rec, 'For unexplained cases, create or add to an investigation, preserve evidence, and contain the host or account through your approved process.');
    estimate(rec, 'If the behaviour is malicious, it could continue on these hosts and on others the same accounts reach.', 'General estimate from the severity of the rule; not measured.');
    stepsContain(rec, ctx);
    return rec;
  });
}

// ------------------------------------------------------------------ indicator matches from loaded threat feeds
function threatIntel(rows, ctx) {
  return rows.map((r) => {
    const conf = Number(r.confidence); const sev = bandOf(Number(r.max_level));
    const rec = newRec('threat_intel', r.ioc_type + '|' + r.ioc_value, { title: `A ${r.ioc_type} indicator from a threat feed was seen: ${clip(r.ioc_value, 80)}`, severity: sev, severity_basis: `Highest severity recorded for these matches is level ${r.max_level} (${sev}), which follows the feed's confidence.`,
      confidence: conf >= 80 ? 'high' : conf >= 50 ? 'medium' : 'low', confidence_basis: `The feed gives this indicator ${conf} of 100. That rates the feed entry, not whether your systems were harmed.`, first_ts: iso(r.first_at), last_ts: iso(r.last_at) });
    for (const [id, hn] of r.hosts || []) hostIn(ctx, rec, id, hn, `Telemetry from this host contained the indicator`);
    if (/ip/i.test(r.ioc_type)) addSources(rec, [r.ioc_value], 'The matched address');
    rec.issue = `The ${r.ioc_type} value ${clip(r.ioc_value, 80)} appeared ${plural(r.n, 'time')} in telemetry from ${plural(r.host_count, 'host')}. It is listed in: ${(r.feeds || []).map((x) => clip(x, 60)).join(', ')}.`;
    rec.why = 'Contact with a listed indicator can mean malware, phishing or command-and-control traffic. Feeds also contain stale and shared addresses.';
    rec.confirmed.push(`${plural(r.n, 'match', 'matches')} of this indicator on ${plural(r.host_count, 'host')}.`);
    rec.notConfirmed.push('That the connection or file did harm, or that the indicator is still in malicious use.');
    evidence(rec, 'ioc', `All matches of ${r.ioc_value}`, LINK.ioc(r.ioc_value), iso(r.last_at));
    for (const id of (r.event_ids || []).slice(0, 8)) evidence(rec, 'event', `Event ${id}`, LINK.event(id));
    rec.evidence_total = Number(r.n);
    step(rec, 'Open the matching events and find which process and user produced them, and in which direction the traffic went.');
    step(rec, 'Check the indicator with a second source and note when the feed entry was last updated.');
    step(rec, 'If confirmed malicious, block the indicator at the perimeter and check the listed hosts for follow-on activity.');
    step(rec, 'If it is a false positive, add it to the allow list with the reason.');
    estimate(rec, 'If the indicator belongs to an active threat, the listed hosts could be communicating with it and could be used to reach other systems.', 'Based on a feed match. No compromise is confirmed.');
    stepsContain(rec, ctx);
    if (/ip/i.test(r.ioc_type) && publicIp(r.ioc_value)) offer(rec, 'block_ip', r.ioc_value);
    return rec;
  });
}

// ------------------------------------------------------------------ vulnerable packages (current state: latest inventory scan)
function vulnerabilities(rows, ctx) {
  return rows.map((r) => {
    const exploited = Number(r.exploited) > 0; const sev = exploited && r.worst === 'high' ? 'critical' : r.worst; const image = r.scope === 'image';
    const rec = newRec('vulnerability', r.scope + '|' + r.package, { title: `${clip(r.package, 80)} has ${plural(r.cve_count, 'open vulnerability', 'open vulnerabilities')}${image ? ' in container images' : ''}`, severity: M.SEVERITIES.includes(sev) ? sev : 'medium',
      severity_basis: `Worst open finding is ${r.worst} (${Number(r.max_cvss) > 0 ? 'CVSS up to ' + Number(r.max_cvss).toFixed(1) : 'no CVSS score recorded'}).${exploited && r.worst === 'high' ? ' Raised to critical because the feed marks at least one as known exploited.' : ''}`,
      confidence: Number(r.distro) === Number(r.n) ? 'high' : 'medium', confidence_basis: Number(r.distro) === Number(r.n) ? "The installed version matches the operating system vendor's own advisories." : 'A version match against the vulnerability feed. Vendors sometimes fix a flaw without changing the version number, so confirm before acting.',
      time_basis: 'current', first_ts: iso(r.first_at), last_ts: iso(r.last_at) });
    rec.vuln_cves = r.cves || [];
    for (const [id, hn] of r.hosts || []) hostIn(ctx, rec, id, hn, image ? 'Runs or stores an affected image' : 'The latest scan found an affected version installed');
    rec.known.services.add('package:' + r.package, 'Package ' + clip(r.package, 80), `Installed versions: ${(r.installed || []).map((x) => clip(x, 40)).join(', ')}`);
    for (const i of r.images || []) if (i) rec.known.assets.add('image:' + i, 'Container image ' + i, 'The image contains an affected version');
    rec.issue = `${plural(r.cve_count, 'CVE')} open against ${clip(r.package, 80)} on ${plural(r.host_count, 'host')}: ${(r.cves || []).slice(0, 5).join(', ')}${Number(r.cve_count) > 5 ? ' and more' : ''}.`;
    rec.why = exploited ? 'The feed marks at least one of these as exploited in real attacks. Unpatched, it is a known way in.' : 'Unpatched vulnerabilities can be used to gain access or raise privileges once an attacker can reach the software.';
    rec.confirmed.push(`The latest inventory lists an affected version on ${plural(r.host_count, 'host')}.`, `${plural(r.patchable, 'finding')} of ${r.n} have a fixed version listed.`);
    rec.notConfirmed.push('That the software is running, reachable from a network, exploitable in this setup, or has been exploited.');
    evidence(rec, 'vulnerability', `All findings for ${r.package}`, LINK.package(r.package));
    for (const [id, hn] of (r.hosts || []).slice(0, 8)) evidence(rec, 'host', `Vulnerabilities on ${nameOf(ctx, id, hn)}`, LINK.hostTab(id, 'vulns'));
    rec.evidence_total = Number(r.n);
    if (Number(r.host_count) > (r.hosts || []).length) rec.unknown.push(`${r.host_count} hosts are affected; only ${(r.hosts || []).length} are listed here.`);
    rec.unknown.push('Whether the vulnerable code is used or reachable: the platform does not test this.');
    const fixes = (r.fixed || []).filter(Boolean);
    if (fixes.length) step(rec, `Update ${r.package} to a fixed version: ${fixes.slice(0, 4).map((x) => clip(x, 60)).join(', ')}. Test first, then roll out, starting with exposed and critical hosts.`, 'The right fixed version depends on each host\'s release.');
    else step(rec, `The feed lists no fixed version for ${r.package}. Follow the vendor advisory for a workaround, and limit who can reach the software.`);
    step(rec, 'Restart the services that load the package, then wait for the next inventory scan: findings close automatically when the new version is seen.');
    step(rec, 'Where updating must wait, restrict network access to the affected service and record the accepted risk and review date.');
    estimate(rec, exploited ? 'If exploited, an attacker could gain access or privileges on the affected hosts, and use them to reach other systems.' : 'If an attacker can reach the vulnerable software, they could use it against the affected hosts.', 'Based on the existence of the vulnerability. No exploitation is observed.');
    return rec;
  });
}

// ------------------------------------------------------------------ risky listening ports (current state)
function exposure(groups, ctx) {
  return groups.map((g) => {
    const docker = g.port === 2375; const sev = docker ? 'critical' : 'high';
    const rec = newRec('exposure', `${g.proto}/${g.port}`, { title: `${g.service} (${g.port}/${g.proto}) is listening beyond this host on ${plural(g.hosts.length, 'host')}`, severity: sev,
      severity_basis: docker ? 'An unauthenticated Docker API gives full control of the host.' : 'The port reference marks this service as one to close or replace.', confidence: 'high',
      confidence_basis: 'The latest process and network snapshot shows the port listening on a non-loopback address. That says nothing about firewalls.', time_basis: 'current', first_ts: '', last_ts: g.last_ts });
    for (const h of g.hosts) { hostIn(ctx, rec, h.asset_id, h.hostname, `Listening on ${h.ip || 'all addresses'}:${g.port}${h.process ? ' (process ' + h.process + ')' : ''}`); }
    rec.known.services.add(`port:${g.proto}/${g.port}`, `${g.service} on ${g.port}/${g.proto}`, 'The listening service');
    rec.issue = `${g.service} is bound to a non-loopback address. ${g.why}`;
    rec.why = 'Every network-reachable service is a place to attack. These services are often attacked or send data without protection.';
    rec.confirmed.push(`The latest snapshot shows the port listening on ${plural(g.hosts.length, 'host')}.`);
    rec.notConfirmed.push('That it can be reached from another network, or that anyone has connected to abuse it.');
    evidence(rec, 'port', `Listeners on port ${g.port}`, LINK.port(g.port));
    for (const h of g.hosts.slice(0, 8)) evidence(rec, 'host', `Open ports on ${nameOf(ctx, h.asset_id, h.hostname)}`, LINK.hostTab(h.asset_id, 'ports'));
    rec.evidence_total = g.hosts.length;
    rec.unknown.push('Firewall and cloud security group rules are not collected, so real reachability is unknown.');
    step(rec, g.action, 'From the built-in port reference.');
    step(rec, 'Check with the service owner which clients need it; restrict it to those with the host or network firewall.');
    step(rec, 'If the exposure is intended and protected, approve the port in Network Ports with a reason.');
    estimate(rec, `Anyone who can reach port ${g.port} could attempt to use or attack ${g.service} on these hosts.`, 'Depends on network reachability, which is not collected.');
    return rec;
  });
}

// ------------------------------------------------------------------ configuration checks (servers, Docker, Kubernetes)
/** server checks never get container or cluster advice, and the other way round */
const isServerCheck = (id) => /^(LNX|WIN)-/.test(String(id));
function configuration(rows, ctx) {
  return rows.map((r) => {
    const server = isServerCheck(r.check_id);
    const rec = newRec('configuration', r.check_id, { title: clip(`${r.title} (${r.check_id})`, 160), severity: M.SEVERITIES.includes(r.top_severity) ? r.top_severity : 'medium', severity_basis: 'The severity the configuration check assigns.', confidence: 'high',
      confidence_basis: 'Read from the reported configuration of each resource.', first_ts: iso(r.first_at), last_ts: iso(r.last_at) });
    for (const x of r.resources || []) {
      const [cluster, namespace, kind, name, assetId] = x; const label = [cluster, namespace, name].filter(Boolean).join('/');
      rec.known.assets.add(`${kind}:${label}`, `${kind} ${label}`, `Fails check ${r.check_id}`, 0, { cluster, namespace });
      if (assetId && ctx.assets.has(assetId)) hostIn(ctx, rec, assetId, '', `Reports a resource that fails check ${r.check_id}`);
    }
    rec.issue = `${plural(r.resource_count, 'resource')} ${Number(r.resource_count) === 1 ? 'fails' : 'fail'} the check "${clip(r.title, 120)}".`;
    rec.why = 'Weak settings do not show an attack, but they make a successful one easier and let it spread further.';
    rec.confirmed.push(`${plural(r.resource_count, 'resource')} reported this setting in the selected time range.`);
    rec.notConfirmed.push('That anything has used the setting.');
    evidence(rec, 'config', `Configuration assessment: ${r.check_id}`, LINK.check()); rec.evidence_total = Number(r.resource_count);
    if (Number(r.resource_count) > (r.resources || []).length) rec.unknown.push(`${r.resource_count} resources fail this check; ${(r.resources || []).length} are listed.`);
    rec.unknown.push(`Which applications or users depend on these ${server ? 'servers' : 'workloads'} is not collected.`);
    step(rec, clip(r.remediation || 'Change the setting as the check describes.', 300), r.reference ? `Reference: ${r.reference}` : '');
    step(rec, server ? 'Open each finding in Configuration Assessment for the steps for its operating system. If the host is managed by configuration management or Group Policy, make the change there so it is not undone.'
      : 'Make the change in the deployment source (manifest, chart or compose file) so it is not undone at the next deploy.');
    step(rec, server ? 'Test on a similar server, apply in a maintenance window, and confirm that a later configuration scan records a pass.' : 'Test the workload, deploy, and confirm the check no longer reports it.');
    estimate(rec, server ? 'The setting could make it easier to gain or widen access on this server.' : 'If one of these workloads is compromised, the setting could let the attacker reach the node, other workloads or cluster resources.', 'Based on what the setting allows.');
    return rec;
  });
}

// ------------------------------------------------------------------ high-severity changes to monitored files, per host
function integrity(rows, ctx, samples) {
  return rows.map((r) => {
    const sev = bandOf(Number(r.max_level)); const host = nameOf(ctx, r.asset_id, r.hostname);
    const rec = newRec('integrity', r.asset_id, { title: `Sensitive files changed on ${clip(host, 80)}`, severity: sev, severity_basis: `Highest severity of these changes is level ${r.max_level} (${sev}).`, confidence: 'medium',
      confidence_basis: 'The change is observed by comparing file contents. Whether it was authorised is not known.', first_ts: iso(r.first_at), last_ts: iso(r.last_at) });
    hostIn(ctx, rec, r.asset_id, r.hostname, `${plural(r.n, 'high-severity file change')}`, r.n); addUsers(rec, r.users, 'Recorded with a file change on ' + host);
    for (const p of r.paths || []) rec.known.assets.add('file:' + p, 'File ' + p, 'Changed');
    rec.issue = `${plural(r.n, 'high-severity change')} to monitored files, across ${plural(r.path_count, 'path')}.`;
    rec.why = 'Changes to system, authentication or startup files are a common way to keep access.';
    rec.confirmed.push(`${plural(r.n, 'change')} recorded to ${plural(r.path_count, 'monitored path')} (baseline records are not counted).`);
    rec.notConfirmed.push('Who made the change when none is recorded, and whether it was authorised.');
    for (const c of samples.get(r.asset_id) || []) evidence(rec, 'event', `${c.change_type}: ${c.path}`, LINK.event(c.event_id), iso(c.ts));
    evidence(rec, 'host', `File changes on ${host}`, LINK.hostTab(r.asset_id, 'files')); rec.evidence_total = Number(r.n);
    if (!(r.users || []).filter(Boolean).length) rec.unknown.push('No user is recorded for these changes.');
    step(rec, 'Compare the changes with approved change tickets and package updates at the same time.');
    step(rec, 'For unexplained changes, preserve a copy, review the new contents, and restore the known-good version.');
    step(rec, 'Check for new accounts, keys, scheduled tasks and services on the host.');
    estimate(rec, 'If a change is unauthorised, it could give lasting access to this host.', 'Based on the kind of file. Not confirmed.');
    stepsContain(rec, ctx);
    return rec;
  });
}

// ------------------------------------------------------------------ agents that stopped reporting or cannot read their sources (current state)
function agentHealth(silent, sources, ctx) {
  const out = [];
  for (const a of silent) {
    const crit = (ctx.attributes.get(a.asset_id) || {}).criticality; const sev = ['critical', 'high'].includes(crit) ? 'high' : 'medium';
    const ing = ctx.ingest || {}; const limitH = ing.silent_hours || 24; const flowing = Number(ing.recent) > 0;
    const lastMs = dbMs(a.seen_at); const hbMs = dbMs(a.heartbeat_at);
    const basis = `Rated medium because the newest record is more than ${limitH} hours old${crit && sev === 'high' ? `; raised to high because the host's criticality is set to ${crit} in the asset inventory` : crit ? `; criticality is ${crit}, which does not raise it` : '; no criticality is set for this host, so it is not raised (only high or critical raise it)'}.`;
    const rec = newRec('agent_health', 'silent|' + a.asset_id, { title: `${clip(a.hostname || a.asset_id, 80)} has stopped reporting`, severity: sev, severity_basis: basis,
      confidence: flowing ? 'high' : 'medium',
      confidence_basis: flowing ? `This is confidence that data stopped arriving from this host: its newest stored record is older than ${limitH} hours while ${plural(ing.recent, 'other host')} delivered data in the last 15 minutes, so the ingest path is working. It is not confidence about the cause, which is not known.`
        : `The newest stored record is older than ${limitH} hours, but no host delivered data in the last 15 minutes, so the ingest path itself may be the cause. The cause is not known.`,
      time_basis: 'current', first_ts: '', last_ts: iso(a.seen_at) });
    rec.health = { kind: 'silent', last_seen_ts: iso(a.seen_at), last_heartbeat_ts: hbMs ? iso(a.heartbeat_at) : '', silence_s: lastMs ? Math.max(0, Math.round((ing.checked_ms - lastMs) / 1000)) : null, threshold_h: limitH,
      measured_from: "the event time the agent stamped on its newest stored record of any kind (siem.assets.last_seen). It is neither the ingestion time nor the heartbeat time, so a host whose clock is wrong can look silent or current when it is not",
      detected_ts: ing.checked_ms ? new Date(ing.checked_ms).toISOString() : '', agent_version: a.agent_version || '', agent_runtime: a.agent_runtime || '', os: a.os_name || '',
      ingest: { hosts: ing.hosts ?? null, recent_hosts: ing.recent ?? null, newest_ts: ing.newest_ms ? new Date(ing.newest_ms).toISOString() : '' } };
    hostIn(ctx, rec, a.asset_id, a.hostname, 'No data for more than 24 hours');
    rec.issue = `No data has arrived from this host since ${iso(a.seen_at) || 'an unknown time'}.`;
    rec.why = `While a host is silent, activity on it is not monitored. Silence has several possible causes (powered off, network or firewall change, agent stopped, agent removed, tampering); the stored data does not show which.`;
    rec.confirmed.push(`The newest stored data from the host is more than ${limitH} hours old.`);
    rec.notConfirmed.push('Why it stopped: it may be switched off, removed, disconnected or tampered with.');
    evidence(rec, 'host', `Host overview: ${a.hostname || a.asset_id}`, LINK.host(a.asset_id), iso(a.seen_at)); rec.evidence_total = 1;
    rec.unknown.push('What happened on the host since it stopped reporting.');
    step(rec, 'Confirm whether the host is expected to be on. If it was decommissioned, revoke its agent in Administration.');
    step(rec, 'Check the agent service and its log on the host, and the network path to the ingest endpoint.', 'The agent log is usually /var/log/siem-agent.log.');
    step(rec, 'Confirm that new data arrives on the host page.');
    estimate(rec, 'Attacks on this host would go unnoticed by this platform until it reports again.', 'Follows from the missing data.');
    out.push(rec);
  }
  const by = new Map(); for (const s of sources) (by.get(s.asset_id) || by.set(s.asset_id, []).get(s.asset_id)).push(s);
  for (const [assetId, list] of by) {
    const host = nameOf(ctx, assetId, list[0].hostname);
    const rec = newRec('agent_health', 'sources|' + assetId, { title: `The agent on ${clip(host, 80)} cannot read ${plural(list.length, 'log source')}`, severity: 'medium', severity_basis: 'A partial monitoring gap.', confidence: 'high', confidence_basis: 'Reported by the agent itself.', time_basis: 'current', first_ts: '', last_ts: iso(list.map((s) => s.reported_at).sort().pop()) });
    hostIn(ctx, rec, assetId, list[0].hostname, 'Its agent reports unreadable log sources');
    for (const s of list) rec.known.services.add('source:' + s.source, 'Log source ' + clip(s.source, 80), `${s.state}${s.detail ? ': ' + clip(s.detail, 120) : ''}`);
    rec.issue = list.slice(0, 5).map((s) => `${clip(s.source, 60)}: ${s.state}`).join('; ') + '.';
    rec.why = 'Events from these sources are not collected, so rules that depend on them cannot fire.';
    rec.confirmed.push(`The agent reports ${plural(list.length, 'source')} with a permission or read error.`);
    rec.notConfirmed.push('How much activity was missed.');
    evidence(rec, 'host', `Log source health on ${host}`, LINK.host(assetId)); rec.evidence_total = list.length;
    step(rec, 'Open the host overview and read each source error.');
    step(rec, 'Give the agent read access to the source (or fix the path), or disable a source that should not be collected.');
    step(rec, 'Confirm that the source shows as healthy after the next heartbeat.');
    estimate(rec, 'Activity recorded only in these sources would not be detected.', 'Follows from the collection errors.');
    out.push(rec);
  }
  return out;
}

// ------------------------------------------------------------------ response actions that are waiting
function pendingResponses(rows, ctx) {
  return rows.map((r) => {
    const waiting = r.status === 'requested';
    const rec = newRec('response', r.action_id, { title: `${waiting ? 'Approval is waiting' : 'An approved action is not recorded as done'}: ${clip(r.action.replace(/_/g, ' '), 40)} on ${clip(r.target, 80)}`, severity: r.impact === 'high' ? 'high' : 'low',
      severity_basis: r.impact === 'high' ? 'The requested action is high-impact, so someone judged the issue serious.' : 'A low-impact action.', confidence: 'high', confidence_basis: 'Taken from the response action record.', time_basis: 'current', first_ts: iso(r.created_at), last_ts: iso(r.updated_at) });
    if (r.asset_id) hostIn(ctx, rec, r.asset_id, r.hostname, 'The request is about this host');
    if (r.action === 'block_ip') addSources(rec, [r.target], 'Target of the request');
    if (r.action === 'disable_account') addUsers(rec, [r.target], 'Target of the request');
    rec.issue = waiting ? `${clip(r.requested_by, 60)} asked for this action and nobody has approved or rejected it.` : `The action was approved but nobody has recorded that it was carried out.`;
    rec.why = 'While the action waits, whatever prompted it may continue. The platform never carries out actions itself.';
    rec.confirmed.push(`Response action ${r.action_id} has status "${r.status}".`);
    rec.notConfirmed.push(waiting ? 'That the action is still needed.' : 'Whether it was done outside the platform.');
    evidence(rec, 'response', `Response action ${r.action_id}`, LINK.response(), iso(r.updated_at), clip(r.reason, 160));
    if (r.alert_id) evidence(rec, 'alert', 'The alert the request was raised from', LINK.alert(r.alert_id));
    if (r.incident_id) evidence(rec, 'incident', `Incident ${r.incident_id}`, LINK.incident(r.incident_id));
    rec.evidence_total = rec.evidence.length;
    step(rec, waiting ? 'A second authorised person reviews the reason and approves or rejects the request (the requester cannot approve it).' : 'Whoever carried out the action records the outcome; if it is no longer needed, cancel it with a note.');
    estimate(rec, 'If the original concern is real, it remains unaddressed until the action is completed or replaced.', 'Depends on why the action was requested.');
    return rec;
  });
}

// ------------------------------------------------------------------ UEBA anomalies: unconfirmed by design
function behaviour(rows, ctx) {
  return rows.map((r) => {
    const rec = newRec('behavior', r.finding_id, { title: clip(r.title, 160), severity: M.SEVERITIES.includes(r.severity) ? r.severity : 'low', severity_basis: 'The severity UEBA gives the anomaly (never critical on its own).',
      confidence: ['low', 'medium', 'high'].includes(r.confidence) ? r.confidence : 'low', confidence_basis: 'How much history UEBA had for the baseline. It does not say how likely harm is.', first_ts: iso(r.first_at), last_ts: iso(r.at) });
    if (r.asset_id) hostIn(ctx, rec, r.asset_id, r.hostname, 'The unusual behaviour was on this host');
    addUsers(rec, [r.user], 'The unusual behaviour involved this account');
    rec.issue = clip(r.reason, 400);
    rec.why = 'Behaviour that differs from an account\'s or host\'s own history can be the first sign of misuse. It is also often normal change.';
    rec.confirmed.push('The stored telemetry differs from the baseline UEBA built for this entity.');
    rec.notConfirmed.push('That anything is wrong. This is an anomaly, not a detection of an attack.');
    evidence(rec, 'ueba', `UEBA finding ${r.finding_id}`, LINK.ueba(), iso(r.at));
    for (const id of (r.evidence_ids || []).slice(0, 8)) evidence(rec, 'event', `Source event ${id}`, LINK.event(id));
    rec.evidence_total = (r.evidence_ids || []).length + 1;
    step(rec, 'Read the baseline and the observed behaviour on the UEBA page.');
    step(rec, 'Ask the owner of the account or host whether the change is expected.');
    step(rec, 'Record the verdict on the finding so that expected behaviour is not raised again.');
    estimate(rec, 'If the account or host is being misused, the misuse could continue.', 'Speculative: the anomaly alone does not show misuse.');
    return rec;
  });
}

const sortDefault = (a, b) => rankSev(a.severity) - rankSev(b.severity) || b.known.hosts.size - a.known.hosts.size || String(b.last_ts).localeCompare(String(a.last_ts)) || a.id.localeCompare(b.id);

module.exports = { incidents, authentication, detections, threatIntel, vulnerabilities, exposure, configuration, integrity, agentHealth, pendingResponses, behaviour, sortDefault, publicIp };
