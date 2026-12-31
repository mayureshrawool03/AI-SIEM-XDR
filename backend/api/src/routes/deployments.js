'use strict';
// Agent deployment (docs/agent-deployment.md). IMPORTANT: this repository has no remote-execution or device-management integration, so this is a tracked, short-lived ENROLLMENT.
// The console creates a deployment (a single-use token bound to ONE target, an approved package, a profile) and gives an administrator a command to run ON THE HOST. The host reports
// its progress, and the deployment succeeds only when the enrolled agent checks in with the expected version and a working secure transport. Nothing here connects to a host.
const ch = require('../ch');
const audit = require('../audit');
const pkg = require('../agentpkg');
const targets = require('../targets');

const INGEST = (process.env.INGEST_ADMIN_URL || 'http://ingest:8483').replace(/\/$/, '');
const ADMIN_TOKEN = process.env.INGEST_ADMIN_TOKEN || '';
async function ingest(path, method = 'GET', body) {
  const r = await fetch(INGEST + path, { method, headers: { 'X-Admin-Token': ADMIN_TOKEN, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(8000) });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, body: j };
}
// ingest answers errors as {detail: {error, code}} or {detail: "text"}: one shape for the browser, and never a stack trace or an internal address
const fail = (r) => { const d = r.body && r.body.detail; const e = d && typeof d === 'object' ? d : { error: typeof d === 'string' ? d : 'deployment service error' }; return { __status: r.status >= 400 && r.status < 600 ? r.status : 502, error: String(e.error).slice(0, 300), code: e.code || undefined }; };

const NEXT = {
  queued: ['Run the command on the host.', ['cancel']],
  connecting: ['The host script is running its checks. Wait, or cancel.', ['cancel']],
  installing: ['The host is installing the agent. Wait, or cancel.', ['cancel']],
  awaiting_checkin: ['The agent enrolled. Waiting for its first heartbeat (version and health). Wait, or cancel (this revokes the agent).', ['cancel']],
  succeeded: ['Done: the agent checked in with the expected version and a healthy connection. Open the host to see it.', []],
  failed: ['Read the error below, fix the cause on the host, then retry. If the install was partial, run the cleanup command first.', ['retry', 'cleanup']],
  timed_out: ['Nothing finished in time. If the host started installing, run the cleanup command on it, then retry.', ['retry', 'cleanup']],
  cancelled: ['Cancelled. The token is revoked. If anything was installed on the host, run the cleanup command.', ['retry', 'cleanup']],
};
const nextAction = (st, mode) => { const n = NEXT[st] || ['', []]; return { text: st === 'succeeded' && mode === 'check' ? 'Prerequisites are met. Nothing was installed. Create an install deployment when you are ready.' : n[0], actions: mode === 'check' ? n[1].filter((a) => a !== 'cleanup') : n[1] }; };
const view = (d) => ({ ...d, next: nextAction(d.status, d.mode), active: ['queued', 'connecting', 'installing', 'awaiting_checkin'].includes(d.status) });

// These four routes served the Agent deployment tab, which was removed. The console no longer calls them. Whether something outside it does is not known, so they are kept and every call
// is logged: if "legacy_route_used" has not appeared for a few weeks, they can be removed. No request body or token is logged.
const clean = (v, n) => String(v || '').replace(/[^\x20-\x7e]/g, '').slice(0, n);
function legacyUse(req, route) {
  console.warn(JSON.stringify({ svc: 'api', event: 'legacy_route_used', route, user: clean(req.user && req.user.name, 64), agent: clean(req.headers && req.headers['user-agent'], 120), at: new Date().toISOString() }));
}
module.exports = (app, h) => {
  const cfg = () => pkg.config();
  async function host(id) {
    if (!id) return null;
    const r = await ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(agent_version) AS agent_version, anyLast(agent_runtime) AS agent_runtime, max(last_heartbeat) AS last_heartbeat
      FROM siem.assets WHERE asset_id = {id:String} AND kind = 'host' GROUP BY asset_id`, { id: String(id).slice(0, 200) });
    return r[0] || null;
  }
  const deny = (m) => ({ __status: 400, error: m });
  // ---- deployment by address. Authorization is ONLY the operator's allowlist (AGENT_DEPLOY_TARGETS); the probe (if configured) is informational. Injected so tests never touch a network.
  const io = { resolve: (h) => targets.dnsResolve(h), probe: (h, p, ms) => targets.tcpProbe(h, p, ms),
    inventory: async (parsed, ips) => {
      const rows = await ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(agent_version) AS agent_version, anyLast(agent_runtime) AS agent_runtime, max(last_heartbeat) AS last_heartbeat
        FROM siem.assets WHERE kind = 'host' AND (hasAny(ips, {ips:Array(String)}) OR lower(hostname) = {h:String}) GROUP BY asset_id LIMIT 2`, { ips: ips.slice(0, 10), h: parsed.kind === 'hostname' ? parsed.host : '' });
      return rows.length === 1 ? rows[0] : null;        // an ambiguous match (two hosts claim the address) is not used
    } };
  const hits = new Map();                                // per-user rate limit for target checks: a check can open a connection, so it is bounded
  const limited = (user) => { const now = Date.now(); const a = (hits.get(user) || []).filter((t) => now - t < 60000); a.push(now); hits.set(user, a); if (hits.size > 500) for (const k of hits.keys()) { if (!(hits.get(k) || []).some((t) => now - t < 60000)) hits.delete(k); } return a.length > 10; };
  // an address target -> the equivalent existing / new target, re-validated and re-authorized NOW (an earlier check is never trusted)
  async function addressTarget(b) {
    const t = targets.config(); const r = await targets.checkTarget(b.target_address, t, io, { probe: false });
    if (!r.valid) return { err: { __status: 400, error: r.error, code: 'bad_address' } };
    if (!r.authorized) return { err: { __status: 403, error: r.authorization || 'This server is not an authorized deployment target.', code: 'target_not_authorized' } };
    return { check: r, body: { ...b, target_kind: 'address', asset_id: r.inventory ? r.inventory.asset_id : '', target_label: r.host } };
  }

  app.get('/deployments/meta', ...h('read', async (req) => {
    legacyUse(req, '/deployments/meta');
    const c = cfg(); const cat = pkg.catalog(c);
    return { enabled: c.enabled, can_deploy: require('../auth').can(req.user && req.user.role, 'deploy'), manual: true,
      manual_note: 'No remote execution or device-management integration exists in this deployment. Creating a deployment issues a short-lived token and a command that must be run on the host. This console never installs anything itself.',
      server_url_set: !!c.serverUrl, targets: (() => { const t = targets.config(); return { configured: t.configured, probe: t.probe, probe_ports: t.probe === 'tcp' ? t.ports : [], problems: t.problems }; })(), remote_install: false, platforms: Object.fromEntries(Object.entries(pkg.PLATFORMS).map(([k, v]) => [k, { title: v.title, archs: v.archs, service: v.service }])), modes: pkg.MODES,
      packages: cat.packages.map(({ url, ...p }) => ({ ...p, source_host: (() => { try { return new URL(url).host; } catch { return ''; } })() })), profiles: cat.profiles, problems: cat.problems,
      policy: { token_ttl_min: c.tokenTtlMin, checkin_timeout_min: c.checkinTimeoutMin, stall_min: c.stallMin, channels: c.channels, signatures_required: c.requireSignature, signing_key_configured: !!c.publicKey, package_source_set: c.packageBaseSet } };
  }));

  app.get('/deployments/targets', ...h('deploy', async (req) => {
    legacyUse(req, '/deployments/targets');
    const rows = await ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(agent_version) AS agent_version, anyLast(agent_runtime) AS agent_runtime,
      max(last_heartbeat) AS last_heartbeat, max(last_seen) AS last_seen FROM siem.assets WHERE kind = 'host' GROUP BY asset_id ORDER BY last_seen DESC LIMIT 1000`);
    let active = []; try { const r = await ingest('/v1/admin/deployments?limit=500'); active = (r.body.deployments || []).filter((d) => ['queued', 'connecting', 'installing', 'awaiting_checkin'].includes(d.status)); } catch { /* shown as unknown below */ }
    const by = new Map(active.map((d) => [d.asset_id, d.id]));
    return { hosts: rows.map((r) => ({ ...r, platform: pkg.platformOf(r.os_name) || null, active_deployment: by.get(r.asset_id) || null })) };
  }));

  app.post('/deployments/target', ...h('deploy', async (req) => {
    legacyUse(req, '/deployments/target');
    if (limited(req.user.name)) return { __status: 429, error: 'Too many target checks: wait a minute.' };
    const t = targets.config(); const r = await targets.checkTarget((req.body || {}).address, t, io);
    audit.log(req, 'deploy.target_check', r.host || r.input, `valid=${r.valid} authorized=${r.authorized}${r.authorized ? ' rule=' + r.matched_rule : ''} probe=${r.reachability ? (r.reachability.checked ? (r.reachability.results.some((x) => x.open) ? 'open' : 'closed') : 'not_run') : 'n/a'}`, r.valid && r.authorized ? 'ok' : 'denied');
    return { check: r, policy: { authorized_targets_configured: t.configured, probe: t.probe, probe_ports: t.probe === 'tcp' ? t.ports : [], problems: t.problems },
      remote_install: { available: false, note: 'This deployment has no remote-execution or device-management integration, so nothing can be installed from here. Authorizing a target only allows creating a deployment whose command you run on the host.' } };
  }));

  app.post('/deployments/plan', ...h('deploy', async (req) => {
    legacyUse(req, '/deployments/plan');
    let b = req.body || {}; const c = cfg(); const cat = pkg.catalog(c);
    if (b.target_kind === 'address') { const a = await addressTarget(b); if (a.err) return a.err; b = a.body; }
    const hs = b.asset_id ? await host(b.asset_id) : null;
    if (b.target_kind === 'existing' && !hs) return { __status: 404, error: 'That host is not in the inventory.' };
    return { plan: pkg.plan(c, cat, { target_kind: b.target_kind, platform: b.platform, arch: b.arch, mode: b.mode, version: b.version, profile: b.profile }, hs), target: hs ? { asset_id: hs.asset_id, hostname: hs.hostname, os: `${hs.os_name} ${hs.os_version}`.trim(), agent_version: hs.agent_version, agent_runtime: hs.agent_runtime, last_heartbeat: hs.last_heartbeat } : null };
  }));

  async function createFrom(req, b, retryOf) {
    const c = cfg(); const cat = pkg.catalog(c); let addr = null;
    if (b.target_kind === 'address') { const a = await addressTarget(b); if (a.err) { audit.log(req, 'deploy.create', String(b.target_address || '').slice(0, 80), a.err.error, 'denied'); return a.err; } addr = a.check; b = a.body; }
    const hs = b.asset_id ? await host(b.asset_id) : null;
    if (b.target_kind === 'existing' && !hs) return { __status: 404, error: 'That host is not in the inventory.' };
    if (!['existing', 'new', 'address'].includes(b.target_kind)) return deny('Choose an existing host or a new host.');
    const label = addr ? addr.host : b.target_kind === 'existing' ? hs.hostname || hs.asset_id : String(b.target_label || '').trim().slice(0, 80);
    if (!label || !(addr ? /^[A-Za-z0-9.:-]{1,253}$/ : /^[A-Za-z0-9._ -]{1,80}$/).test(label)) return deny('Give the new host a label of letters, digits, dot, dash, space or underscore.');
    const pl = pkg.plan(c, cat, { target_kind: b.target_kind, platform: b.platform, arch: b.arch, mode: b.mode, version: b.version, profile: b.profile }, hs);
    if (!pl.ok) return { __status: 400, error: pl.blockers[0], blockers: pl.blockers };
    if (!retryOf && String(b.confirm || '') !== label) return { __status: 400, error: `Confirmation does not match. Type the target name exactly: ${label}`, code: 'confirm_required' };   // an explicit confirmation step, never skipped
    const p = c.manifest && cat.packages.find((x) => x.approved && x.platform === b.platform && x.version === b.version && x.archs.includes(b.arch));   // the package comes from the approved list, never from the browser
    const body = { target_kind: b.target_kind, target_label: label, asset_id: hs ? hs.asset_id : (b.asset_id || ''), platform: b.platform, arch: b.arch, mode: b.mode, version: p.version, package_sha256: p.sha256, profile: pl.package.profile,
      requested_by: req.user.name, idempotency_key: typeof b.idempotency_key === 'string' ? b.idempotency_key.slice(0, 64) : '', ttl_min: c.tokenTtlMin, checkin_timeout_min: c.checkinTimeoutMin, stall_min: c.stallMin };
    const r = retryOf ? await ingest(`/v1/admin/deployments/${encodeURIComponent(retryOf)}/retry`, 'POST', { by: req.user.name, ttl_min: c.tokenTtlMin, checkin_timeout_min: c.checkinTimeoutMin, stall_min: c.stallMin }) : await ingest('/v1/admin/deployments', 'POST', body);
    if (r.status >= 400) { audit.log(req, retryOf ? 'deploy.retry' : 'deploy.create', label, `refused: ${fail(r).error}`, 'denied'); return fail(r); }
    const d = r.body.deployment;
    audit.log(req, retryOf ? 'deploy.retry' : 'deploy.create', `${d.id} ${label}`, `${d.mode} ${d.version} ${d.platform}/${d.arch} profile=${d.profile} attempt=${d.attempt}${addr ? ` address=${addr.host} allowlist=${addr.matched_rule}` : ''}`);     // never the token
    return { deployment: view(d), token: r.body.token || null, token_note: r.body.token ? `Shown once. Valid ${c.tokenTtlMin} minutes, single use, bound to this deployment only. It is not part of the command: the host script asks for it (input hidden).` : 'This was an identical repeat of an earlier request: no new token was issued.',
      commands: r.body.token ? pkg.commands(c, p, d) : null, manual: true, manual_note: 'This console does not install anything on the host. Run the command on the host yourself.' };
  }

  app.post('/deployments', ...h('deploy', async (req) => createFrom(req, req.body || {}, null)));

  app.get('/deployments', ...h('read', async (req) => {
    const qs = new URLSearchParams(); if (req.query.status) qs.set('status', String(req.query.status).slice(0, 20)); if (req.query.asset) qs.set('asset_id', String(req.query.asset).slice(0, 200)); qs.set('limit', String(Math.min(parseInt(req.query.limit || '50', 10) || 50, 200)));
    const r = await ingest('/v1/admin/deployments?' + qs); if (r.status >= 400) return fail(r);
    return { deployments: (r.body.deployments || []).map(view) };
  }));

  app.get('/deployments/:id', ...h('read', async (req) => {
    if (!pkg.DEP_RX.test(req.params.id)) return { __status: 400, error: 'Invalid deployment id.' };
    const r = await ingest('/v1/admin/deployments/' + req.params.id); if (r.status >= 400) return fail(r);
    const d = view(r.body.deployment); let commands = null;
    if (require('../auth').can(req.user.role, 'deploy') && (!d.active ? ['failed', 'timed_out', 'cancelled'].includes(d.status) : true)) {
      const c = cfg(); const cat = pkg.catalog(c); const p = cat.packages.find((x) => x.approved && x.platform === d.platform && x.version === d.version && x.sha256 === d.package_sha256);
      if (p && c.serverUrl) { try { const cm = pkg.commands(c, p, d); commands = d.active ? { shell: cm.shell, run: cm.run, note: cm.note } : { shell: cm.shell, cleanup: cm.cleanup, note: cm.note }; } catch { commands = null; } }
    }
    return { deployment: d, events: r.body.events, commands, link: d.agent_id ? { agent_id: d.agent_id, host: `#/assets?asset=${encodeURIComponent(d.agent_id)}` } : null };
  }));

  app.post('/deployments/:id/cancel', ...h('deploy', async (req) => {
    if (!pkg.DEP_RX.test(req.params.id)) return { __status: 400, error: 'Invalid deployment id.' };
    const r = await ingest(`/v1/admin/deployments/${req.params.id}/cancel`, 'POST', { by: req.user.name });
    if (r.status >= 400) { audit.log(req, 'deploy.cancel', req.params.id, fail(r).error, 'denied'); return fail(r); }
    audit.log(req, 'deploy.cancel', req.params.id, r.body.revoked_agent ? `token revoked; unconfirmed agent ${r.body.revoked_agent} revoked` : 'token revoked');
    return { deployment: view(r.body.deployment), revoked_agent: r.body.revoked_agent || null };
  }));

  app.post('/deployments/:id/retry', ...h('deploy', async (req) => {
    if (!pkg.DEP_RX.test(req.params.id)) return { __status: 400, error: 'Invalid deployment id.' };
    const old = await ingest('/v1/admin/deployments/' + req.params.id); if (old.status >= 400) return fail(old);
    const d = old.body.deployment; const c = cfg(); const cat = pkg.catalog(c);
    const p = cat.packages.find((x) => x.approved && x.platform === d.platform && x.version === d.version && x.sha256 === d.package_sha256);
    if (!p) return { __status: 409, error: 'That package version is no longer approved. Create a new deployment with an approved version.', code: 'package_not_approved' };
    return createFrom(req, { target_kind: d.target_kind, target_address: d.target_kind === 'address' ? d.target_label : undefined, asset_id: d.asset_id, target_label: d.target_label, platform: d.platform, arch: d.arch, mode: d.mode, version: d.version, profile: d.profile }, req.params.id);
  }));
};
module.exports._pure = { nextAction, view, fail };
