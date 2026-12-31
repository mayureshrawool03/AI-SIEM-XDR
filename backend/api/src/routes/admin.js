'use strict';
const ch = require('../ch');
const audit = require('../audit');
const crypto = require('crypto');
const auth = require('../auth');
const users = require('../users');
const INGEST = (process.env.INGEST_ADMIN_URL || 'http://ingest:8483').replace(/\/$/, '');
const ADMIN_TOKEN = process.env.INGEST_ADMIN_TOKEN || '';
const AI = (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const { page } = require('../filters');

async function ingest(path, method = 'GET', body) {
  const r = await fetch(INGEST + path, { method, headers: { 'X-Admin-Token': ADMIN_TOKEN, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(8000) });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, body: j };
}

const TOKEN_MAX_USES = 100;
const TOKEN_MAX_HOURS = 168;
/** up | down | unknown (| off for AI). Kafka can only be tested by the ingest service: its /readyz says "kafka_unavailable" when the test failed. Anything else that is not a
 *  success (no answer, another status) says nothing about Kafka, so Kafka is unknown, not down. ready, ai: results of the probes */
function serviceStates(chOk, ready, ai, aiTurnedOff = false) {
  const answered = !!ready.status; const said = (ready.body || {}).status;
  const health = ai.body || {};
  return {
    clickhouse: chOk ? 'up' : 'down',
    ingest: ready.ok || said === 'kafka_unavailable' ? 'up' : answered ? 'unknown' : 'down',
    kafka: ready.ok ? 'up' : said === 'kafka_unavailable' ? 'down' : 'unknown',
    ai: aiTurnedOff || (ai.ok && health.enabled === false) ? 'off' : ai.ok ? 'up' : ai.status ? 'unknown' : 'down',
  };
}
module.exports = (app, h) => {
  app.get('/admin/agents', ...h('admin', async (req) => {
    audit.log(req, 'admin.agents.list', '-');
    const r = await ingest('/v1/admin/agents'); return r.body;
  }));
  // An enrollment token lets devices register. One token may serve a group of devices, always with a maximum number of uses and an expiry (README "Enrolling many devices").
  // A value outside the limits is refused, never silently changed: a rollout script must get exactly what it asked for or nothing.
  app.post('/admin/tokens', ...h('admin', async (req) => {
    const b = req.body || {};
    const kind = ['agent', 'collector'].includes(b.kind) ? b.kind : 'agent';   // generator tokens are created by scripts only
    const whole = (v, def, max) => { if (v === undefined || v === null || v === '') return def; const n = Number(v); return Number.isInteger(n) && n >= 1 && n <= max ? n : null; };
    const uses = whole(b.max_uses, 1, TOKEN_MAX_USES), hours = whole(b.ttl_hours, 24, TOKEN_MAX_HOURS);
    if (uses === null) return { __status: 400, error: `the number of devices must be a whole number from 1 to ${TOKEN_MAX_USES}` };
    if (hours === null) return { __status: 400, error: `the validity must be a whole number of hours from 1 to ${TOKEN_MAX_HOURS}` };
    const label = String(b.label || '').slice(0, 80);
    const r = await ingest('/v1/admin/tokens', 'POST', { kind, label, scope: kind === 'collector' ? String(b.scope || '').slice(0, 40) : '', ttl_hours: hours, max_uses: uses });
    const made = r.status === 200;
    audit.log(req, 'admin.token.create', (made && r.body && r.body.id) || kind, `${kind}, up to ${uses} device(s), valid ${hours} h${label ? ', label: ' + label : ''}`, made ? 'ok' : 'failed');
    return { __status: r.status, ...r.body };
  }));
  const OLD_INGEST = 'the ingest service does not support listing or cancelling tokens yet: deploy the new ingest image';
  app.get('/admin/tokens', ...h('admin', async () => {
    const r = await ingest('/v1/admin/tokens');
    if (r.status === 404 || r.status === 405) return { __status: 503, error: OLD_INGEST };
    return { __status: r.status, ...r.body };
  }));
  app.post('/admin/tokens/:id/revoke', ...h('admin', async (req) => {
    const id = String(req.params.id);
    if (!/^t-[0-9a-f]{8}$/.test(id)) return { __status: 400, error: 'token id is not valid' };
    const r = await ingest(`/v1/admin/tokens/${id}/revoke`, 'POST');
    audit.log(req, 'admin.token.revoke', id, r.status === 200 ? `after ${r.body.uses} use(s)` : 'not revoked', r.status === 200 ? 'ok' : 'failed');
    if (r.status === 404) return { __status: 404, error: 'no such enrollment token (or the ingest image is older than this console)' };
    return { __status: r.status, ...r.body };
  }));
  app.post('/admin/agents/:id/revoke', ...h('admin', async (req) => {
    const r = await ingest(`/v1/admin/agents/${encodeURIComponent(req.params.id)}/revoke`, 'POST');
    audit.log(req, 'admin.agent.revoke', req.params.id);
    return { __status: r.status, ...r.body };
  }));
  // ---- user accounts (siem.app_users). The built-in logins are listed but can only be changed through the deployment secrets.
  // Reading (list, details, activity) needs view_users (admin and super admin); CREATING an account needs create_users (admin and super admin); resetting a password needs reset_passwords (admin: viewer and analyst accounts only; super admin: any); changing a role or deactivating needs manage_users (super admin). Every refusal is audited. The model has no tenants and no
  // deletion: accounts are deactivated, never removed, so the audit trail keeps pointing at a real account. Passwords are only ever received, hashed (scrypt) and stored as a hash: no response carries one.
  const tableMsg = 'user accounts are not set up yet: apply migration 008 (db/clickhouse/migrations/008_app_users.sql) and its grant';
  const guard = (fn) => async (req) => { try { return await fn(req); } catch (e) { if (users.missingTable(e)) return { __status: 503, error: tableMsg }; throw e; } };
  const denied = (perm) => (req, res, next) => { if (!req.user || !auth.can(req.user.role, perm)) audit.log(req, 'admin.users.denied', `${req.method} ${req.path}`.slice(0, 200), `needs ${perm}`, 'denied'); next(); };
  const route = (method, p, perm, fn) => app[method](p, denied(perm), ...h(perm, guard(fn)));
  const RANK = auth.ROLE_RANK;
  const rankOf = (r) => RANK[r] || 0;
  const refuse = (req, action, name, reason, status = 409, code) => { audit.log(req, action, name, `refused: ${reason}`, 'denied'); return { __status: status, error: reason, ...(code ? { code } : {}) }; };
  // sensitive changes must name their target: the caller sends confirm=<username>, so a stray or replayed request cannot change an account by accident (the console asks the administrator to type it)
  const confirmed = (req, name) => String((req.body || {}).confirm || '').trim().toLowerCase() === name;
  const needConfirm = (req, action, name) => refuse(req, action, name, `confirmation required: send confirm="${name}"`, 400, 'confirmation_required');
  const enabledSupers = async (except) => {      // how many enabled super admins exist, not counting `except`
    const builtin = auth.builtinList().filter((b) => b.role === 'super_admin').length;
    const rows = await users.list();
    return builtin + rows.filter((r) => r.role === 'super_admin' && !r.disabled && r.username !== except).length;
  };
  // who may have their password reset by this caller: never a built-in login (deployment secrets) or the caller's own account; a super admin may reset any account up to their own rank, an admin only an
  // account BELOW their own (a peer's password would let one admin sign in as another). The server decides; the console only shows the button where this is true.
  const canResetPassword = (actor, u) => !u.builtin && u.username !== actor.name && (auth.can(actor.role, 'manage_users') ? rankOf(u.role) <= rankOf(actor.role) : auth.can(actor.role, 'reset_passwords') && rankOf(u.role) < rankOf(actor.role));
  const target = async (req) => {
    const name = users.normName(req.params.name);
    if (auth.isBuiltin(name)) return { err: { __status: 409, error: `'${name}' is a built-in login managed by the deployment secrets` } };
    const d = await users.lookup(name);
    if (!d) return { err: { __status: 404, error: 'no such user' } };
    if (rankOf(d.role) > rankOf(req.user.role)) return { err: refuse(req, 'admin.user.denied', name, 'you cannot change an account with a higher role than your own', 403) };
    return { name, d };
  };
  const ymd = (v) => { const s = String(v || ''); return /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s + 'T00:00:00Z')) ? s : ''; };
  const SORTS = { username: (a, b) => a.username.localeCompare(b.username), role: (a, b) => rankOf(b.role) - rankOf(a.role) || a.username.localeCompare(b.username),
    created: (a, b) => String(b.created_ts || '').localeCompare(String(a.created_ts || '')) || a.username.localeCompare(b.username), last_login: (a, b) => String(b.last_login || '').localeCompare(String(a.last_login || '')) || a.username.localeCompare(b.username) };
  route('get', '/admin/users', 'view_users', async (req) => {
    const q = String(req.query.q || '').trim().toLowerCase().slice(0, 64); const role = users.ROLES.includes(req.query.role) ? req.query.role : '';
    const status = ['active', 'disabled'].includes(req.query.status) ? req.query.status : ''; const from = ymd(req.query.created_from), to = ymd(req.query.created_to);
    const all = auth.builtinList().map((b) => ({ username: b.username, role: b.role, disabled: 0, builtin: true, created_ts: null, created_by: 'deployment secrets', updated_ts: null, updated_by: '' }))
      .concat((await users.list()).map((r) => ({ ...r, disabled: Number(r.disabled) ? 1 : 0, builtin: false })));
    // last sign-in comes from the audit log (there is no last-login column): null means "no successful sign-in recorded", false means the audit log could not be read
    let logins = {}; let loginsOk = true;
    try { const rows = await ch.query("SELECT user, toString(max(ts)) AS last_login FROM siem.audit_log WHERE action = 'auth.login' AND outcome = 'ok' AND user IN {names:Array(String)} GROUP BY user", { names: all.map((u) => u.username) }); logins = Object.fromEntries(rows.map((r) => [r.user, r.last_login])); }
    catch { loginsOk = false; }
    const withLogin = all.map((u) => ({ ...u, last_login: loginsOk ? (logins[u.username] || null) : null }));
    const counts = { total: withLogin.length, active: withLogin.filter((u) => !u.disabled).length, disabled: withLogin.filter((u) => u.disabled).length, by_role: Object.fromEntries(users.ROLES.map((r) => [r, withLogin.filter((u) => u.role === r).length])) };
    const rows = withLogin.filter((u) => (!q || u.username.includes(q) || String(u.created_by || '').toLowerCase().includes(q)) && (!role || u.role === role) && (!status || (status === 'disabled') === !!u.disabled)
      && (!from || (u.created_ts && String(u.created_ts).slice(0, 10) >= from)) && (!to || (u.created_ts && String(u.created_ts).slice(0, 10) <= to)));
    const sortKey = Object.prototype.hasOwnProperty.call(SORTS, req.query.sort) ? req.query.sort : 'username'; rows.sort(SORTS[sortKey]); if (String(req.query.order).toLowerCase() === 'desc' && sortKey === 'username') rows.reverse();
    const limit = [25, 50, 100].includes(Number(req.query.limit)) ? Number(req.query.limit) : 25; const offset = Math.min(Math.max(parseInt(req.query.offset || '0', 10) || 0, 0), 10000);
    audit.log(req, 'admin.users.list', '-', [q && `q=${q}`, role && `role=${role}`, status && `status=${status}`].filter(Boolean).join(' '));
    return { roles: users.ROLES, me: req.user.name, my_role: req.user.role, can_manage: auth.can(req.user.role, 'manage_users'), can_create: auth.can(req.user.role, 'create_users'), can_reset: auth.can(req.user.role, 'reset_passwords'), can_delete: auth.can(req.user.role, 'delete_users'), assignable_roles: users.ROLES.filter((r) => rankOf(r) <= rankOf(req.user.role)), creatable_roles: auth.can(req.user.role, 'create_users') ? users.ROLES.slice() : [],
      total: rows.length, limit, offset, sort: sortKey, counts, last_login_available: loginsOk, created_filter_excludes_builtin: !!(from || to),
      users: rows.slice(offset, offset + limit).map((u) => ({ ...u, can_reset_password: canResetPassword(req.user, u), can_delete: canDelete(req.user, u) })), note: 'There is no tenant or organisation in this application: every administrator sees every console account. Deleting an account (super admin only) removes it from this list but keeps its audit records; deactivating keeps it listed.' };
  });
  // what the audit log holds about one account: what it did (sign-ins, requests it made) and what administrators did to it (created, role, deactivated, password reset), with before and after values. No secrets are in the log.
  route('get', '/admin/users/:name/activity', 'view_users', async (req) => {
    const name = users.normName(req.params.name);
    if (!/^[a-z0-9][a-z0-9._@-]{2,63}$/.test(name)) return { __status: 400, error: 'invalid username' };
    if (!auth.isBuiltin(name) && !(await users.lookup(name))) return { __status: 404, error: 'no such user' };
    let rows;
    try { rows = await ch.query("SELECT toString(ts) AS ts, user AS actor, role, action, resource, detail, ip, outcome FROM siem.audit_log WHERE (user = {u:String} OR (resource = {u:String} AND startsWith(action, 'admin.user.'))) AND action NOT IN ('admin.users.list', 'admin.user.activity') ORDER BY ts DESC LIMIT 100", { u: name }); }
    catch (e) { return { __status: 503, error: 'the audit log could not be read, so this account\'s history is unavailable' }; }
    audit.log(req, 'admin.user.activity', name, '');
    return { username: name, rows: rows.map((r) => ({ ...r, direction: r.actor === name ? 'by' : 'on' })), limit: 100, note: 'The newest 100 records. The audit log keeps 365 days.' };
  });
  // A password an administrator sets is a TEMPORARY one: the person must replace it at first sign-in (users.must_change, migration 017). Without that column it could not be enforced, so it is refused, not skipped.
  const needMustChange = () => ({ __status: 503, code: 'migration_required', error: 'Forcing a password change at first sign-in needs database migration 017 (db/clickhouse/migrations/017_must_change_password.sql), which has not been applied. Nothing was changed.' });
  route('post', '/admin/users', 'create_users', async (req) => {
    if (!users.mustChangeSupported()) return needMustChange();
    const b = req.body || {}; const name = users.normName(b.username); const role = String(b.role || '');
    const bad = users.nameError(name) || (!users.ROLES.includes(role) && 'role must be viewer, analyst, admin or super_admin') || users.passwordError(b.password, name);
    if (bad) return { __status: 400, error: bad };
    // Deliberate exception to the rank rule: anyone holding create_users (admin, super admin) may create an account of ANY role, super admin included; the typed confirmation below is required for admin and above and the creation is audited.
    if (rankOf(role) >= RANK.admin && !confirmed(req, name)) return needConfirm(req, 'admin.user.create', name);       // an administrator account is created deliberately
    const prior = auth.isBuiltin(name) ? { role: 'builtin' } : await users.lookup(name, { raw: true });
    if (prior && prior.role === users.DELETED) return refuse(req, 'admin.user.create', name, 'that username belonged to an account that was deleted; choose a different username so the audit history stays with the old account');
    if (prior) return refuse(req, 'admin.user.create', name, 'that username already exists');
    await users.save({ username: name, role, ...users.hashPassword(b.password), disabled: 0, must_change: 1 }, { pw_changed_ts: ch.ts(new Date()) }, req.user.name);
    audit.log(req, 'admin.user.create', name, `role=${role}; disabled=0; created_by=${req.user.name}; must_change=1`);
    return { username: name, role, disabled: 0, created_by: req.user.name, must_change: 1, note: 'The password you set is temporary: the person must choose their own at first sign-in.' };
  });
  route('post', '/admin/users/:name/role', 'manage_users', async (req) => {
    const t = await target(req); if (t.err) return t.err;
    const role = String((req.body || {}).role || '');
    if (!users.ROLES.includes(role)) return { __status: 400, error: 'role must be viewer, analyst, admin or super_admin' };
    if (t.name === req.user.name) return refuse(req, 'admin.user.role', t.name, 'you cannot change your own role');
    if (rankOf(role) > rankOf(req.user.role)) return refuse(req, 'admin.user.role', t.name, 'you cannot assign a role higher than your own', 403);
    if (!confirmed(req, t.name)) return needConfirm(req, 'admin.user.role', t.name);
    if (t.d.role === role) return { __status: 409, error: `${t.name} already has the role ${role}` };
    if (t.d.role === 'super_admin' && role !== 'super_admin' && !t.d.disabled && await enabledSupers(t.name) < 1) return refuse(req, 'admin.user.role', t.name, 'at least one enabled super admin must remain');
    await users.save(t.d, { role }, req.user.name);
    audit.log(req, 'admin.user.role', t.name, `role: ${t.d.role} -> ${role}`);
    return { username: t.name, role, previous_role: t.d.role };
  });
  route('post', '/admin/users/:name/disabled', 'manage_users', async (req) => {
    const t = await target(req); if (t.err) return t.err;
    const disabled = (req.body || {}).disabled ? 1 : 0;
    if (t.name === req.user.name && disabled) return refuse(req, disabled ? 'admin.user.disable' : 'admin.user.enable', t.name, 'you cannot disable your own account');
    if (!confirmed(req, t.name)) return needConfirm(req, disabled ? 'admin.user.disable' : 'admin.user.enable', t.name);
    if (Number(t.d.disabled) === disabled) return { __status: 409, error: disabled ? `${t.name} is already deactivated` : `${t.name} is already active` };
    if (disabled && t.d.role === 'super_admin' && !t.d.disabled && await enabledSupers(t.name) < 1) return refuse(req, 'admin.user.disable', t.name, 'at least one enabled super admin must remain');
    await users.save(t.d, { disabled }, req.user.name);
    audit.log(req, disabled ? 'admin.user.disable' : 'admin.user.enable', t.name, `disabled: ${Number(t.d.disabled) ? 1 : 0} -> ${disabled}; role=${t.d.role}`);
    return { username: t.name, disabled };
  });
  // who may delete this account: a super admin any non-built-in account up to their own rank, an admin only an account BELOW their own (viewer, analyst), never themselves. The server decides; the console only shows the button where this is true.
  const canDelete = (actor, u) => !u.builtin && u.username !== actor.name && auth.can(actor.role, 'delete_users') && (auth.can(actor.role, 'manage_users') ? rankOf(u.role) <= rankOf(actor.role) : rankOf(u.role) < rankOf(actor.role));
  // Deleting needs delete_users (admin, super admin), the typed username, and refuses: built-in logins, your own account, a higher-ranked account, and the last enabled super admin. Audited with the role it had.
  route('post', '/admin/users/:name/delete', 'delete_users', async (req) => {
    const t = await target(req); if (t.err) return t.err;
    if (t.name === req.user.name) return refuse(req, 'admin.user.delete', t.name, 'you cannot delete your own account');
    if (!canDelete(req.user, { username: t.name, role: t.d.role, builtin: false })) return refuse(req, 'admin.user.delete', t.name, 'an administrator can delete viewer and analyst accounts; ask a super admin to delete an account at your own level or above', 403);
    if (!confirmed(req, t.name)) return needConfirm(req, 'admin.user.delete', t.name);
    if (t.d.role === 'super_admin' && !t.d.disabled && await enabledSupers(t.name) < 1) return refuse(req, 'admin.user.delete', t.name, 'at least one enabled super admin must remain');
    await users.remove(t.d, req.user.name);
    audit.log(req, 'admin.user.delete', t.name, `deleted; role was ${t.d.role}; disabled was ${Number(t.d.disabled) ? 1 : 0}; created_by=${t.d.created_by || ''}`);
    return { username: t.name, deleted: true, previous_role: t.d.role, note: 'The account, its password and its sessions are gone. Its audit records remain and the username cannot be reused.' };
  });
  route('post', '/admin/users/:name/password', 'reset_passwords', async (req) => {
    if (!users.mustChangeSupported()) return needMustChange();
    const t = await target(req); if (t.err) return t.err;
    if (!canResetPassword(req.user, { username: t.name, role: t.d.role, builtin: false })) return refuse(req, 'admin.user.password', t.name, auth.can(req.user.role, 'manage_users') ? 'you cannot reset your own password here (use Change your password)' : 'an administrator can reset the password of a viewer or analyst account; ask a super admin for an account at your own level or above', 403);
    const pw = (req.body || {}).password; const bad = users.passwordError(pw, t.name);
    if (bad) return { __status: 400, error: bad };
    if (!confirmed(req, t.name)) return needConfirm(req, 'admin.user.password', t.name);
    await users.save(t.d, { ...users.hashPassword(pw), pw_changed_ts: ch.ts(new Date()), must_change: 1 }, req.user.name);   // also ends that user's open sessions
    audit.log(req, 'admin.user.password', t.name, 'password replaced by an administrator; open sessions ended; must_change=1');
    return { username: t.name, sessions_ended: true, must_change: 1, note: 'The password you set is temporary: the person must choose their own at next sign-in.' };
  });
  app.get('/admin/audit', ...h('admin', async (req) => {
    const p = page(req, ['ts', 'user', 'action'], 'ts');
    return { rows: await ch.query('SELECT ts, user, role, action, resource, detail, ip, outcome FROM siem.audit_log ORDER BY ts DESC LIMIT {lim:UInt32} OFFSET {off:UInt32}', { lim: p.limit, off: p.offset }) };
  }, { csv: { name: 'audit-log', pageSize: 200, columns: ['ts', 'user', 'role', 'action', 'resource', 'detail', 'ip', 'outcome'] } }));
  app.get('/admin/pipeline', ...h('read', async (req) => {
    const probe = async (url, init) => { try { const r = await fetch(url, { ...init, signal: AbortSignal.timeout(3000) }); return { ok: r.ok, status: r.status, body: await r.json().catch(() => ({})) }; } catch (e) { return { ok: false, error: e.name }; } };
    const isAdmin = auth.can(req.user.role, 'admin');
    const [chOk, ing, ready, ai, counts, lag, dl] = await Promise.all([
      ch.ping(), isAdmin ? ingest('/v1/admin/stats').catch(() => ({ body: null })) : { body: null }, probe(INGEST + '/readyz'), probe(AI + '/healthz'),
      ch.query("SELECT 'events' AS t, count() AS n FROM siem.events UNION ALL SELECT 'alerts', count() FROM siem.alerts UNION ALL SELECT 'fim_events', count() FROM siem.fim_events UNION ALL SELECT 'vuln_detections', count() FROM siem.vuln_detections UNION ALL SELECT 'ioc_matches', count() FROM siem.ioc_matches").catch(() => []),
      ch.query("SELECT dateDiff('second', max(ingest_ts), now64(3)) AS lag_s, max(ts) AS newest_event FROM siem.events").catch(() => [{}]),
      ch.query('SELECT received_at, reason, agent_id FROM siem.dead_letters ORDER BY received_at DESC LIMIT 20').catch(() => [])]);
    return { clickhouse: chOk, kafka_via_ingest: ready.ok, services: serviceStates(chOk, ready, ai, String(process.env.AI_ENABLED ?? 'true').toLowerCase() === 'false'), ingest: ing.body, ai: ai.body, counts, lag: lag[0], dead_letters: dl };
  }));
  app.get('/filters', ...h('read', async (req) => ({
    rows: await ch.query('SELECT filter_id, page, name, query FROM siem.saved_filters FINAL WHERE owner = {u:String} AND removed = 0 AND page = {p:String} ORDER BY name', { u: req.user.name, p: String(req.query.page || '') }) })));
  app.post('/filters', ...h('read', async (req) => {
    const b = req.body || {}; const name = String(b.name || '').trim().slice(0, 60);
    if (!name) return { __status: 400, error: 'name required' };
    const id = b.filter_id ? String(b.filter_id) : 'sf-' + crypto.randomBytes(5).toString('hex');
    await ch.insert('saved_filters', [{ filter_id: id, owner: req.user.name, page: String(b.page || '').slice(0, 40), name, query: String(b.query || '').slice(0, 1000), updated_ts: ch.ts(new Date()), removed: b.remove ? 1 : 0 }]);
    return { filter_id: id };
  }));
};
module.exports.serviceStates = serviceStates;
