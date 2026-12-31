'use strict';
// Rule suppressions (docs/suppressions.md, migration 021). A suppression tells the PROCESSOR not to raise an alert for one rule in a narrow scope for a limited time. Rules for this file:
//  * an expiry is mandatory and capped (SUPPRESSION_MAX_DAYS, default 90); there is no permanent suppression;
//  * the scope must name an asset, a user or a source address; a rule-wide suppression (no scope) is administrator-only and capped at 30 days;
//  * the event behind a suppressed alert is still stored (tagged `suppressed:<id>`), so this page can show what was held back and Threat Hunting can find it;
//  * created and removed by people only, every change is audited, and removal is a new row (history is kept). Nothing here touches a host.
const crypto = require('crypto');
const net = require('net');
const ch = require('../ch');
const audit = require('../audit');
const auth = require('../auth');

const MAX_DAYS = Math.min(Math.max(parseInt(process.env.SUPPRESSION_MAX_DAYS || '90', 10) || 90, 1), 365);
const GLOBAL_MAX_DAYS = 30;
const MAX_ACTIVE = Math.min(Math.max(parseInt(process.env.SUPPRESSION_MAX_ACTIVE || '200', 10) || 200, 10), 2000);
const MSG = 'rule suppressions are not set up yet: apply migration 021 (db/clickhouse/migrations/021_rule_suppressions.sql) and its grants';
const missing = (e) => /UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String((e && e.message) || e));
const ID = /^[A-Za-z0-9_-]{1,40}$/;

/** '5710' -> 'wazuh-5710'; 'wazuh-5710' and native 'sx-...' ids are kept; anything else is refused. */
function normRule(v) {
  const s = String(v || '').trim().toLowerCase();
  if (/^\d{1,7}$/.test(s)) return 'wazuh-' + s;
  if (/^wazuh-\d{1,7}$/.test(s) || /^sx-[a-z0-9-]{1,40}$/.test(s)) return s;
  return '';
}
const stateOf = (r, now = Date.now()) => (r.status === 'removed' ? 'removed' : Date.parse(String(r.expires_ts).replace(' ', 'T') + 'Z') <= now ? 'expired' : 'active');

module.exports = (app, h) => {
  const guard = (fn) => async (req, res) => { try { return await fn(req, res); } catch (e) { if (missing(e)) return { __status: 503, error: MSG }; throw e; } };

  app.get('/suppressions', ...h('read', guard(async (req) => {
    const want = String(req.query.status || 'active');
    const rows = await ch.query('SELECT suppression_id, rule_id, asset_id, user, src_ip, reason, created_by, created_ts, expires_ts, status, removed_by, removed_reason, removed_ts FROM siem.rule_suppressions FINAL ORDER BY created_ts DESC LIMIT 1000');
    const now = Date.now();
    let out = rows.map((r) => ({ ...r, state: stateOf(r, now) }));
    const counts = out.reduce((m, r) => { m[r.state] = (m[r.state] || 0) + 1; return m; }, {});
    if (['active', 'expired', 'removed'].includes(want)) out = out.filter((r) => r.state === want);
    if (req.query.rule) out = out.filter((r) => r.rule_id === normRule(req.query.rule));
    // what each suppression held back in the last 30 days: events carrying its tag (the alerts were not raised, the events were kept)
    let hits = {}; let hitsNote = null;
    try {
      const hr = await ch.query("SELECT arrayJoin(arrayFilter(g -> startsWith(g, 'suppressed:'), rule_groups)) AS g, count() AS n, max(ts) AS last FROM siem.events WHERE ts > now() - INTERVAL 30 DAY AND has(rule_groups, 'suppressed') GROUP BY g");
      hits = Object.fromEntries(hr.map((x) => [x.g.slice('suppressed:'.length), { n: Number(x.n), last: x.last }]));
    } catch (e) { hitsNote = 'The held-back counts could not be read right now.'; }
    out = out.map((r) => ({ ...r, held_back_30d: (hits[r.suppression_id] || {}).n || 0, last_held_back: (hits[r.suppression_id] || {}).last || null }));
    return { rows: out, total: out.length, counts, limits: { max_days: MAX_DAYS, global_max_days: GLOBAL_MAX_DAYS, max_active: MAX_ACTIVE }, hits_note: hitsNote,
      note: 'A suppression stops the processor from raising an alert; the event is kept and tagged. It takes effect within about a minute and ends at its expiry on its own.' };
  }), { csv: { name: 'suppressions', paged: false, columns: ['suppression_id', 'rule_id', 'asset_id', 'user', 'src_ip', 'state', 'reason', 'created_by', 'created_ts', 'expires_ts', 'held_back_30d', 'last_held_back', 'removed_by', 'removed_reason', 'removed_ts'] } }));

  app.post('/suppressions', ...h('allowlist', guard(async (req) => {
    const b = req.body || {};
    const rule = normRule(b.rule_id); if (!rule) return { __status: 400, error: 'rule_id must be a Wazuh rule number (for example 5710) or a native rule id (for example sx-win-100)' };
    const asset = String(b.asset_id || '').trim().slice(0, 200); const user = String(b.user || '').trim().slice(0, 80); const ip = String(b.src_ip || '').trim();
    if (ip && !net.isIP(ip)) return { __status: 400, error: 'src_ip must be an IP address' };
    if (/[\u0000-\u001f<>]/.test(user)) return { __status: 400, error: 'user contains characters that are not allowed' };
    const scoped = !!(asset || user || ip);
    const isAdmin = auth.can(req.user.role, 'admin');
    if (!scoped && !(isAdmin && b.global === true)) return { __status: 400, error: 'name at least one of asset_id, user or src_ip; a suppression for the whole rule is administrator-only and needs global: true' };
    const days = Number(b.days);
    const cap = scoped ? MAX_DAYS : GLOBAL_MAX_DAYS;
    if (!Number.isInteger(days) || days < 1 || days > cap) return { __status: 400, error: `days must be a whole number from 1 to ${cap}: a suppression always expires` };
    const reason = String(b.reason || '').trim();
    if (reason.length < 10 || reason.length > 500) return { __status: 400, error: 'a reason of 10 to 500 characters is required (why is this activity expected?)' };
    if (b.confirm !== true) return { __status: 400, error: 'confirm: true is required: this stops alerts from being raised for the scope you named' };
    if (asset) { const a = await ch.query('SELECT asset_id FROM siem.assets WHERE asset_id = {id:String} LIMIT 1', { id: asset }); if (!a[0]) return { __status: 404, error: 'asset not found' }; }
    const cur = await ch.query("SELECT suppression_id, rule_id, asset_id, user, src_ip, expires_ts FROM siem.rule_suppressions FINAL WHERE status = 'active' AND expires_ts > now64(3)");
    if (cur.length >= MAX_ACTIVE) return { __status: 409, error: `there are already ${cur.length} active suppressions (limit ${MAX_ACTIVE}); remove ones that are no longer needed` };
    const same = cur.find((r) => r.rule_id === rule && r.asset_id === asset && (r.user || '').toLowerCase() === user.toLowerCase() && r.src_ip === ip);
    if (same) return { __status: 409, error: `an identical suppression is already active (${same.suppression_id}); remove it first or let it expire`, suppression_id: same.suppression_id };
    const now = new Date(); const exp = new Date(now.getTime() + days * 86400000); const id = 'sup-' + crypto.randomBytes(5).toString('hex');
    await ch.insert('rule_suppressions', [{ suppression_id: id, rule_id: rule, asset_id: asset, user, src_ip: ip, reason, created_by: req.user.name, created_ts: ch.ts(now), expires_ts: ch.ts(exp), status: 'active',
      removed_by: '', removed_reason: '', removed_ts: '1970-01-01 00:00:00.000', updated_ts: ch.ts(now) }]);
    audit.log(req, 'suppression.create', id, `${rule} asset=${asset || '-'} user=${user || '-'} src=${ip || '-'} until ${ch.ts(exp)} (${days} d): ${reason.slice(0, 120)}`);
    return { ok: true, suppression_id: id, expires_ts: ch.ts(exp), takes_effect: 'within about a minute (the processor reloads suppressions every minute)' };
  })));

  app.post('/suppressions/:id/remove', ...h('allowlist', guard(async (req) => {
    const id = String(req.params.id); if (!ID.test(id)) return { __status: 400, error: 'invalid id' };
    const reason = String((req.body || {}).reason || '').trim();
    if (reason.length < 5 || reason.length > 500) return { __status: 400, error: 'a reason of 5 to 500 characters is required' };
    const r = (await ch.query('SELECT * FROM siem.rule_suppressions FINAL WHERE suppression_id = {id:String}', { id }))[0];
    if (!r) return { __status: 404, error: 'suppression not found' };
    if (r.status === 'removed') return { __status: 409, error: 'this suppression was already removed' };
    const now = ch.ts(new Date());
    await ch.insert('rule_suppressions', [{ ...r, status: 'removed', removed_by: req.user.name, removed_reason: reason, removed_ts: now, updated_ts: now }]);
    audit.log(req, 'suppression.remove', id, `${r.rule_id} asset=${r.asset_id || '-'} user=${r.user || '-'} src=${r.src_ip || '-'}: ${reason.slice(0, 120)}`);
    return { ok: true, takes_effect: 'within about a minute' };
  })));
};
module.exports._pure = { normRule, stateOf, MAX_DAYS, GLOBAL_MAX_DAYS };
