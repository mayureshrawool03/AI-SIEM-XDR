'use strict';
// Detection rules (docs/detection-rules.md, migration 026): built-in Wazuh rules, managed Wazuh rules and custom rules.
//   GET  /rules, /rules/:uid, /rules/fields, /rules/changes, /rules/export          (read; export is admin)
//   POST /rules/validate, /rules/preview, /rules (create), /rules/import              (admin)
//   POST /rules/:uid/update | enable | disable | delete                               (admin)
//   GET  /rules/ai/status, POST /rules/ai                                            (ai; a draft needs admin)
// Rules for this file:
//  * validation and preview are done ONLY by the Python engine (through the ai service's /v1/rules/engine, which does not use the model). If it cannot be reached, nothing is created or
//    enabled; listing, disabling, deleting and exporting still work;
//  * nothing becomes active except through POST …/enable with confirm: true, which validates again. Create, import, edit and AI drafts never activate anything;
//  * every change appends a row to siem.detection_rules (the history) and an audit entry. Rule content is never written to a log or the audit entry;
//  * nothing here runs a response action or touches a host.
const crypto = require('crypto');
const fs = require('fs');
const ch = require('../ch');
const audit = require('../audit');
const auth = require('../auth');
const R = require('../rulemgmt');
const { timeRange } = require('../filters');
const rec = require('./recommendations');
const guidance = require('../guidance');
const { wazuhRules } = require('./modules');
const { wazuhRulesState } = require('../ruleswitch');

const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = () => process.env.AI_SERVICE_TOKEN || '';
const aiEnabled = () => String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';
const MITRE_FILE = process.env.MITRE_MAP || '/srv/ruleset/mitre_map.json';
let MITRE = {}; try { MITRE = JSON.parse(fs.readFileSync(MITRE_FILE, 'utf8')); } catch { /* names optional */ }
const NOT_SET_UP = 'managed rules are not set up yet: apply migration 026 (db/clickhouse/migrations/026_detection_rules.sql) and its grants. Built-in detection is unaffected.';
const missing = (e) => /UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String((e && e.message) || e));
const bad = (error, extra) => ({ __status: 400, error, ...extra });
const PREVIEW_MAX = 3000, MAX_CONTENT = 512 * 1024, MAX_AI_ACTIVE = 2, AI_WAIT_MS = 290000;
let aiActive = 0;
// one change at a time in this process: read, check, write must not interleave
let chain = Promise.resolve();
const serial = (fn) => { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; };

const HEAD_COLS = 'rule_uid, version, revision, kind, rule_id, name, level, groups, mitre, folder, status, active_version, compat, action, note, actor, toString(ts) AS ts';
async function heads() {
  return ch.query(`SELECT ${HEAD_COLS} FROM siem.detection_rules ORDER BY revision DESC, ts DESC, change_id DESC LIMIT 1 BY rule_uid`);
}
async function headsOrEmpty() { try { return { heads: await heads(), setup: '' }; } catch (e) { if (missing(e)) return { heads: [], setup: NOT_SET_UP }; throw e; } }
async function contentOf(uid, version) {
  const r = await ch.query("SELECT content, compat FROM siem.detection_rules WHERE rule_uid = {u:String} AND version = {v:UInt32} AND content != '' ORDER BY revision DESC, ts DESC LIMIT 1", { u: uid, v: Number(version) });
  return r[0] || null;
}
async function engineRows() { try { return await ch.query('SELECT instance, toString(ts) AS ts, report FROM siem.rule_engine_status FINAL WHERE siem.rule_engine_status.ts > now() - INTERVAL 1 DAY'); } catch { return []; } }
const firedCounts = async () => Object.fromEntries((await ch.query('SELECT rule_id AS k, count() AS n FROM siem.alerts WHERE ts > now() - INTERVAL 30 DAY GROUP BY k')).map((r) => [r.k, Number(r.n)]));

/** the deterministic engine. -> {ok: true, data} | {ok: false, response} */
async function engine(request) {
  const fail = (error, status = 503, code = 'engine_unavailable') => ({ ok: false, response: { __status: status, error, code } });
  let r;
  try { r = await rec.postJson(GW() + '/v1/rules/engine', { 'X-Service-Token': TOKEN(), 'Content-Type': 'application/json' }, JSON.stringify(request), 70000); }
  catch (e) {
    const why = e.name === 'TimeoutError' || e.name === 'AbortError' ? 'no reply in time' : e.code || e.message;
    return fail(`The rule engine could not be reached at ${GW()} (${why}). It runs in the "ai" service; no AI model is involved. Nothing was changed. Listing, disabling, deleting and exporting still work.`);
  }
  if (r.status === 404) return fail('The "ai" service does not have the rule engine yet: deploy the new ai image.');
  if (r.status === 401) return fail("The ai service refused this API's token: give both the same AI_SERVICE_TOKEN.");
  const j = r.json || {};
  if (r.status !== 200 || j.error) return fail(j.error || `the rule engine answered HTTP ${r.status}`, [413, 422, 429].includes(r.status) ? r.status : 503, j.code || 'engine_error');
  return { ok: true, data: j };
}

let catalogCache = null; let catalogFailedAt = 0; let catalogError = '';
async function engineCatalog() {
  if (catalogCache && Date.now() - catalogCache.at < 600000) return catalogCache.data;
  if (Date.now() - catalogFailedAt < 30000) return catalogCache ? catalogCache.data : null;
  const r = await engine({ op: 'catalog' });
  if (!r.ok) { catalogFailedAt = Date.now(); catalogError = r.response.error; console.error(`rule engine catalog failed: ${catalogError}`); return catalogCache ? catalogCache.data : null; }
  catalogCache = { at: Date.now(), data: r.data };
  return r.data;
}

/** what validation must know about the rules already running (for parents, groups and overrides) */
async function activeSet(all, without = '') {
  const active = []; const disabled = all.filter((x) => x.kind === 'vendored' && x.status === 'disabled').map((x) => x.rule_uid.split(':')[1]);
  for (const x of all.filter((y) => y.kind === 'wazuh' && y.status === 'enabled' && y.rule_uid !== without && Number(y.active_version) > 0)) {
    const c = await contentOf(x.rule_uid, x.active_version); if (c) active.push({ uid: x.rule_uid, version: Number(x.active_version), content: c.content });
  }
  return { active, disabled };
}

const compatOfValidation = (a) => JSON.stringify({ status: a.status, issues: (a.issues || a.errors || []).slice(0, 20).map((i) => (typeof i === 'string' ? { kind: 'invalid', message: i } : i)), refs: a.refs || {}, overrides_builtin: !!a.overrides_builtin });

/** validate one rule's content -> {error} | {rule: {kind, name, level, groups, mitre, content, compat, rid, status, issues, errors, warnings, facts}} */
async function validateOne(kind, content, all, uid) {
  if (kind === 'custom') {
    const r = await engine({ op: 'validate', kind, content }); if (!r.ok) return { error: r.response };
    const v = r.data; return { validation: v, rule: v.ok ? { kind, name: v.name, level: v.level, groups: v.groups, mitre: v.mitre, content: v.document, compat: JSON.stringify({ status: 'supported', issues: v.warnings.map((m) => ({ kind: 'note', message: m })) }), status: 'supported' } : null };
  }
  const set = await activeSet(all, uid);
  const r = await engine({ op: 'validate', kind, content, ...set }); if (!r.ok) return { error: r.response };
  const v = r.data;
  if (v.rules && v.rules.length !== 1) return { validation: v, rule: null, problem: 'the editor holds one rule at a time: use Import for a file with several rules' };
  const a = v.rules && v.rules[0];
  const usable = a && a.status !== 'invalid' && !v.errors.length;
  return { validation: v, rule: usable ? { kind, rid: a.id, name: a.description, level: a.level, groups: a.groups, mitre: a.mitre, content: a.xml, compat: compatOfValidation(a), status: a.status } : null };
}

function newRow(req, prev, patch) {
  return {
    rule_uid: patch.rule_uid || prev.rule_uid, version: patch.version ?? Number(prev.version), revision: prev ? Number(prev.revision) + 1 : 1, kind: patch.kind || prev.kind,
    rule_id: patch.rule_id || prev.rule_id, name: String(patch.name ?? prev.name).slice(0, 500), level: patch.level ?? Number(prev.level), groups: patch.groups ?? prev.groups ?? [], mitre: patch.mitre ?? prev.mitre ?? [],
    folder: String(patch.folder ?? (prev && prev.folder) ?? '').slice(0, 60), status: patch.status || prev.status, active_version: patch.active_version ?? Number((prev && prev.active_version) || 0),
    content: patch.content ?? '', compat: patch.compat ?? (prev && prev.compat) ?? '{}', action: patch.action, note: String(patch.note || '').slice(0, 300), actor: req.user.name, actor_role: req.user.role,
    change_id: crypto.randomUUID(), ts: ch.ts(new Date()),
  };
}
async function write(req, row) {
  await ch.insert('detection_rules', [row]);
  audit.log(req, `rules.${row.action}`, row.rule_uid, `revision ${row.revision} version ${row.version} status ${row.status} active ${row.active_version}${row.note ? ': ' + row.note.slice(0, 160) : ''}`);
}
/** a change that keeps the content: it must carry the content forward, so that the newest row of a version always has it */
async function carry(prev) { const c = await contentOf(prev.rule_uid, prev.version); return c ? c.content : ''; }

const nextFreeId = (all) => { const used = new Set([...(wazuhRules()).map((r) => r.id), ...all.filter((x) => x.kind === 'wazuh').map((x) => x.rule_uid.split(':')[1])]); let n = 100001; while (used.has(String(n))) n++; return n; };
const folderOk = (f) => f === undefined || (typeof f === 'string' && f.length <= 60 && !/[\u0000-\u001f<>]/.test(f));

async function saveNew(req, all, rule, { uid, folder, note, action }) {
  const prev = all.find((x) => x.rule_uid === uid);
  const row = newRow(req, prev, { rule_uid: uid, kind: rule.kind, rule_id: R.alertRuleId(uid), version: prev ? Number(prev.version) + 1 : 1, name: rule.name, level: rule.level, groups: rule.groups, mitre: rule.mitre, folder: folder ?? (prev ? prev.folder : ''),
    // a new version of a rule that is running stays a PENDING change: the processor keeps the version a person activated
    status: prev && prev.status !== 'deleted' ? prev.status : 'draft', active_version: prev && prev.status !== 'deleted' ? Number(prev.active_version) : 0, content: rule.content, compat: rule.compat, action, note });
  await write(req, row);
  return row;
}

const KINDS = ['wazuh', 'custom'];
const KIND_MSG = 'kind (wazuh or custom) and content are required';
module.exports = (app, h) => {
  const guard = (fn) => async (req, res) => { try { return await fn(req, res); } catch (e) { if (missing(e)) return { __status: 503, error: NOT_SET_UP, code: 'migration_required' }; throw e; } };

  app.get('/rules', ...h('read', async (req) => {
    const [{ heads: all, setup }, fired, reports, cat] = await Promise.all([headsOrEmpty(), firedCounts(), engineRows(), engineCatalog()]);
    const state = R.engineState(reports);
    const rows = R.buildList({ builtin: wazuhRules(), heads: all, compatOf: cat ? (id) => cat.vendored[id] : null, engine: state, fired, mitre: MITRE });
    const filtered = R.sortList(R.filterList(rows, req.query));
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const alive = rows.filter((r) => r.status !== 'deleted'); const count = (f) => alive.reduce((m, r) => { for (const k of [].concat(f(r))) if (k) m[k] = (m[k] || 0) + 1; return m; }, {});
    const top = (m, n) => Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => ({ k, n: v }));
    return { rows: filtered.slice(off, off + lim), total: filtered.length, limit: lim, offset: off,
      kpis: { rules: alive.length, builtin: alive.filter((r) => r.source === 'builtin').length, managed: alive.filter((r) => r.source !== 'builtin').length, enabled_managed: alive.filter((r) => r.source !== 'builtin' && r.status === 'enabled').length,
        fired: alive.filter((r) => r.fired_30d > 0).length, not_loaded: alive.filter((r) => r.status === 'not_loaded').length },
      groups: top(count((r) => r.groups), 60), folders: top(count((r) => r.folder), 40), techniques: top(count((r) => r.mitre), 60),
      engine: { state: state.state, note: state.note, last_report: state.last_report, instances: state.instances, wazuh_rules_on: state.wazuh_rules_on },
      wazuh_rules: wazuhRulesState(), setup, compat_available: !!cat,
      compat_note: cat ? '' : `The rule engine is not available, so the compatibility of built-in rules is shown as unknown, and rules cannot be created, validated or enabled right now. Reason: ${catalogError}` };
  }));

  app.get('/rules/fields', ...h('read', async () => {
    const cat = await engineCatalog();
    if (!cat) return { __status: 503, error: `The field list cannot be read. ${catalogError}`, code: 'engine_unavailable' };
    let discovered = []; let note = '';
    try { discovered = R.dataPaths(await ch.query('SELECT family, data FROM siem.events WHERE ts > now() - INTERVAL 7 DAY AND length(data) > 2 ORDER BY ts DESC LIMIT 200 BY family LIMIT 2000')); }
    catch { note = 'Stored events could not be read, so only the documented fields are listed.'; }
    const counts = {}; try { for (const r of await ch.query('SELECT family AS k, count() AS n FROM siem.events WHERE ts > now() - INTERVAL 7 DAY GROUP BY k')) counts[r.k] = Number(r.n); } catch { /* the note above covers it */ }
    return { ...cat.fields, discovered, events_7d: counts, note };
  }));

  app.get('/rules/changes', ...h('read', guard(async () => ({ rows: await ch.query('SELECT rule_uid, name, kind, revision, version, action, status, note, actor, actor_role, toString(ts) AS ts FROM siem.detection_rules ORDER BY ts DESC LIMIT 300') }))));

  app.get('/rules/export', ...h('admin', guard(async (req, res) => {
    const format = String(req.query.format || 'wazuh'); if (!['wazuh', 'custom'].includes(format)) return bad('format must be wazuh or custom');
    const wanted = String(req.query.uids || '').split(',').map((x) => x.trim()).filter(Boolean);
    if (wanted.some((u) => !R.UID.test(u))) return bad('unknown rule id');
    const items = [];
    const all = (await headsOrEmpty()).heads;
    const kind = format === 'custom' ? 'custom' : 'wazuh';
    for (const x of all.filter((y) => y.kind === kind && y.status !== 'deleted' && (!wanted.length || wanted.includes(y.rule_uid)))) {
      const c = await contentOf(x.rule_uid, x.version); if (c) items.push({ uid: x.rule_uid, folder: x.folder, content: c.content });
    }
    const builtins = wanted.filter((u) => u.startsWith('builtin:'));
    if (builtins.length) {
      const cat = await engineCatalog(); if (!cat) return { __status: 503, error: 'built-in rule text needs the rule engine, which could not be reached', code: 'engine_unavailable' };
      for (const u of builtins) { const v = cat.vendored[u.split(':')[1]]; if (v && format === 'wazuh') items.push({ uid: u, content: v.xml }); }
    }
    if (!items.length) return { __status: 404, error: `there is no ${format === 'custom' ? 'custom' : 'Wazuh-format'} rule to export with this selection` };
    const body = format === 'custom' ? R.exportCustom(items) : R.exportWazuh(items);
    audit.log(req, 'rules.export', format, `${items.length} rule(s)`);
    res.setHeader('Content-Type', format === 'custom' ? 'application/json; charset=utf-8' : 'application/xml; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="kavach-${format}-rules.${format === 'custom' ? 'json' : 'xml'}"`);
    res.status(200).send(body); return undefined;
  })));

  // the same check of the model server the other AI features use (guidance.js); it does not run the model
  app.get('/rules/ai/status', ...h('ai', async (req) => guidance.modelStatus(req)));

  app.post('/rules/validate', ...h('admin', guard(async (req) => {
    const b = req.body || {};
    if (!KINDS.includes(b.kind) || typeof b.content !== 'string' || !b.content || b.content.length > MAX_CONTENT) return bad(KIND_MSG);
    const all = (await headsOrEmpty()).heads;
    const v = await validateOne(b.kind, b.content, all, R.UID.test(b.uid || '') ? b.uid : '');
    if (v.error) return v.error;
    return { ...v.validation, saveable: !!v.rule, problem: v.problem || '', suggested_id: nextFreeId(all) };
  })));

  app.post('/rules/preview', ...h('admin', guard(async (req) => {
    const b = req.body || {};
    if (!KINDS.includes(b.kind) || typeof b.content !== 'string' || !b.content || b.content.length > MAX_CONTENT) return bad(KIND_MSG);
    const lines = Array.isArray(b.lines) ? b.lines.filter((l) => typeof l === 'string' && l.trim()).slice(0, 200) : [];
    if (lines.length && b.kind !== 'wazuh') return bad('pasted log lines can only test a Wazuh rule: a custom rule reads stored events');
    const all = (await headsOrEmpty()).heads;
    const t = timeRange({ query: { range: typeof b.range === 'string' ? b.range : '24h' } });
    let events = []; let inRange = 0;
    if (!lines.length) {
      let families = ['log'];
      if (b.kind === 'custom') { const cat = await engineCatalog(); const known = cat ? cat.fields.families : []; families = ((R.json(b.content, {}) || {}).families || []).filter((f) => known.includes(f)); }
      if (families.length) {
        const params = { ...t.params, fam: families }; let cond = 'siem.events.ts >= {t_from:DateTime64(3)} AND siem.events.ts <= {t_to:DateTime64(3)} AND family IN {fam:Array(String)}';      // qualified: the select list has a text alias called ts
        if (typeof b.asset === 'string' && b.asset) { params.asset = b.asset.slice(0, 200); cond += ' AND asset_id = {asset:String}'; }
        const cols = b.kind === 'wazuh' ? "substringUTF8(raw, 1, 4000) AS raw, location" : 'asset_id, asset_kind, collector, severity, rule_id, rule_groups, dst_ip, process, location, decoder, data';
        const [rows, total] = await Promise.all([
          ch.query(`SELECT event_id, toString(ts) AS ts, family, hostname, user, src_ip, substringUTF8(message, 1, 4000) AS message, ${cols} FROM siem.events WHERE ${cond} ORDER BY siem.events.ts DESC LIMIT 1 BY event_id LIMIT ${PREVIEW_MAX}`, params),
          ch.query(`SELECT uniqExact(event_id) AS n FROM siem.events WHERE ${cond}`, params)]);      // delivery is at-least-once: count events, not stored copies
        events = rows; inRange = Number(total[0].n);
      }
    }
    const set = b.kind === 'wazuh' ? await activeSet(all, R.UID.test(b.uid || '') ? b.uid : '') : {};
    const r = await engine({ op: 'preview', kind: b.kind, content: b.content, events, lines, location: typeof b.location === 'string' ? b.location.slice(0, 300) : '', ...set });
    if (!r.ok) return r.response;
    audit.log(req, 'rules.preview', b.uid && R.UID.test(b.uid) ? b.uid : b.kind, `${events.length || lines.length} record(s), ${r.data.matches ?? 0} match(es); nothing enabled`);
    const truncated = inRange > events.length && !lines.length;
    return { ...r.data, range: { from: t.from, to: t.to }, events_in_range: inRange, truncated, truncated_note: truncated ? `Only the newest ${events.length} of ${inRange} events in the window were tested.` : '' };
  })));

  app.post('/rules', ...h('admin', guard(async (req) => serial(async () => {
    const b = req.body || {};
    if (!KINDS.includes(b.kind) || typeof b.content !== 'string' || !b.content || b.content.length > MAX_CONTENT) return bad(KIND_MSG);
    if (!folderOk(b.folder)) return bad('folder is a short label without < or >');
    const all = await heads();
    const v = await validateOne(b.kind, b.content, all, '');
    if (v.error) return v.error;
    if (!v.rule) return bad(v.problem || 'the rule is not valid and was not saved', { validation: v.validation });
    const uid = b.kind === 'custom' ? `custom:${crypto.randomBytes(4).toString('hex')}` : `wazuh:${v.rule.rid}`;
    const prev = all.find((x) => x.rule_uid === uid);
    if (prev && prev.status !== 'deleted') return { __status: 409, error: `rule ${uid.split(':')[1]} already exists in the console: open it and edit it, or choose another id`, uid };
    const row = await saveNew(req, all, v.rule, { uid, folder: b.folder, note: b.note, action: 'create' });
    return { ok: true, uid, revision: row.revision, version: row.version, status: row.status, active: false, note: 'Saved as a draft. It does nothing until you enable it.' };
  }))));

  app.post('/rules/import', ...h('admin', guard(async (req) => serial(async () => {
    const b = req.body || {};
    const text = typeof b.content === 'string' ? b.content : '';
    if (!text.trim()) return bad('the file is empty');
    if (Buffer.byteLength(text) > MAX_CONTENT) return bad(`the file is larger than ${MAX_CONTENT / 1024} KB`);
    const name = String(b.filename || '').slice(0, 120);
    if (name && !/\.(xml|json)$/i.test(name)) return bad('only .xml (Wazuh rules) and .json (custom rules) files can be imported');
    if (!folderOk(b.folder)) return bad('folder is a short label without < or >');
    const kind = text.trimStart().startsWith('<') ? 'wazuh' : 'custom';
    const all = await heads(); const existing = new Map(all.filter((x) => x.status !== 'deleted').map((x) => [x.rule_uid, x]));
    let items = []; let fileErrors = [];
    if (kind === 'wazuh') {
      const r = await engine({ op: 'validate', kind, content: text, ...(await activeSet(all)) }); if (!r.ok) return r.response;
      // ids that are active managed rules were left in the "active" set above: the file's own copy is what is being judged
      fileErrors = r.data.errors;
      items = r.data.rules.map((a) => ({ uid: /^[1-9]\d{0,5}$/.test(a.id) ? `wazuh:${a.id}` : '', id: a.id, status: a.status, issues: a.issues, ref_problems: a.ref_problems, name: a.description, level: a.level, folder: '',
        rule: a.status === 'invalid' ? null : { kind, rid: a.id, name: a.description, level: a.level, groups: a.groups, mitre: a.mitre, content: a.xml, compat: compatOfValidation(a), status: a.status } }));
    } else {
      const bundle = R.readCustomBundle(text); if (bundle.error) return bad(bundle.error);
      const r = await engine({ op: 'validate', kind: 'custom_batch', items: bundle.items.map((x) => x.content) }); if (!r.ok) return r.response;
      items = r.data.results.map((v, i) => ({ uid: bundle.items[i].uid, id: bundle.items[i].uid.split(':')[1] || `#${i + 1}`, status: v.status, issues: [...v.errors.map((m) => ({ kind: 'invalid', message: m })), ...v.warnings.map((m) => ({ kind: 'note', message: m }))], ref_problems: [],
        name: v.name || `entry ${i + 1}`, level: v.level || 0, folder: bundle.items[i].folder, rule: v.ok ? { kind, name: v.name, level: v.level, groups: v.groups, mitre: v.mitre, content: v.document, compat: JSON.stringify({ status: 'supported', issues: v.warnings.map((m) => ({ kind: 'note', message: m })) }), status: 'supported' } : null }));
    }
    for (const it of items) {
      const cur = it.uid ? existing.get(it.uid) : null;
      it.action = !it.rule ? 'rejected' : cur ? (b.replace === true ? 'new_version' : 'skipped_exists') : 'create';
      it.exists = !!cur; it.exists_enabled = !!cur && cur.status === 'enabled';
    }
    const report = items.map(({ rule, ...it }) => it);
    const tally = report.reduce((m, it) => { m[it.action] = (m[it.action] || 0) + 1; return m; }, {});
    if (b.dry_run !== false) return { dry_run: true, kind, errors: fileErrors, rules: report, tally, importable: !fileErrors.length && items.some((x) => x.action === 'create' || x.action === 'new_version') };
    if (b.confirm !== true) return bad('confirm: true is required to import');
    if (fileErrors.length) return bad('the file has errors and nothing was imported', { errors: fileErrors, rules: report });
    if (tally.rejected && b.skip_invalid !== true) return bad(`${tally.rejected} rule(s) are invalid and nothing was imported. Fix them, or choose to import only the valid ones.`, { rules: report });
    const saved = [];
    for (const it of items.filter((x) => x.action === 'create' || x.action === 'new_version')) {
      const uid = it.uid || `custom:${crypto.randomBytes(4).toString('hex')}`;
      await saveNew(req, all, it.rule, { uid, folder: b.folder || it.folder || undefined, note: `imported from ${name || 'pasted text'}`, action: 'import' });
      saved.push(uid);
    }
    audit.log(req, 'rules.import.file', name || kind, `${saved.length} saved, ${tally.rejected || 0} rejected, ${tally.skipped_exists || 0} skipped (exist); nothing enabled`);
    return { ok: true, saved, tally, rules: report, note: 'Imported rules are drafts (or pending changes of rules already running). Nothing was enabled.' };
  }))));

  app.get('/rules/:uid', ...h('read', async (req) => {
    let uid = String(req.params.uid); if (/^\d{1,6}$/.test(uid)) uid = `builtin:${uid}`;
    const w = /^wazuh-(\d{1,6})$/.exec(uid); const s = /^sx-usr-([0-9a-f]{8})$/.exec(uid);
    const [{ heads: all, setup }, fired, reports, cat] = await Promise.all([headsOrEmpty(), firedCounts(), engineRows(), engineCatalog()]);
    if (w) uid = all.some((x) => x.rule_uid === `wazuh:${w[1]}` && x.status === 'enabled') ? `wazuh:${w[1]}` : `builtin:${w[1]}`;
    if (s) uid = `custom:${s[1]}`;
    if (!R.UID.test(uid)) return { __status: 404, error: 'rule not found' };
    const state = R.engineState(reports);
    const rows = R.buildList({ builtin: wazuhRules(), heads: all, compatOf: cat ? (id) => cat.vendored[id] : null, engine: state, fired, mitre: MITRE });
    const rule = rows.find((r) => r.uid === uid); if (!rule) return { __status: 404, error: 'rule not found' };
    const id = uid.split(':')[1];
    const [hits, hosts] = await Promise.all([ch.query('SELECT count() AS n, toString(max(ts)) AS last FROM siem.alerts WHERE rule_id = {r:String} AND ts > now() - INTERVAL 30 DAY', { r: rule.rule_id }),
      ch.query('SELECT asset_id AS k, any(hostname) AS label, count() AS n FROM siem.alerts WHERE rule_id = {r:String} AND ts > now() - INTERVAL 30 DAY GROUP BY k ORDER BY n DESC LIMIT 5', { r: rule.rule_id })]);
    const out = { rule, setup, fired: { n: Number(hits[0].n), last: Number(hits[0].n) ? hits[0].last : null }, hosts, engine: { state: state.state, note: state.note }, content: '', facts: [], issues: [], history: [], dependents: [], children: [] };
    const switchRow = all.find((x) => x.rule_uid === `builtin:${id}`); const head = all.find((x) => x.rule_uid === uid);
    if (rule.source === 'builtin') {
      const c = cat ? cat.vendored[id] : null;
      if (c) Object.assign(out, { content: c.xml, facts: c.facts, issues: c.issues });
      else out.note = 'The text and compatibility of built-in rules need the rule engine, which could not be reached.';
      out.children = wazuhRules().filter((x) => x.parent.split(',').map((p) => p.trim()).includes(id)).slice(0, 30).map((x) => ({ id: x.id, level: x.level, description: x.description }));
      out.descendants = R.builtinDescendants(wazuhRules(), id).length;
      out.dependents = R.managedDependents(all, '', id, (c || {}).groups || rule.groups);
      out.revision = switchRow ? Number(switchRow.revision) : 0;
    } else {
      const latest = await contentOf(uid, head.version);
      out.content = latest ? latest.content : '';
      out.issues = R.json(head.compat, {}).issues || [];
      out.refs = R.json(head.compat, {}).refs || {};
      if (Number(head.active_version) && Number(head.active_version) !== Number(head.version)) { const a = await contentOf(uid, head.active_version); out.active_content = a ? a.content : ''; }
      if (head.kind === 'wazuh') out.dependents = rule.overrides_builtin ? [] : R.managedDependents(all, uid, id, head.groups);
      if (cat && out.content) {
        const v = await engine({ op: 'validate', kind: head.kind, content: out.content, ...(head.kind === 'wazuh' ? await activeSet(all, uid) : {}) });
        if (v.ok) { const a = head.kind === 'custom' ? v.data : (v.data.rules || [])[0] || {}; out.facts = a.facts || []; out.ref_problems = a.ref_problems || []; }
      }
      out.revision = Number(head.revision);
    }
    const histUid = rule.source === 'builtin' ? `builtin:${id}` : uid;
    try { out.history = await ch.query('SELECT revision, version, action, status, active_version, note, actor, actor_role, toString(ts) AS ts FROM siem.detection_rules WHERE rule_uid = {u:String} ORDER BY revision DESC LIMIT 100', { u: histUid }); } catch (e) { if (!missing(e)) throw e; }
    return out;
  }));

  const change = (fn) => guard(async (req) => serial(async () => {
    const uid = String(req.params.uid); if (!R.UID.test(uid)) return { __status: 404, error: 'rule not found' };
    const all = await heads(); const head = all.find((x) => x.rule_uid === uid); const b = req.body || {};
    // a person acts on the state they were looking at: if someone else changed the rule since, say so instead of overwriting
    const expected = Number(b.expected_revision ?? NaN);
    if (!Number.isInteger(expected)) return bad('expected_revision is required (reload the rule and try again)');
    if (expected !== Number((head && head.revision) || 0)) return { __status: 409, error: 'this rule was changed since you opened it. Reload it and try again.', code: 'stale', revision: Number((head && head.revision) || 0) };
    return fn(req, uid, head, all, b);
  }));

  app.post('/rules/:uid/update', ...h('admin', change(async (req, uid, head, all, b) => {
    if (!head || head.kind === 'vendored' || head.status === 'deleted') return { __status: 404, error: 'only rules created or imported in the console can be edited. To change a built-in rule, import a rule with its id and overwrite="yes".' };
    if (!folderOk(b.folder)) return bad('folder is a short label without < or >');
    const current = await carry(head);
    if (typeof b.content !== 'string' || !b.content || b.content.length > MAX_CONTENT) return bad('content is required');
    if (b.content === current) {        // only organising: no new content version
      const row = newRow(req, head, { content: current, folder: b.folder, action: 'edit', note: b.note || 'folder changed' });
      await write(req, row); return { ok: true, uid, revision: row.revision, version: row.version, status: row.status, pending_changes: row.status === 'enabled' && row.version !== row.active_version };
    }
    const v = await validateOne(head.kind, b.content, all, uid);
    if (v.error) return v.error;
    if (!v.rule) return bad(v.problem || 'the rule is not valid and was not saved', { validation: v.validation });
    if (head.kind === 'wazuh' && `wazuh:${v.rule.rid}` !== uid) return bad('the rule id cannot change: create a new rule instead');
    const row = await saveNew(req, all, v.rule, { uid, folder: b.folder, note: b.note, action: 'edit' });
    const pending = row.status === 'enabled';
    return { ok: true, uid, revision: row.revision, version: row.version, status: row.status, pending_changes: pending, note: pending ? `Saved as version ${row.version}. Version ${row.active_version} keeps running until you activate the new one.` : 'Saved. The rule is not active.' };
  })));

  app.post('/rules/:uid/enable', ...h('admin', change(async (req, uid, head, all, b) => {
    if (b.confirm !== true) return bad('confirm: true is required: this changes live detection');
    if (uid.startsWith('builtin:')) {
      if (!head || head.status !== 'disabled') return { __status: 409, error: 'this built-in rule is not switched off' };
      const row = newRow(req, head, { status: 'builtin', action: 'builtin_on', note: b.note }); await write(req, row);
      return { ok: true, uid, revision: row.revision, takes_effect: 'within about a minute' };
    }
    if (!head || head.status === 'deleted') return { __status: 404, error: 'rule not found' };
    if (head.status === 'enabled' && Number(head.version) === Number(head.active_version)) return { __status: 409, error: 'this version is already enabled' };
    const content = await carry(head);
    const set = head.kind === 'wazuh' ? await activeSet(all, uid) : {};
    const r = await engine({ op: 'validate', kind: head.kind, content, mode: 'activate', ...set }); if (!r.ok) return r.response;
    const a = head.kind === 'custom' ? r.data : (r.data.rules || [])[0];
    if (!r.data.ok || !a) return bad('the rule cannot be enabled', { validation: r.data, errors: a ? [...(a.errors || []), ...(a.issues || []).filter((i) => ['invalid', 'unsupported'].includes(i.kind)).map((i) => i.message), ...(a.ref_problems || [])] : r.data.errors });
    if (a.status === 'partial' && b.acknowledge_partial !== true) return { __status: 409, error: 'this rule behaves differently from Wazuh in the listed ways: confirm that you accept them', code: 'acknowledge_partial', issues: a.issues.filter((i) => i.kind === 'partial') };
    if (head.kind === 'wazuh') {
      // the new version may leave a group or drop what other rules stand on
      const lost = R.managedDependents(all, uid, '', (head.groups || []).filter((g) => !a.groups.includes(g)));
      if (lost.length && b.acknowledge_dependents !== true) return { __status: 409, error: 'other enabled rules depend on a group this version no longer has', code: 'acknowledge_dependents', dependents: lost };
    }
    const row = newRow(req, head, { status: 'enabled', active_version: Number(head.version), content, compat: head.kind === 'wazuh' ? compatOfValidation(a) : head.compat, action: 'enable', note: b.note });
    await write(req, row);
    const st = wazuhRulesState();
    return { ok: true, uid, revision: row.revision, active_version: row.active_version, takes_effect: 'within about a minute (the processor reloads rules every minute; the Rules page shows when it has)',
      warning: head.kind === 'wazuh' && st.state === 'off' ? 'Wazuh rules are switched off on this installation, so this rule will not run.' : '' };
  })));

  app.post('/rules/:uid/disable', ...h('admin', change(async (req, uid, head, all, b) => {
    if (b.confirm !== true) return bad('confirm: true is required: this changes live detection');
    if (uid.startsWith('builtin:')) {
      const id = uid.split(':')[1]; const base = wazuhRules().find((r) => r.id === id);
      if (!base) return { __status: 404, error: 'there is no built-in rule with this id' };
      if (head && head.status === 'disabled') return { __status: 409, error: 'this built-in rule is already switched off' };
      const below = R.builtinDescendants(wazuhRules(), id); const dependents = R.managedDependents(all, '', id, base.groups);
      if ((below.length || dependents.length) && b.acknowledge_dependents !== true) return { __status: 409, code: 'acknowledge_dependents', error: `switching off this rule also stops ${below.length} built-in rule(s) that only run below it${dependents.length ? ` and affects ${dependents.length} console rule(s)` : ''}`, descendants: below.length, descendant_ids: below.slice(0, 40), dependents };
      const note = String(b.note || '').trim(); if (note.length < 10) return bad('say why this built-in detection is switched off (at least 10 characters). To quiet it for one host or account, use a suppression instead.');
      const row = newRow(req, head, { rule_uid: uid, kind: 'vendored', rule_id: `wazuh-${id}`, version: 1, name: base.description, level: base.level, groups: base.groups, mitre: base.mitre, folder: '', status: 'disabled', active_version: 0, content: '', compat: '{}', action: 'builtin_off', note });
      await write(req, row); return { ok: true, uid, revision: row.revision, takes_effect: 'within about a minute' };
    }
    if (!head || head.status !== 'enabled') return { __status: 409, error: 'this rule is not enabled' };
    if (head.kind === 'wazuh') {
      const id = uid.split(':')[1];
      const dependents = wazuhRules().some((r) => r.id === id) ? [] : R.managedDependents(all, uid, id, head.groups);      // an override that is switched off gives the built-in rule back
      if (dependents.length && b.acknowledge_dependents !== true) return { __status: 409, code: 'acknowledge_dependents', error: `${dependents.length} enabled rule(s) depend on this rule and will stop matching`, dependents };
    }
    const row = newRow(req, head, { status: 'disabled', content: await carry(head), action: 'disable', note: b.note }); await write(req, row);
    return { ok: true, uid, revision: row.revision, takes_effect: 'within about a minute' };
  })));

  app.post('/rules/:uid/delete', ...h('admin', change(async (req, uid, head, all, b) => {
    if (!head || head.kind === 'vendored' || head.status === 'deleted') return { __status: 404, error: 'only rules created or imported in the console can be deleted' };
    if (head.status === 'enabled') return { __status: 409, error: 'disable the rule before deleting it' };
    if (b.confirm !== true) return bad('confirm: true is required');
    const row = newRow(req, head, { status: 'deleted', active_version: 0, content: await carry(head), action: 'delete', note: b.note }); await write(req, row);
    return { ok: true, uid, revision: row.revision, note: 'The rule is removed from the list; its history is kept.' };
  })));

  // ---------------- optional model help: advisory only, never changes anything
  app.post('/rules/ai', ...h('ai', guard(async (req) => {
    const b = req.body || {}; const task = String(b.task || '');
    if (!['explain', 'review', 'why', 'draft_custom', 'draft_wazuh'].includes(task)) return bad('unknown task');
    const draft = task.startsWith('draft_');
    if (draft && !auth.can(req.user.role, 'admin')) return { __status: 403, error: "requires permission 'admin'" };
    if (!aiEnabled()) return { status: 'error', kind: 'disabled', error: 'AI is turned off on this server (AI_ENABLED=false). Rules, validation, preview and alerting are unaffected.' };
    const built = await evidenceFor(task, b, req);
    if (built.__status) return built;
    if (aiActive >= MAX_AI_ACTIVE) return { __status: 429, error: 'other AI requests are running: try again in a moment' };
    aiActive++;
    const admin = auth.can(req.user.role, 'admin');
    const failed = (kind, detail) => {
      audit.log(req, 'rules.ai', built.subject, `${task} failed: ${kind}`, 'failed');
      return { status: 'error', kind, error: rec.explain(kind, detail, admin).replace('The rule-based recommendation is unaffected.', 'Rules, validation, preview and alerting are unaffected.'), facts: built.facts };
    };
    try {
      let r;
      try { r = await rec.postJson(GW() + '/v1/rules/ai', { 'X-Service-Token': TOKEN(), 'Content-Type': 'application/json' }, JSON.stringify({ task, evidence: JSON.stringify(built.evidence), refs: built.refs }), AI_WAIT_MS); }
      catch (e) { return failed(e.name === 'TimeoutError' || e.name === 'AbortError' ? 'timeout' : 'unreachable', e.message); }
      const j = r.json || {};
      if (r.status === 404) return failed('old_service', j.error);
      if (r.status === 401) return failed('unauthorized', j.error);
      if (j.status !== 'ok') return failed(rec.GATEWAY_KINDS.includes(j.kind) ? j.kind : r.status === 503 ? 'disabled' : 'rejected', j.error || (typeof j.detail === 'string' ? j.detail : `HTTP ${r.status}`));
      let result = j.result; let validation = null;
      if (draft) {      // the engine judges the draft exactly as it judges a typed rule; a custom draft has no severity and a Wazuh draft no level, so neither can be saved as it is
        const v = await engine({ op: 'validate', kind: result.kind, content: result.content, ...(result.kind === 'wazuh' ? await activeSet((await headsOrEmpty()).heads) : {}) });
        if (v.ok) validation = v.data;
      }
      audit.log(req, 'rules.ai', built.subject, `${task} ok model=${String(j.model || '').slice(0, 60)}; advisory, nothing saved or enabled`);
      return { status: 'ok', task, ai_generated: true, model: j.model, duration_ms: j.duration_ms, disclaimer: j.disclaimer, result, validation, dropped: (j.dropped || []).slice(0, 20), evidence: built.evidence.evidence || [], facts: built.facts };
    } finally { aiActive--; }
  })));

  /** what the model is given: numbered facts that the engine produced or the database holds. Nothing else */
  async function evidenceFor(task, b, req) {
    const lines = []; const add = (text) => { if (lines.length < 40) lines.push({ ref: `E${lines.length + 1}`, text: String(text).replace(/\s+/g, ' ').slice(0, 300) }); };
    const finish = (extra, subject, facts) => {
      const ev = { ...extra, evidence: lines };
      while (JSON.stringify(ev).length > 8500 && ev.evidence.length > 3) { ev.evidence.pop(); ev.shortened = 'Some evidence lines were left out to fit.'; }
      return { evidence: ev, refs: ev.evidence.map((l) => l.ref), subject, facts: facts || ev.evidence };
    };
    if (task === 'why') {
      const id = String(b.alert_id || '').slice(0, 80);
      const a = (await ch.query('SELECT alert_id, rule_id, source, level, description, mitre_ids, context, hostname FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1', { id }))[0];
      if (!a) return { __status: 404, error: 'alert not found' };
      const ctx = R.json(a.context, {}); const matched = ctx.matched || [];
      if (!matched.length) return bad('this alert has no recorded match conditions (it comes from a platform, indicator or older detection), so there is nothing to explain from evidence');
      add(`Alert from rule ${a.rule_id} (${a.source}), level ${a.level}: ${a.description}. Host ${a.hostname}.`);
      for (const m of matched) {
        if (m.conditions) {      // Wazuh chain
          for (const c of m.conditions) add(`Rule ${m.rule_id}: field ${c.field} ${c.negate ? 'must not match' : 'must match'} "${c.pattern}"; the value was "${c.value}"${c.found ? `; the matching part was "${c.found}"` : ''}.`);
          if (m.if_sid) add(`Rule ${m.rule_id} is only tried after rule ${m.if_sid.join(' or ')} matched.`);
          if (m.correlation) add(`Rule ${m.rule_id} needs ${m.correlation.frequency} within ${m.correlation.timeframe_s} seconds${m.correlation.same.length ? ' with the same ' + m.correlation.same.join(', ') : ''}; ${m.correlation.earlier_event_ids.length} earlier event(s) were counted.`);
        } else add(`Condition (${m.clause}): field ${m.field} ${m.op} "${Array.isArray(m.expected) ? m.expected.join(', ') : m.expected}"; the event's value was "${m.actual}".`);
      }
      if (ctx.threshold) add(`Threshold reached: ${ctx.threshold.count} matching events within ${ctx.threshold.window_s} seconds for ${JSON.stringify(ctx.threshold.group)}.`);
      return finish({ mitre_candidates: Object.fromEntries((a.mitre_ids || []).map((t) => [t, (MITRE[t] || {}).name || ''])) }, id);
    }
    const all = (await headsOrEmpty()).heads;
    if (task === 'explain' || task === 'review') {
      const uid = R.UID.test(b.uid || '') ? b.uid : ''; let kind = b.kind; let content = typeof b.content === 'string' ? b.content.slice(0, MAX_CONTENT) : ''; let a = null;
      if (uid.startsWith('builtin:')) {
        const cat = await engineCatalog(); const v = cat && cat.vendored[uid.split(':')[1]];
        if (!v) return { __status: 503, error: 'the rule engine could not be reached, so there are no verified facts to explain', code: 'engine_unavailable' };
        a = { facts: v.facts, issues: v.issues, mitre: (wazuhRules().find((x) => x.id === uid.split(':')[1]) || {}).mitre || [], status: v.status };
      } else {
        if (uid && !content) { const head = all.find((x) => x.rule_uid === uid); if (!head) return { __status: 404, error: 'rule not found' }; kind = head.kind; const c = await contentOf(uid, head.version); content = c ? c.content : ''; }
        if (!['wazuh', 'custom'].includes(kind) || !content) return bad('a rule is required');
        const v = await engine({ op: 'validate', kind, content, ...(kind === 'wazuh' ? await activeSet(all, uid) : {}) }); if (!v.ok) return v.response;
        const x = kind === 'custom' ? v.data : (v.data.rules || [])[0];
        if (!x || !x.facts) return bad('fix the validation errors first: the model is only given facts about a valid rule', { validation: v.data });
        a = { facts: x.facts, issues: x.issues || (x.warnings || []).map((m) => ({ message: m })), mitre: x.mitre || [], status: x.status, document: x.document };
      }
      a.facts.forEach(add);
      for (const i of (a.issues || []).slice(0, 6)) add(`Engine note: ${i.message}`);
      if (task === 'review') {
        if (a.document) {
          const others = [];
          for (const o of all.filter((x) => x.kind === 'custom' && x.status !== 'deleted' && x.rule_uid !== uid).slice(0, 100)) { const c = await contentOf(o.rule_uid, o.version); if (c) others.push({ uid: o.rule_uid, name: o.name, doc: R.json(c.content, {}) }); }
          for (const s of R.similarCustom(R.json(a.document, {}), others)) add(`Another rule "${s.name}" ${s.same_logic ? 'has exactly the same conditions' : `shares ${s.shared} condition(s)`}.`);
        }
        const f = await firedCounts(); const rid = uid ? R.alertRuleId(uid) : '';
        if (rid) add(`In the last 30 days this rule raised ${f[rid] || 0} alert(s).`);
      }
      return finish({ mitre_candidates: Object.fromEntries((a.mitre || []).map((t) => [t, (MITRE[t] || {}).name || ''])) }, uid || kind, lines);
    }
    // drafts
    const request = String(b.description || '').trim();
    if (request.length < 10 || request.length > 600) return bad('describe what the rule should detect (10 to 600 characters)');
    const ids = (Array.isArray(b.event_ids) ? b.event_ids : []).filter((x) => typeof x === 'string' && x.length <= 128).slice(0, 4);
    const events = ids.length ? await ch.query("SELECT event_id, family, hostname, user, src_ip, dst_ip, process, location, decoder, rule_id, substringUTF8(message, 1, 400) AS message, substringUTF8(raw, 1, 600) AS raw, data FROM siem.events WHERE event_id IN {ids:Array(String)} AND ts > now() - INTERVAL 90 DAY LIMIT 1 BY event_id", { ids }) : [];
    if (ids.length && !events.length) return { __status: 404, error: 'none of those events were found' };
    if (task === 'draft_wazuh') {
      const logs = events.filter((e) => e.family === 'log' && e.raw);
      if (!logs.length) return bad('a Wazuh draft needs at least one sample log event: its match text is copied from real lines');
      return finish({ request, samples: logs.map((e) => ({ raw: e.raw, location: e.location, decoder: e.decoder })), allowed_parents: [...new Set(logs.map((e) => /^wazuh-(\d+)$/.exec(e.rule_id)).filter(Boolean).map((m) => m[1]))],
        allowed_decoders: [...new Set(logs.map((e) => e.decoder).filter(Boolean))], suggested_id: nextFreeId(all) }, 'draft_wazuh', []);
    }
    const cat = await engineCatalog();
    if (!cat) return { __status: 503, error: 'the rule engine could not be reached, so the list of real fields is not available', code: 'engine_unavailable' };
    const families = events.length ? [...new Set(events.map((e) => e.family))] : cat.fields.families;
    const found = R.dataPaths(events).map((x) => x.field);
    const documented = families.flatMap((f) => cat.fields.data[f] || []).filter((x) => !x.includes('<'));
    const samples = events.map((e) => {
      const flat = {}; for (const k of ['family', 'hostname', 'user', 'src_ip', 'dst_ip', 'process', 'location', 'decoder', 'rule_id', 'message']) if (e[k]) flat[k] = e[k];
      const data = R.json(e.data, {});
      for (const p of R.dataPaths([e]).slice(0, 20)) { let v = data; for (const part of p.field.split('.').slice(1)) v = v && v[part]; if (v !== undefined && v !== null && v !== '') flat[p.field] = String(typeof v === 'object' ? JSON.stringify(v) : v).slice(0, 150); }
      return flat;
    });
    return finish({ request, samples, allowed_families: families, allowed_fields: [...new Set([...cat.fields.common.map((c) => c.name), ...found, ...(events.length ? [] : documented)])].slice(0, 120) }, 'draft_custom', []);
  }
};
