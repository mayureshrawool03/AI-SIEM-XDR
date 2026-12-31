'use strict';
const ch = require('../ch');
const { where, page, bandExpr } = require('../filters');
const audit = require('../audit');
const cveid = require('../cveid');
const tifeed = require('../tifeed');
const fstat = require('../feedstatus');
const { aliasesOf, loadAliases, matchRows, distroKey } = require('../vercmp');


const VULN_CTE = `WITH
 st AS (SELECT finding_id, argMax(status, updated_ts) AS status, argMax(note, updated_ts) AS note, argMax(updated_by, updated_ts) AS status_by, max(updated_ts) AS status_ts FROM siem.finding_status GROUP BY finding_id),
 hs AS (SELECT asset_id, max(ts) AS scan_ts FROM siem.software_inventory GROUP BY asset_id),
 im AS (SELECT asset_id, image, max(ts) AS scan_ts FROM siem.container_images GROUP BY asset_id, image),
 v AS (SELECT finding_id, asset_id, min(first_seen) AS first_seen, max(last_seen) AS last_seen, anyLast(cve_id) AS cve_id, anyLast(severity) AS severity,
   anyLast(cvss) AS cvss, anyLast(package) AS package, anyLast(installed) AS installed, anyLast(fixed_version) AS fixed_version, anyLast(hostname) AS hostname,
   anyLast(scope) AS scope, anyLast(image) AS image, anyLast(exploit_known) AS exploit_known, anyLast(patch_available) AS patch_available, anyLast(source) AS source,
   anyLast(source_ts) AS source_ts, anyLast(description) AS description, anyLast(refs) AS refs, max(synthetic) AS synthetic FROM siem.vuln_state GROUP BY finding_id, asset_id),
 f AS (SELECT v.finding_id AS finding_id, v.asset_id AS asset_id, v.first_seen AS first_seen, v.last_seen AS last_seen, v.cve_id AS cve_id, v.severity AS severity,
   v.cvss AS cvss, v.package AS package, v.installed AS installed, v.fixed_version AS fixed_version, v.hostname AS hostname, v.scope AS scope, v.image AS image,
   v.exploit_known AS exploit_known, v.patch_available AS patch_available, v.source AS source, v.source_ts AS source_ts, v.description AS description, v.refs AS refs,
   v.synthetic AS synthetic, if(v.scope = 'host', hs.scan_ts, im.scan_ts) AS scan_ts, st.status AS manual_status, st.note AS note,
   if(scan_ts > toDateTime64(0, 3) AND v.last_seen < scan_ts, 'resolved', if(st.status = '', 'open', st.status)) AS status,
   dateDiff('day', v.first_seen, now()) AS age_days
   FROM v LEFT JOIN st ON v.finding_id = st.finding_id LEFT JOIN hs ON v.asset_id = hs.asset_id LEFT JOIN im ON v.asset_id = im.asset_id AND v.image = im.image)`;

module.exports = (app, h) => {
  // =============================================================== threat intel (docs/threat-intel.md)
  const mSpec = { ts: 'ts', asset: 'asset_id', q: ['ioc_value', 'evidence', 'hostname'], synthetic: 'synthetic' };
  const ALLOW = "((ioc_type, lower(ioc_value)) IN (SELECT ioc_type, lower(value) FROM siem.ioc_allowlist FINAL WHERE removed = 0))";
  const LIVE = "(expires_ts <= toDateTime(0, 'UTC') OR expires_ts > now())";            // an indicator that has not expired (expires_ts 1970 = never)
  const tilog = (o) => console.log(JSON.stringify({ svc: 'api', component: 'threat-intel', ...o }));
  const bad = (error, code, extra = {}) => ({ __status: 400, error, code, ...extra });

  // Migration 015 adds ioc_feed.expires_ts and ioc_feed_status. Until it is applied the dashboards keep working on the old columns and the feed-management actions say what is missing.
  let schemaMemo = null;
  async function tiSchema() {
    if (schemaMemo && Date.now() - schemaMemo.at < 60000) return schemaMemo.v;
    const probe = (sql) => ch.query(sql).then(() => true, () => false);
    const [expiry, status, sources, requests, imports, statusAuto, intervalMin] = await Promise.all([probe('SELECT expires_ts FROM siem.ioc_feed LIMIT 0'), probe('SELECT feed FROM siem.ioc_feed_status LIMIT 0'),
      probe('SELECT feed FROM siem.ioc_feed_sources LIMIT 0'), probe('SELECT feed FROM siem.ioc_sync_requests LIMIT 0'), probe('SELECT feed FROM siem.ioc_feed_imports LIMIT 0'), probe('SELECT next_run, mode FROM siem.ioc_feed_status LIMIT 0'), probe('SELECT interval_min FROM siem.ioc_feed_sources LIMIT 0')]);
    const auto = sources && requests && imports && statusAuto;                                   // migration 016
    schemaMemo = { at: Date.now(), v: { expiry, status, ready: expiry && status, auto, intervalMin } };       // intervalMin: migration 039 (sub-hour refresh)
    return schemaMemo.v;
  }
  const needMigration = () => ({ __status: 503, code: 'migration_required', error: 'Feed management needs database migration 015 (db/clickhouse/migrations/015_threat_intel.sql), which has not been applied. Nothing was imported.' });
  const needAuto = () => ({ __status: 503, code: 'migration_required', error: 'Automatic feeds need database migration 016 (db/clickhouse/migrations/016_ioc_feed_automation.sql), which has not been applied. Nothing was changed.' });
  const dayAge = (t) => { const ms = Date.parse(String(t).replace(' ', 'T') + 'Z'); return Number.isFinite(ms) ? Math.max(0, Math.floor((Date.now() - ms) / 86400000)) : null; };
  const real = (t) => (t && !String(t).startsWith('1970') ? t : null);
  // health of the feeds-worker (the same heartbeat the vulnerability importer reports); only asked for when an automatic feed exists
  async function workerHealth() {
    try {
      const rows = await ch.query('SELECT instance, argMax(state, hb) AS state, argMax(detail, hb) AS detail, toString(argMax(started, hb)) AS started, toString(max(hb)) AS heartbeat, toString(argMax(next_run, hb)) AS next_run, argMax(enabled, hb) AS enabled, argMax(tick_s, hb) AS tick_s FROM (SELECT instance, state, detail, started, heartbeat AS hb, next_run, enabled, tick_s FROM siem.feed_scheduler WHERE heartbeat > now() - INTERVAL 2 DAY) GROUP BY instance');
      const st = fstat.schedulerStatus({ rows, schedulerOk: true });
      return { state: st.state, message: st.message || '' };
    } catch { return { state: 'schema_missing', message: 'the worker heartbeat table (migration 012) could not be read' }; }
  }
  const safe = async (p, name, partial, fallback) => { try { return await p; } catch (e) { partial.push(name); tilog({ level: 'warn', msg: 'query failed', part: name, error: String(e.message).slice(0, 160) }); return fallback; } };

  function tiFilters(req) {
    const q = req.query; const out = { extra: [], params: {} };
    if (q.ioc_type) { if (!tifeed.TYPES.includes(String(q.ioc_type))) return { error: bad('ioc_type must be ip, domain or hash', 'invalid_ioc_type') }; out.params.f_type = String(q.ioc_type); out.extra.push('ioc_type = {f_type:String}'); }
    if (q.feed) { if (!tifeed.validFeedName(String(q.feed)).ok) return { error: bad('invalid feed name', 'invalid_feed') }; out.params.f_feed = String(q.feed); out.extra.push('feed = {f_feed:String}'); }
    const mode = q.allowlisted === 'show' || q.allowlisted === 'only' ? q.allowlisted : 'hide';
    if (q.allowlisted && !['', 'hide', 'show', 'only'].includes(String(q.allowlisted))) return { error: bad('allowlisted must be hide, show or only', 'invalid_allowlisted') };
    out.mode = mode;
    out.vis = mode === 'only' ? ALLOW : mode === 'show' ? '1' : `NOT ${ALLOW}`;
    out.modeCond = mode === 'only' ? 'allowlisted = 1' : mode === 'show' ? '1' : 'allowlisted = 0';
    return out;
  }

  // Per feed: how many indicators, how many are still live, by type, newest import, the outcome of the last import and, for an automatic feed, its schedule and settings.
  async function feedList(schema) {
    const live = schema.expiry ? LIVE : '1';
    const extra = schema.auto ? ', toString(next_run) AS next_run, mode, version, consecutive_failures' : '';
    const [rows, st, srcs] = await Promise.all([
      ch.query(`SELECT feed, count() AS indicators, countIf(${live}) AS active, countIf(NOT ${live}) AS expired, countIf(ioc_type = 'ip') AS ips, countIf(ioc_type = 'domain') AS domains, countIf(ioc_type = 'hash') AS hashes,
        toString(max(feed_ts)) AS newest, dateDiff('day', max(feed_ts), now()) AS age_days FROM siem.ioc_feed FINAL WHERE removed = 0 GROUP BY feed ORDER BY feed`),
      schema.status ? ch.query(`SELECT feed, status, toString(last_attempt) AS last_attempt, toString(last_success) AS last_success, accepted, rejected, removed_items, last_error, source, format, imported_by${extra}
        FROM siem.ioc_feed_status FINAL WHERE status != 'removed' ORDER BY feed`).catch(() => []) : Promise.resolve([]),
      schema.auto ? ch.query(`SELECT feed, url, format, ioc_type, enabled, interval_h, ${schema.intervalMin ? 'interval_min' : '0 AS interval_min'}, replace_mode, default_confidence, expire_days, tags, description, auth_env, auth_header, created_by, toString(updated) AS updated, updated_by
        FROM siem.ioc_feed_sources FINAL WHERE removed = 0 ORDER BY feed`).catch(() => []) : Promise.resolve([]),
    ]);
    const by = new Map(st.map((s) => [s.feed, s])); const sby = new Map(srcs.map((s) => [s.feed, s]));
    const names = new Set([...rows.map((r) => r.feed), ...st.map((s) => s.feed), ...srcs.map((s) => s.feed)]);
    const n = (v) => Number(v) || 0;
    return [...names].sort().map((name) => {
      const r = rows.find((x) => x.feed === name) || { indicators: 0, active: 0, expired: 0, ips: 0, domains: 0, hashes: 0, newest: null, age_days: null };
      const s = by.get(name) || null; const src = sby.get(name) || null;
      const last_success = s ? real(s.last_success) : null;
      // freshness = the last SUCCESSFUL sync when there is one (a feed that is checked and found unchanged is fresh), otherwise the newest import of indicators
      const age = last_success ? dayAge(last_success) : (r.newest ? n(r.age_days) : null);
      const staleAfter = src ? Math.max(tifeed.STALE_DAYS, 2 * Math.ceil(tifeed.intervalMinutes(src) / 1440)) : tifeed.STALE_DAYS;       // an automatic feed is stale after two missed cycles
      const status = s ? s.status : (src ? (n(src.enabled) ? 'pending' : 'disabled') : (r.indicators ? 'unknown' : 'empty'));
      const disp = src ? tifeed.displayUrl(src.url) : null;
      return { feed: name, indicators: n(r.indicators), active: n(r.active), expired: n(r.expired), ips: n(r.ips), domains: n(r.domains), hashes: n(r.hashes), newest: r.newest, age_days: age,
        stale: age !== null && age > staleAfter && !(src && !n(src.enabled)), stale_after_days: staleAfter, status, running: status === 'running', mode: src ? 'auto' : 'manual', last_attempt: s ? s.last_attempt : null, last_success,
        accepted: s ? n(s.accepted) : null, rejected: s ? n(s.rejected) : null, withdrawn: s ? n(s.removed_items) : null, last_error: s ? s.last_error : '', source: s ? s.source : '', format: s ? s.format : '', imported_by: s ? s.imported_by : '',
        version: s && s.version !== undefined ? n(s.version) : null, consecutive_failures: s && s.consecutive_failures !== undefined ? n(s.consecutive_failures) : 0, next_run: src && n(src.enabled) && s ? real(s.next_run) : null,
        auto: src ? { enabled: n(src.enabled) === 1, interval_h: n(src.interval_h), interval_min: n(src.interval_min), interval_minutes: tifeed.intervalMinutes(src), replace_mode: n(src.replace_mode) === 1, format: src.format, ioc_type: src.ioc_type, expire_days: n(src.expire_days), default_confidence: n(src.default_confidence),
          tags: src.tags || [], description: src.description || '', url: disp.url, has_query: disp.has_query, host: (() => { try { return new URL(src.url).hostname; } catch { return ''; } })(),
          credential: src.auth_env ? { env: src.auth_env, header: src.auth_header } : null, updated: src.updated, updated_by: src.updated_by } : null };
    });
  }

  app.get('/dashboards/threat-intel', ...h('read', async (req) => {
    const w = where(req, mSpec); const t = w.time; const f = tiFilters(req); if (f.error) return f.error;
    const base = [w.sql].concat(f.extra).join(' AND '); const params = { ...w.params, ...f.params }; const partial = [];
    const schema = await tiSchema();
    const grouped = `SELECT ioc_type, ioc_value, groupUniqArray(3)(feed) AS feeds, max(feed_ts) AS feed_at, dateDiff('day', max(feed_ts), now()) AS feed_age_days, max(confidence) AS confidence,
      any(tags) AS tags, min(ts) AS first_seen, max(ts) AS last_seen, count() AS matches, uniqExact(asset_id) AS assets, groupUniqArray(5)(hostname) AS hosts, groupUniqArray(4)(field) AS fields,
      max(synthetic) AS synthetic, ${ALLOW} AS allowlisted FROM siem.ioc_matches WHERE ${base} GROUP BY ioc_type, ioc_value`;
    const pg = page(req, ['last_seen', 'matches', 'confidence', 'assets', 'first_seen'], 'last_seen'); pg.limit = Math.min(pg.limit, 100);
    const none = [{ iocs: 0, assets: 0, high_conf: 0, allowlisted: 0, matches: 0 }];
    const [kpi, trend, types, table, total, feeds, src] = await Promise.all([
      safe(ch.query(`SELECT uniqExactIf(tuple(ioc_type, ioc_value), ${f.vis}) AS iocs, uniqExactIf(asset_id, ${f.vis}) AS assets, uniqExactIf(tuple(ioc_type, ioc_value), confidence >= 80 AND ${f.vis}) AS high_conf,
        uniqExactIf(tuple(ioc_type, ioc_value), ${ALLOW}) AS allowlisted, countIf(${f.vis}) AS matches FROM siem.ioc_matches WHERE ${base}`, params), 'summary', partial, none),
      safe(ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, ioc_type AS band, count() AS n FROM siem.ioc_matches WHERE ${base} AND ${f.vis} GROUP BY t, band ORDER BY t`, { ...params, b: t.bucket }), 'trend', partial, []),
      safe(ch.query(`SELECT ioc_type AS k, uniqExact(ioc_value) AS n, count() AS matches FROM siem.ioc_matches WHERE ${base} AND ${f.vis} GROUP BY ioc_type ORDER BY n DESC`, params), 'types', partial, []),
      safe(ch.query(`SELECT * FROM (${grouped}) WHERE ${f.modeCond} ORDER BY ${pg.order}, ioc_type, ioc_value LIMIT ${pg.limit} OFFSET ${pg.offset}`, params), 'table', partial, []),
      safe(ch.query(`SELECT count() AS n FROM (${grouped}) WHERE ${f.modeCond}`, params), 'table', partial, [{ n: 0 }]),
      safe(feedList(schema), 'feeds', partial, null),
      sourceRows(t.params),
    ]);
    // is each listed indicator still in a feed, expired, or withdrawn? (the match history is kept either way)
    if (table.length && schema.expiry) {
      const conds = table.map((x, i) => `(ioc_type = {lt${i}:String} AND value = {lv${i}:String})`); const lp = {};
      table.forEach((x, i) => { lp['lt' + i] = x.ioc_type; lp['lv' + i] = x.ioc_value; });
      const st = await safe(ch.query(`SELECT ioc_type, value, countIf(removed = 0) AS listed, countIf(removed = 0 AND ${LIVE}) AS live FROM siem.ioc_feed FINAL WHERE ${conds.join(' OR ')} GROUP BY ioc_type, value`, lp), 'listing', partial, []);
      const m = new Map(st.map((s) => [s.ioc_type + '|' + s.value, s]));
      for (const x of table) { const s = m.get(x.ioc_type + '|' + x.ioc_value); x.listing = !s || !Number(s.listed) ? 'withdrawn' : Number(s.live) ? 'active' : 'expired'; }
    }
    for (const x of table) { x.feed = (x.feeds || [])[0] || ''; x.sources = [...new Set((x.fields || []).map((k) => tifeed.FIELD_LABEL[k] || k))]; }
    const k = kpi[0] || none[0]; const fl = feeds || [];
    const live = fl.filter((x) => x.active > 0);
    const autoOn = fl.filter((x) => x.mode === 'auto' && x.auto && x.auto.enabled);
    const worker = autoOn.length ? await workerHealth() : null;
    const state = {
      auto_feeds: autoOn.map((x) => x.feed), syncing: fl.filter((x) => x.running).map((x) => x.feed), never_synced: autoOn.filter((x) => !x.last_success && !x.running && x.status !== 'failed').map((x) => x.feed),
      disabled: fl.filter((x) => x.mode === 'auto' && x.auto && !x.auto.enabled).map((x) => x.feed), retrying: fl.filter((x) => x.consecutive_failures > 0 && x.status === 'failed').map((x) => x.feed),
      worker, worker_down: !!worker && ['never_started', 'not_running', 'schema_missing', 'disabled'].includes(worker.state), auto_schema: !!schema.auto,
      code: feeds === null ? 'feeds_unavailable' : !live.length ? 'no_feeds' : 'ok',
      feeds: fl.length, indicators: live.reduce((s, x) => s + x.active, 0), stale: live.filter((x) => x.stale).map((x) => x.feed), failed: fl.filter((x) => x.status === 'failed').map((x) => x.feed),
      expired_only: fl.filter((x) => x.indicators > 0 && x.active === 0).map((x) => x.feed), migration: !schema.ready, partial, stale_days: tifeed.STALE_DAYS,
      suppressed_hidden: f.mode === 'hide' ? Number(k.allowlisted) : 0,
    };
    return { range: t, mode: f.mode, kpis: k, trend, types, table, total: Number(total[0] && total[0].n) || 0, limit: pg.limit, offset: pg.offset, feeds: fl, state, sources: src, coverage: { not_matched: tifeed.NOT_MATCHED } };
  }));

  // How much data of each kind the processor had to check in this range. 0 rows means "nothing to match against", not "no matches"; a failed count means "data source unavailable".
  async function sourceRows(tp) {
    const one = async (table) => { try { const r = await ch.query(`SELECT count() AS n FROM siem.${table} WHERE ts >= {t_from:DateTime64(3)} AND ts <= {t_to:DateTime64(3)}`, tp); return Number(r[0].n); } catch { return null; } };
    const tables = [...new Set(tifeed.COVERAGE.map((c) => c.table))]; const counts = {};
    await Promise.all(tables.map(async (tb) => { counts[tb] = await one(tb); }));
    return tifeed.COVERAGE.map((c) => ({ id: c.id, label: c.label, field: c.field, types: c.types, note: c.note, rows_in_range: counts[c.table], state: counts[c.table] === null ? 'unavailable' : counts[c.table] === 0 ? 'no_data' : 'ok' }));
  }

  app.get('/ti/evidence', ...h('read', async (req) => {
    const type = String(req.query.type || ''); const value = String(req.query.value || '');
    if (!tifeed.TYPES.includes(type) || !value || value.length > tifeed.LIMITS.value) return bad('type (ip, domain, hash) and value are required', 'invalid_indicator');
    const scoped = req.query.range || req.query.from || req.query.asset;                  // the drawer passes the current filters; without them the history is not time-bounded
    const w = scoped ? where(req, { ts: 'ts', asset: 'asset_id' }) : { sql: '1', params: {} };
    const pg = page(req, ['ts'], 'ts'); const limit = Math.min(pg.limit, 200);
    const p = { ...w.params, t: type, v: value };
    const schema = await tiSchema();
    const [rows, tot, feed, al] = await Promise.all([
      ch.query(`SELECT match_id, ts, asset_id, hostname, event_id, field, evidence, confidence, feed, severity FROM siem.ioc_matches WHERE ioc_type = {t:String} AND ioc_value = {v:String} AND ${w.sql} ORDER BY ts DESC LIMIT ${limit} OFFSET ${pg.offset}`, p),
      ch.query(`SELECT count() AS n, uniqExact(asset_id) AS assets FROM siem.ioc_matches WHERE ioc_type = {t:String} AND ioc_value = {v:String} AND ${w.sql}`, p),
      ch.query(`SELECT feed, confidence, tags, description, toString(feed_ts) AS feed_ts${schema.expiry ? ", toString(expires_ts) AS expires_ts, reference" : ''}, removed FROM siem.ioc_feed FINAL WHERE ioc_type = {t:String} AND value = {v:String} ORDER BY feed`, { t: type, v: value }),
      ch.query('SELECT reason, created_by, toString(created_ts) AS created_ts FROM siem.ioc_allowlist FINAL WHERE ioc_type = {t:String} AND lower(value) = lower({v:String}) AND removed = 0', { t: type, v: value }),
    ]);
    for (const e of rows) e.match_type = tifeed.FIELD_LABEL[e.field] || e.field;
    const feeds = feed.map((x) => ({ ...x, expired: !!(x.expires_ts && !x.expires_ts.startsWith('1970') && Date.parse(x.expires_ts.replace(' ', 'T') + 'Z') <= Date.now()), withdrawn: Number(x.removed) === 1 }));
    return { evidence: rows, total: Number(tot[0].n), assets: Number(tot[0].assets), limit, offset: pg.offset, feed: feeds.filter((x) => !x.withdrawn), withdrawn_from: feeds.filter((x) => x.withdrawn).map((x) => x.feed), allowlist: al, scoped: !!scoped };
  }));

  // ------------------------------------------------------------------ feeds (administrators)
  app.get('/ti/feeds', ...h('read', async () => {
    const schema = await tiSchema(); const feeds = await feedList(schema);
    return { feeds, schema, types: tifeed.TYPES, formats: tifeed.FORMATS, limits: tifeed.LIMITS, stale_days: tifeed.STALE_DAYS, coverage: tifeed.COVERAGE, not_matched: tifeed.NOT_MATCHED };
  }));

  async function writeStatus(feed, patch) {
    const prev = (await ch.query('SELECT toString(last_success) AS last_success FROM siem.ioc_feed_status FINAL WHERE feed = {f:String}', { f: feed }).catch(() => []))[0];
    const now = ch.ts(new Date());
    await ch.insert('ioc_feed_status', [{ feed, status: 'ok', last_attempt: now, last_success: prev ? prev.last_success : '1970-01-01 00:00:00.000', accepted: 0, rejected: 0, removed_items: 0, last_error: '', source: '', format: '', imported_by: '', updated: now, ...patch }]);
  }
  const tombstones = (rows) => rows.map((r) => ({ ioc_type: r.ioc_type, value: r.value, feed: r.feed, confidence: Number(r.confidence), tags: r.tags || [], description: r.description || '', feed_ts: r.feed_ts, removed: 1 }));
  async function insertBatches(table, rows) { for (let i = 0; i < rows.length; i += 2000) await ch.insert(table, rows.slice(i, i + 2000)); }

  app.post('/ti/iocs', ...h('admin', async (req) => {
    const b = req.body || {}; const t0 = Date.now();
    const nm = tifeed.validFeedName(b.feed); if (!nm.ok) return bad(nm.error, 'invalid_feed');
    const feed = nm.value; const source = typeof b.source === 'string' ? b.source.trim().slice(0, tifeed.LIMITS.source) : '';
    if (b.source !== undefined && typeof b.source !== 'string') return bad('source must be text', 'invalid_source');
    const schema = await tiSchema(); if (!schema.ready) return needMigration();
    const parsed = tifeed.itemsFromBody(b);
    const v = parsed.errors.length ? { rows: [], errors: parsed.errors, duplicates: 0 } : tifeed.validateIndicators(parsed.items);
    const errors = v.errors; const reported = errors.slice(0, tifeed.LIMITS.errors_reported);
    const fail = async (msg, code, status = 400) => {
      await writeStatus(feed, { status: 'failed', rejected: errors.length, last_error: msg.slice(0, 300), source, format: parsed.format, imported_by: req.user.name }).catch(() => {});
      audit.log(req, 'ioc.feed.import', feed, `failed: ${msg}`.slice(0, 300), 'failed'); tilog({ level: 'warn', msg: 'import refused', feed, code, rejected: errors.length, ms: Date.now() - t0 });
      return { __status: status, error: msg, code, rejected: errors.length, errors: reported };
    };
    if (errors.length && b.allow_partial !== true) return fail(`${errors.length} indicator${errors.length === 1 ? '' : 's'} are invalid: nothing was imported (fix them, or send allow_partial to import the valid ones)`, 'validation_failed');
    if (!v.rows.length) return fail(errors.length ? 'no valid indicators in the upload' : 'the upload contains no indicators', 'no_indicators');
    const have = await ch.query('SELECT ioc_type, value, confidence, tags, description, toString(feed_ts) AS feed_ts, feed FROM siem.ioc_feed FINAL WHERE feed = {f:String} AND removed = 0 LIMIT ' + (tifeed.LIMITS.feed_total + 1), { f: feed });
    const keys = new Set(v.rows.map((r) => r.ioc_type + '|' + r.value)); const existing = new Set(have.map((r) => r.ioc_type + '|' + r.value));
    const gone = b.replace === true ? have.filter((r) => !keys.has(r.ioc_type + '|' + r.value)) : [];
    const total = [...existing].filter((k) => b.replace === true ? keys.has(k) : true).length + [...keys].filter((k) => !existing.has(k)).length;
    if (total > tifeed.LIMITS.feed_total) return fail(`a feed may hold at most ${tifeed.LIMITS.feed_total} indicators (this import would make ${total})`, 'feed_too_large');
    const stamp = ch.ts(new Date()).slice(0, 19);
    try {
      await insertBatches('ioc_feed', v.rows.map((r) => ({ ...r, feed, feed_ts: stamp, removed: 0 })));
      if (gone.length) await insertBatches('ioc_feed', tombstones(gone));
    } catch (e) {
      tilog({ level: 'error', msg: 'import write failed', feed, error: String(e.message).slice(0, 160) });
      return fail('the data store rejected the import; part of it may have been written, so import again (an import is safe to repeat)', 'store_error', 503);
    }
    const status = errors.length ? 'partial' : 'ok';
    await writeStatus(feed, { status, last_success: ch.ts(new Date()), accepted: v.rows.length, rejected: errors.length, removed_items: gone.length, last_error: errors.length ? `${errors.length} rejected, first: ${reported[0].at}: ${reported[0].error}`.slice(0, 300) : '', source, format: parsed.format, imported_by: req.user.name }).catch((e) => tilog({ level: 'warn', msg: 'status not recorded', feed, error: String(e.message).slice(0, 120) }));
    audit.log(req, 'ioc.feed.import', feed, `${v.rows.length} accepted, ${errors.length} rejected, ${gone.length} withdrawn, ${v.duplicates} duplicate(s) merged; format ${parsed.format}${b.replace === true ? '; replace' : ''}`, 'ok');
    tilog({ level: 'info', msg: 'import done', feed, accepted: v.rows.length, rejected: errors.length, withdrawn: gone.length, ms: Date.now() - t0 });
    return { feed, status, accepted: v.rows.length, rejected: errors.length, duplicates_merged: v.duplicates, withdrawn: gone.length, errors: reported, note: 'The processor loads new indicators within 60 s. Importing the same content again changes nothing.' };
  }));

  app.post('/ti/feeds/remove', ...h('admin', async (req) => {
    const b = req.body || {}; const nm = tifeed.validFeedName(b.feed); if (!nm.ok) return bad(nm.error, 'invalid_feed');
    const schema = await tiSchema(); if (!schema.ready) return needMigration();
    const rows = await ch.query('SELECT ioc_type, value, confidence, tags, description, toString(feed_ts) AS feed_ts, feed FROM siem.ioc_feed FINAL WHERE feed = {f:String} AND removed = 0 LIMIT ' + (tifeed.LIMITS.feed_total + 1), { f: nm.value });
    const known = rows.length || (await ch.query('SELECT count() AS n FROM siem.ioc_feed_status FINAL WHERE feed = {f:String} AND status != \'removed\'', { f: nm.value }))[0].n > 0;
    if (!known) return { __status: 404, error: 'no such feed', code: 'not_found' };
    if (schema.auto) { const src = await loadSource(nm.value, schema); if (live(src)) return { __status: 409, error: 'this feed syncs automatically: stop automatic sync first, otherwise the next sync would load the indicators again', code: 'automatic_sync_active' }; }
    if (b.confirm !== nm.value) return bad('type the feed name in confirm to remove it', 'confirmation_required', { feed: nm.value, indicators: rows.length });
    await insertBatches('ioc_feed', tombstones(rows));
    await writeStatus(nm.value, { status: 'removed', removed_items: rows.length, imported_by: req.user.name });
    audit.log(req, 'ioc.feed.remove', nm.value, `${rows.length} indicators withdrawn; earlier matches are kept`, 'ok'); tilog({ level: 'info', msg: 'feed removed', feed: nm.value, withdrawn: rows.length });
    return { feed: nm.value, withdrawn: rows.length, note: 'New matches stop within 60 s. Matches already recorded stay visible.' };
  }));

  // ------------------------------------------------------------------ automatic feeds (administrators): settings, enable / disable, remove, "sync now"
  // The console only stores settings and queues requests. The feeds-worker downloads (SSRF-safe), validates and writes; a credential is never typed here: only the NAME of a worker environment variable.
  const srcCols = (schema) => 'feed, url, format, ioc_type, enabled, interval_h, ' + (schema.intervalMin ? 'interval_min, ' : '') + 'replace_mode, default_confidence, expire_days, tags, description, auth_env, auth_header, removed, created_by, toString(created) AS created, updated_by';
  const loadSource = async (feed, schema) => (await ch.query(`SELECT ${srcCols(schema)} FROM siem.ioc_feed_sources FINAL WHERE feed = {f:String}`, { f: feed }))[0] || null;
  const live = (r) => r && !Number(r.removed);
  async function publicHost(url) {                                       // early feedback only: the worker checks again when it connects
    let host; try { host = new URL(url).hostname; } catch { return { error: 'the address is not a valid URL' }; }
    try {
      const addrs = await Promise.race([tifeed.deps.lookup(host), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000))]);
      const bad = (addrs || []).find((a) => !tifeed.isPublicIp(a.address));
      if (bad) return { error: `${host} resolves to a non-public address (${bad.address}): refused` };
      return { ok: true };
    } catch { return { warning: `${host} could not be resolved from the console; the worker will try, and the first sync reports the result` }; }
  }
  const settingsLine = (x) => ['url', 'format', 'ioc_type', 'enabled', 'interval_h', 'interval_min', 'replace_mode', 'default_confidence', 'expire_days', 'auth_env', 'auth_header', 'description'].map((k) => `${k}=${k === 'url' ? tifeed.displayUrl(x.url).url : (x[k] === undefined ? '' : String(x[k]).slice(0, 60))}`).join(', ') + `, tags=${(x.tags || []).join('|')}`;

  app.post('/ti/sources', ...h('admin', async (req) => {
    const b = req.body || {}; const schema = await tiSchema(); if (!schema.auto) return needAuto();
    const nm = tifeed.validFeedName(b.feed); if (!nm.ok) return bad(nm.error, 'invalid_feed', { field: 'feed' });
    const before = await loadSource(nm.value, schema); const prev = live(before) ? before : null;
    const v = tifeed.validateSource(b, prev); if (!v.ok) return bad(v.errors[0].error, 'invalid_source', { errors: v.errors, field: v.errors[0].field });
    if (!schema.intervalMin) { if (v.value.interval_min) return { __status: 503, code: 'migration_required', error: 'A refresh interval under one hour needs database migration 039 (db/clickhouse/migrations/039_ioc_feed_interval_minutes.sql), which has not been applied. Nothing was changed.' }; delete v.value.interval_min; }
    const warnings = [];
    if (!prev || (typeof b.url === 'string' && b.url.trim())) {
      const dns = await publicHost(v.value.url); if (dns.error) return bad(dns.error, 'invalid_source', { field: 'url', errors: [{ field: 'url', error: dns.error }] }); if (dns.warning) warnings.push(dns.warning);
    }
    if (tifeed.displayUrl(v.value.url).has_query) warnings.push('The address has a query string. If it carries a token, move the token to a secret and name it under "Credential" instead: a query string is easy to leak.');
    if (!prev) { const all = await ch.query('SELECT count() AS n FROM siem.ioc_feed_sources FINAL WHERE removed = 0'); if (Number(all[0].n) >= 50) return bad('at most 50 automatic feeds can be configured', 'too_many_sources'); }
    const have = (await ch.query('SELECT count() AS n FROM siem.ioc_feed FINAL WHERE feed = {f:String} AND removed = 0', { f: v.value.feed }))[0];
    if (Number(have.n) > 0 && !prev) warnings.push(`The feed already holds ${have.n} indicators from earlier uploads. ${v.value.replace_mode ? 'Replace mode will withdraw any of them the download does not list.' : 'They stay until the feed or the indicators are removed.'}`);
    const now = ch.ts(new Date());
    const row = { ...v.value, removed: 0, created_by: prev ? prev.created_by : req.user.name, created: prev ? prev.created : now, updated_by: req.user.name, updated: now };
    await ch.insert('ioc_feed_sources', [row]);
    const changed = prev ? Object.keys(v.value).filter((k) => JSON.stringify(k === 'url' ? tifeed.displayUrl(prev.url).url : prev[k]) !== JSON.stringify(k === 'url' ? tifeed.displayUrl(v.value.url).url : v.value[k])).filter((k) => !(k === 'enabled' || k === 'replace_mode') || Number(prev[k]) !== Number(v.value[k])) : [];
    audit.log(req, prev ? 'ioc.source.update' : 'ioc.source.create', v.value.feed, prev ? `changed: ${changed.join(', ') || 'nothing'}; before: ${settingsLine(prev)}; after: ${settingsLine(v.value)}` : `after: ${settingsLine(v.value)}`);
    tilog({ level: 'info', msg: prev ? 'source updated' : 'source created', feed: v.value.feed, by: req.user.name });
    return { ok: true, action: prev ? 'updated' : 'created', feed: v.value.feed, warnings, note: v.value.enabled ? 'The feeds-worker picks it up within a minute and syncs it, then every ' + (v.value.interval_min ? v.value.interval_min + ' min' : v.value.interval_h + ' h') + '.' : 'Saved, but disabled: nothing is downloaded until you enable it.' };
  }));

  app.post('/ti/sources/toggle', ...h('admin', async (req) => {
    const b = req.body || {}; const schema = await tiSchema(); if (!schema.auto) return needAuto();
    const nm = tifeed.validFeedName(b.feed); if (!nm.ok) return bad(nm.error, 'invalid_feed'); if (typeof b.enabled !== 'boolean') return bad('enabled must be true or false', 'invalid_source');
    const cur = await loadSource(nm.value, schema); if (!live(cur)) return { __status: 404, error: 'no such automatic feed', code: 'not_found' };
    if (Number(cur.enabled) === (b.enabled ? 1 : 0)) return { ok: true, action: 'unchanged' };
    const now = ch.ts(new Date());
    await ch.insert('ioc_feed_sources', [{ ...cur, tags: cur.tags || [], enabled: b.enabled ? 1 : 0, updated_by: req.user.name, updated: now }]);
    audit.log(req, b.enabled ? 'ioc.source.enable' : 'ioc.source.disable', nm.value, `enabled: ${cur.enabled} -> ${b.enabled ? 1 : 0}`);
    return { ok: true, action: b.enabled ? 'enabled' : 'disabled', note: b.enabled ? 'It is synced within a minute.' : 'No further downloads. Indicators already loaded keep matching; remove the feed to withdraw them.' };
  }));

  app.post('/ti/sources/remove', ...h('admin', async (req) => {
    const b = req.body || {}; const schema = await tiSchema(); if (!schema.auto) return needAuto();
    const nm = tifeed.validFeedName(b.feed); if (!nm.ok) return bad(nm.error, 'invalid_feed');
    const cur = await loadSource(nm.value, schema); if (!live(cur)) return { __status: 404, error: 'no such automatic feed', code: 'not_found' };
    if (b.confirm !== nm.value) return bad('type the feed name in confirm to stop automatic sync for it', 'confirmation_required', { feed: nm.value });
    await ch.insert('ioc_feed_sources', [{ ...cur, tags: cur.tags || [], removed: 1, updated_by: req.user.name, updated: ch.ts(new Date()) }]);
    audit.log(req, 'ioc.source.remove', nm.value, `automatic sync removed; before: ${settingsLine(cur)}; indicators are kept (remove the feed to withdraw them)`);
    return { ok: true, note: 'Automatic sync stopped. The indicators already loaded stay active: use Remove on the feed to withdraw them.' };
  }));

  app.post('/ti/sources/sync', ...h('admin', async (req) => {
    const b = req.body || {}; const schema = await tiSchema(); if (!schema.auto) return needAuto();
    const nm = tifeed.validFeedName(b.feed); if (!nm.ok) return bad(nm.error, 'invalid_feed');
    const cur = await loadSource(nm.value, schema); if (!live(cur)) return { __status: 404, error: 'no such automatic feed', code: 'not_found' };
    if (!Number(cur.enabled)) return { __status: 409, error: 'this feed is disabled: enable it first', code: 'disabled' };
    const st = (await ch.query('SELECT status, toString(last_attempt) AS last_attempt FROM siem.ioc_feed_status FINAL WHERE feed = {f:String}', { f: nm.value }))[0];
    if (st && st.status === 'running') return { __status: 409, error: 'a sync of this feed is already running', code: 'already_running' };
    const pend = (await ch.query('SELECT toString(max(requested_at)) AS t FROM siem.ioc_sync_requests WHERE feed = {f:String}', { f: nm.value }))[0];
    if (pend && real(pend.t) && (!st || pend.t > st.last_attempt) && Date.now() - Date.parse(pend.t.replace(' ', 'T') + 'Z') < 10 * 60000) return { __status: 409, error: 'a sync was already requested and is waiting for the worker', code: 'already_requested' };
    await ch.insert('ioc_sync_requests', [{ request_id: require('crypto').randomUUID(), feed: nm.value, requested_by: req.user.name, requested_at: ch.ts(new Date()) }]);
    audit.log(req, 'ioc.source.sync_requested', nm.value, 'sync now');
    const worker = await workerHealth(); const down = ['never_started', 'not_running', 'schema_missing', 'disabled'].includes(worker.state);
    return { ok: true, queued: true, worker, note: down ? 'The request is queued, but no feeds-worker is running, so nothing will happen until it is started (' + worker.message + ').' : 'Queued. The worker runs it on its next pass (within a minute).' };
  }));

  // ------------------------------------------------------------------ allowlist (analysts and administrators; every change audited)
  app.get('/ti/allowlist', ...h('read', async () => ({ rows: await ch.query('SELECT ioc_type, value, reason, created_by, created_ts FROM siem.ioc_allowlist FINAL WHERE removed = 0 ORDER BY created_ts DESC LIMIT 500'), scope: 'all assets', scope_note: 'An allowlist entry applies to every asset: the indicator is not alerted on, and its matches are hidden by default (show them with Allowlisted: Show or Only suppressed).' })));
  app.post('/ti/allowlist', ...h('allowlist', async (req) => {
    const b = req.body || {}; const type = String(b.ioc_type || '');
    const nv = tifeed.normalizeValue(type, typeof b.value === 'string' ? b.value : ''); if (!nv.ok) return bad(nv.error, 'invalid_indicator');
    const value = nv.value; const reason = String(b.reason || '').trim();
    const cur = (await ch.query('SELECT reason, created_by FROM siem.ioc_allowlist FINAL WHERE ioc_type = {t:String} AND lower(value) = {v:String} AND removed = 0', { t: type, v: value }))[0];
    const res = `${type}:${value}`;
    if (b.remove === true) {
      if (!cur) return { __status: 404, error: 'that indicator is not allowlisted', code: 'not_found' };
      await ch.insert('ioc_allowlist', [{ ioc_type: type, value, reason: cur.reason, created_by: req.user.name, created_ts: ch.ts(new Date()), removed: 1 }]);
      audit.log(req, 'ioc.allowlist.remove', res, `before: "${cur.reason}" (by ${cur.created_by}); after: not allowlisted`); return { ok: true, action: 'removed', note: 'Matches reappear in the console now; the processor alerts on it again within 60 s.' };
    }
    if (reason.length < 3) return bad('a reason of at least 3 characters is required to allowlist an indicator', 'reason_required');
    if (reason.length > 500) return bad('the reason is longer than 500 characters', 'reason_too_long');
    if (b.confirm !== true) return bad('confirm: true is required: allowlisting hides this indicator\'s matches and stops alerts for it on every asset', 'confirmation_required', { scope: 'all assets' });
    if (cur && cur.reason === reason) return { ok: true, action: 'unchanged' };
    await ch.insert('ioc_allowlist', [{ ioc_type: type, value, reason, created_by: req.user.name, created_ts: ch.ts(new Date()), removed: 0 }]);
    audit.log(req, cur ? 'ioc.allowlist.update' : 'ioc.allowlist.add', res, `before: ${cur ? `"${cur.reason}" (by ${cur.created_by})` : 'not allowlisted'}; after: "${reason}"; scope: all assets`);
    return { ok: true, action: cur ? 'updated' : 'added', scope: 'all assets', note: 'Dashboards hide the matches immediately. The processor stops alerting within 60 s.' };
  }));

  // =============================================================== FIM
  const fSpec = { ts: 'ts', asset: 'asset_id', sev: 'severity', q: ['path'], synthetic: 'synthetic' };
  app.get('/dashboards/fim', ...h('read', async (req) => {
    const w = where(req, fSpec); const t = w.time; const base = w.sql + ' AND is_baseline = 0';
    const [k, trend, dirs, mon] = await Promise.all([
      ch.query(`SELECT count() AS changes, countIf(change_type = 'modified') AS modified, countIf(change_type = 'created') AS created, countIf(change_type = 'deleted') AS deleted,
        uniqExact(asset_id) AS drift_assets, countIf(severity >= 10) AS critical FROM siem.fim_events WHERE ${base}`, w.params),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, change_type AS band, count() AS n FROM siem.fim_events WHERE ${base} GROUP BY t, band ORDER BY t`, { ...w.params, b: t.bucket }),
      ch.query(`SELECT dir AS k, count() AS n, max(severity) AS level FROM siem.fim_events WHERE ${base} GROUP BY k ORDER BY n DESC LIMIT 10`, w.params),
      ch.query(`SELECT count() AS files, uniqExact(asset_id) AS assets FROM (SELECT asset_id, path FROM siem.fim_state WHERE 1 ${req.query.asset ? 'AND asset_id = {f_mon:String}' : ''} ${req.query.demo === 'hide' || req.query.demo === 'only' ? `AND asset_id ${req.query.demo === 'hide' ? 'NOT IN' : 'IN'} (SELECT asset_id FROM siem.assets WHERE synthetic = 1)` : ''} GROUP BY asset_id, path HAVING argMax(deleted, last_ts) = 0)`, req.query.asset ? { f_mon: String(req.query.asset).slice(0, 200) } : {}),
    ]);
    return { range: t, kpis: { ...k[0], monitored: Number(mon[0].files), monitored_assets: Number(mon[0].assets) }, trend, dirs };
  }));
  app.get('/fim/changes', ...h('read', async (req) => {
    const w = where(req, fSpec); const p = page(req, ['ts', 'severity', 'path', 'asset_id'], 'ts');
    const conds = [w.sql, 'is_baseline = 0']; const params = { ...w.params };
    if (req.query.type) { params.f_ct = String(req.query.type).slice(0, 20); conds.push('change_type = {f_ct:String}'); }
    if (req.query.dir) { params.f_dir = String(req.query.dir).slice(0, 500); conds.push('dir = {f_dir:String}'); }
    if (['approved', 'unexplained', 'unknown'].includes(req.query.review)) {
      // the latest review per change; "unknown" is every change without an approved or unexplained one
      const latest = "SELECT rec_id FROM (SELECT rec_id, argMax(new_status, ts) AS s FROM siem.recommendation_actions WHERE startsWith(rec_id, 'fim:') AND new_status != '' GROUP BY rec_id) WHERE s IN {f_rv:Array(String)}";
      params.f_rv = req.query.review === 'unknown' ? ['approved', 'unexplained'] : [req.query.review];
      conds.push(`concat('fim:', event_id) ${req.query.review === 'unknown' ? 'NOT IN' : 'IN'} (${latest})`);
    }
    const c = conds.join(' AND ');
    const [rows, tot] = await Promise.all([
      ch.query(`SELECT event_id, ts, asset_id, hostname, path, change_type, old_sha256, new_sha256, old_size, new_size, old_mode, new_mode, old_owner, new_owner, user, process, attribution, severity, rule_id, synthetic
        FROM siem.fim_events WHERE ${c} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: p.limit, off: p.offset }),
      ch.query(`SELECT count() AS n FROM siem.fim_events WHERE ${c}`, params)]);
    const rv = await require('./integrity').reviews(rows.map((r) => r.event_id));
    return { rows: rows.map((r) => ({ ...r, review: rv === null ? 'unavailable' : (rv.get(r.event_id) || {}).status || 'unknown' })), total: Number(tot[0].n), limit: p.limit, offset: p.offset };
  }));
  app.get('/fim/baseline', ...h('read', async (req) => {
    const w = where(req, { asset: 'asset_id', q: ['path'], synthetic: 'synthetic' }); const p = page(req, ['last_change', 'changes', 'path', 'max_severity'], 'last_change');
    const stateFilter = ['drifted', 'deleted', 'no_baseline', 'in_baseline', 'not_comparable'].includes(req.query.state) ? 'WHERE state = {st:String}' : '';
    const rows = await ch.query(`SELECT * FROM (SELECT asset_id, any(hostname) AS hostname, path, countIf(is_baseline = 1) AS baselines, minIf(ts, is_baseline = 1) AS baseline_ts,
      argMinIf(new_sha256, ts, is_baseline = 1) AS baseline_sha, argMax(if(change_type = 'deleted', '', new_sha256), ts) AS current_sha, argMax(change_type, ts) AS last_type,
      countIf(is_baseline = 0) AS changes, maxIf(ts, is_baseline = 0) AS last_change, max(severity) AS max_severity,
      argMinIf(new_mode, ts, is_baseline = 1) AS baseline_mode, argMinIf(new_owner, ts, is_baseline = 1) AS baseline_owner, argMax(new_mode, ts) AS current_mode, argMax(new_owner, ts) AS current_owner,
      multiIf(last_type = 'deleted', 'deleted', baselines = 0, 'no_baseline', current_mode != baseline_mode OR current_owner != baseline_owner OR (current_sha != '' AND baseline_sha != '' AND current_sha != baseline_sha), 'drifted', current_sha = '' OR baseline_sha = '', 'not_comparable', 'in_baseline') AS state
      FROM siem.fim_events WHERE ${w.sql} GROUP BY asset_id, path) ${stateFilter} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`,
    { ...w.params, st: req.query.state || '', lim: p.limit, off: p.offset });
    return { rows, limit: p.limit, offset: p.offset };
  }));
  app.get('/fim/history', ...h('read', async (req) => ({
    rows: await ch.query(`SELECT event_id, ts, change_type, old_sha256, new_sha256, old_size, new_size, old_mode, new_mode, old_owner, new_owner, user, attribution, severity, rule_id
      FROM siem.fim_events WHERE asset_id = {a:String} AND path = {p:String} ORDER BY ts DESC LIMIT 200`, { a: String(req.query.asset || ''), p: String(req.query.path || '') }) })));

  // =============================================================== vulnerabilities
  const vSpec = { asset: 'asset_id', q: ['cve_id', 'package', 'hostname', 'image'], synthetic: 'synthetic' };
  // `omit` lists filters to leave out (used to find out which filter hides a record). The CVE or advisory id is matched EXACTLY (case-insensitively), never shortened, and an invalid id is an
  // error the caller reports, not a silent empty result. `status=all` (or no status) means every status; the page sends status=active by default.
  function vwhere(req, omit = []) {
    const q = { ...req.query }; for (const k of omit) delete q[k];
    const w = where({ query: q }, vSpec); const c = [w.sql]; const params = w.params;
    const sev = String(q.severity || '').split(',').filter((s) => ['critical', 'high', 'medium', 'low'].includes(s));
    if (sev.length) { params.f_sev = sev; c.push('severity IN {f_sev:Array(String)}'); }
    if (q.status === 'active') c.push("status != 'resolved'");
    else if (['open', 'in_progress', 'accepted_risk', 'resolved'].includes(q.status)) { params.f_st = q.status; c.push('status = {f_st:String}'); }
    if (['host', 'image'].includes(q.scope)) { params.f_scope = q.scope; c.push('scope = {f_scope:String}'); }
    if (q.image) { params.f_img = String(q.image).slice(0, 300); c.push('image = {f_img:String}'); }
    if (q.exploited === '1') c.push('exploit_known = 1');
    let error = null;
    if (q.cve !== undefined && q.cve !== '') { const p = cveid.parse(q.cve); if (!p.ok) error = { code: 'invalid_id', error: p.error }; else { params.f_cve = p.id; c.push('lower(cve_id) = lower({f_cve:String})'); } }
    return { sql: c.join(' AND '), params, error };
  }
  app.get('/dashboards/vulnerabilities', ...h('read', async (req) => {
    const w = vwhere(req); if (w.error) return { __status: 400, ...w.error }; const act = `${w.sql} AND status != 'resolved'`;
    const [k, sev, assets] = await Promise.all([
      ch.query(`${VULN_CTE} SELECT count() AS active, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, countIf(exploit_known = 1) AS exploited,
        countIf(patch_available = 1) AS patchable, round(quantile(0.5)(age_days), 1) AS median_age_days, uniqExact(asset_id) AS assets FROM f WHERE ${act}`, w.params),
      ch.query(`${VULN_CTE} SELECT severity AS k, count() AS n FROM f WHERE ${act} GROUP BY k`, w.params),
      ch.query(`${VULN_CTE} SELECT asset_id AS k, any(hostname) AS label, count() AS n, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high
        FROM f WHERE ${act} GROUP BY k ORDER BY critical DESC, high DESC, n DESC LIMIT 10`, w.params),
    ]);
    return { kpis: k[0], severity: sev, assets };
  }));
  app.get('/vuln/findings', ...h('read', async (req) => {
    const w = vwhere(req); if (w.error) return { __status: 400, ...w.error }; const p = page(req, ['cvss', 'age_days', 'last_seen', 'first_seen', 'severity', 'package', 'asset_id'], 'cvss');
    const [rows, tot] = await Promise.all([
      ch.query(`${VULN_CTE} SELECT finding_id, cve_id, severity, cvss, package, installed, fixed_version, asset_id, hostname, scope, image, exploit_known, patch_available, first_seen, last_seen,
        age_days, status, source, source_ts, synthetic FROM f WHERE ${w.sql} ORDER BY ${p.order}, finding_id LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...w.params, lim: p.limit, off: p.offset }),
      ch.query(`${VULN_CTE} SELECT count() AS n FROM f WHERE ${w.sql}`, w.params)]);
    return { rows, total: Number(tot[0].n), limit: p.limit, offset: p.offset };
  }, { csv: { name: 'vulnerability-findings', pageSize: 200, columns: ['finding_id', 'cve_id', 'severity', 'cvss', 'package', 'installed', 'fixed_version', 'hostname', 'asset_id', 'scope', 'image', 'exploit_known', 'patch_available', 'first_seen', 'last_seen', 'age_days', 'status', 'source', 'synthetic'] } }));
  // Why does a CVE or advisory id show no findings? Measures instead of guessing: findings with this id under the current filters, ignoring all filters, and ignoring each filter in turn; whether the feed
  // has an advisory with exactly this id; and whether the installed software (latest inventory) is affected by it under the same rules the package view uses. Nothing is created or inferred.
  app.get('/vuln/cve', ...h('read', async (req) => {
    const p = cveid.parse(req.query.cve); if (!p.ok) return { __status: 400, code: 'invalid_id', error: p.error };
    const FILTERS = ['status', 'asset', 'severity', 'scope', 'exploited', 'image', 'q'];
    const active = {}; for (const k of FILTERS) if (req.query[k] !== undefined && req.query[k] !== '' && !(k === 'status' && req.query.status === 'all')) active[k] = String(req.query[k]).slice(0, 80);
    const count = async (omit) => { const w = vwhere(req, omit); return Number((await ch.query(`${VULN_CTE} SELECT count() AS n FROM f WHERE ${w.sql}`, w.params))[0].n); };
    const wAny = vwhere(req, FILTERS);
    const [matching, byStatusRows, ...hiddenRows] = await Promise.all([count([]),
      ch.query(`${VULN_CTE} SELECT status, count() AS n FROM f WHERE ${wAny.sql} GROUP BY status`, wAny.params), ...Object.keys(active).map((k) => count([k]))]);
    const byStatus = Object.fromEntries(byStatusRows.map((r) => [r.status, Number(r.n)])); const any = Object.values(byStatus).reduce((a, b) => a + b, 0);
    const hiddenBy = Object.fromEntries(Object.keys(active).map((k, i) => [k, hiddenRows[i]]));
    let feed = { state: 'available', advisories: [] }; let advRows = [];
    if (!any) {
      // updated is a zone-less DateTime (server time zone) while scan times are UTC: convert explicitly so the two can be compared
      const cols = "cve_id, package, version_start, version_end, fixed_version, severity, source, toString(toTimeZone(updated, 'UTC')) AS updated";
      const q1 = (extra) => ch.query(`SELECT ${cols}${extra} FROM siem.cve_feed FINAL WHERE lower(cve_id) = lower({id:String}) ORDER BY package, source LIMIT 50`, { id: p.id });
      try { advRows = await q1(', ecosystem, distro').catch((e) => { if (!/ecosystem|distro/i.test(String(e.message))) throw e; return q1(''); }); }
      catch (e) { console.error(`[${req.id}] cve lookup: ${String(e.message).slice(0, 160)}`); feed = { state: 'unavailable', advisories: [], error: 'the CVE feed could not be read' }; }
      if (feed.state === 'available') {
        try { const t = (await ch.query('SELECT count() AS n FROM siem.cve_feed FINAL'))[0]; if (!Number(t.n)) feed = { state: 'unavailable', advisories: [], error: 'the CVE feed is empty' }; } catch { feed = { state: 'unavailable', advisories: [], error: 'the CVE feed could not be read' }; }
      }
      feed.advisories = advRows.map((a) => ({ package: a.package, source: a.source, updated: a.updated, fixed_version: a.fixed_version }));
    }
    let installed = { hosts_with_package: 0, affected: 0, latest_scan: null, examples: [] };
    if (!any && advRows.length) {
      const rev = loadAliases(); const feedNames = [...new Set(advRows.map((a) => String(a.package).toLowerCase()))];
      const names = [...new Set([...feedNames, ...Object.entries(rev).filter(([, srcs]) => srcs.some((x) => feedNames.includes(x))).map(([b]) => b)])].slice(0, 200);
      try {
        const inv = await ch.query(`SELECT asset_id, name, version, any(source) AS source, max(ts) AS scan_ts FROM siem.software_inventory WHERE (asset_id, snapshot_id) IN (SELECT asset_id, argMax(snapshot_id, ts) FROM siem.software_inventory GROUP BY asset_id)
          AND lower(name) IN {names:Array(String)} GROUP BY asset_id, name, version ORDER BY asset_id LIMIT 500`, { names });
        const ids = [...new Set(inv.map((r) => r.asset_id))];
        const meta = ids.length ? await ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version FROM siem.assets WHERE asset_id IN {ids:Array(String)} GROUP BY asset_id', { ids }) : [];
        const M = Object.fromEntries(meta.map((m) => [m.asset_id, m])); let latest = '';
        const rows = inv.map((r) => { const m = M[r.asset_id] || {}; const hits = matchRows(advRows.map((a) => ({ ...a, ecosystem: a.ecosystem || '', distro: a.distro || '' })), r.name, r.version, r.source, distroKey(m.os_name, m.os_version), aliasesOf);
          if (String(r.scan_ts) > latest) latest = String(r.scan_ts); return { hostname: m.hostname || r.asset_id, package: r.name, version: r.version, affected: hits.length > 0 }; });
        installed = { hosts_with_package: new Set(inv.map((r) => r.asset_id)).size, affected: new Set(inv.filter((r, i) => rows[i].affected).map((r) => r.asset_id)).size, latest_scan: latest || null, examples: rows.slice(0, 5) };
      } catch (e) { console.error(`[${req.id}] cve inventory: ${String(e.message).slice(0, 160)}`); }
    }
    let related = [];
    const canon = cveid.mentionedCve(p.id);
    if (!any && canon) {
      try { related = (await ch.query(`SELECT cve_id AS id, 'feed' AS where_found FROM siem.cve_feed FINAL WHERE lower(cve_id) != lower({id:String}) AND positionCaseInsensitive(cve_id, {c:String}) > 0 GROUP BY id LIMIT 5`, { id: p.id, c: canon })).map((r) => ({ id: r.id, where: 'feed' })); } catch { related = []; }
    }
    return { cve: p.id, kind: p.kind, counts: { matching, any, byStatus, hiddenBy }, active, ...cveid.explain({ id: p.id, kind: p.kind, counts: { matching, any, byStatus, hiddenBy }, active, feed, installed, related }), installed, related_note: related.length ? 'Related identifiers are different records: they are suggestions to search, not the same finding.' : null };
  }));
  app.get('/vuln/findings/:id', ...h('read', async (req) => {
    const f = (await ch.query(`${VULN_CTE} SELECT * FROM f WHERE finding_id = {id:String} LIMIT 1`, { id: req.params.id }))[0];
    if (!f) return { __status: 404, error: 'finding not found' };
    const [detections, hist] = await Promise.all([
      ch.query('SELECT ts, installed FROM siem.vuln_detections WHERE finding_id = {id:String} ORDER BY ts DESC LIMIT 20', { id: req.params.id }),
      ch.query('SELECT status, note, updated_by, updated_ts FROM siem.finding_status WHERE finding_id = {id:String} ORDER BY updated_ts DESC LIMIT 20', { id: req.params.id })]);
    return { finding: f, detections, status_history: hist };
  }));
  app.post('/vuln/findings/:id/status', ...h('finding_status', async (req) => {
    const b = req.body || {};
    if (!['open', 'in_progress', 'accepted_risk', 'resolved'].includes(b.status)) return { __status: 400, error: 'invalid status' };
    if (b.status === 'accepted_risk' && !String(b.note || '').trim()) return { __status: 400, error: 'accepted_risk requires a note' };
    if (b.confirm !== true) return { __status: 400, error: 'the change was not confirmed' };
    const ex = await ch.query('SELECT count() AS n FROM siem.vuln_state WHERE finding_id = {id:String}', { id: req.params.id });
    if (!Number(ex[0].n)) return { __status: 404, error: 'finding not found' };
    const before = (await ch.query('SELECT argMax(status, updated_ts) AS status FROM siem.finding_status WHERE finding_id = {id:String}', { id: req.params.id }).catch(() => []))[0];
    await ch.insert('finding_status', [{ finding_id: req.params.id, status: b.status, note: String(b.note || '').slice(0, 1000), updated_by: req.user.name, updated_ts: ch.ts(new Date()) }]);
    audit.log(req, 'finding.status', req.params.id, `${(before && before.status) || 'open'} -> ${b.status}${b.note ? ' | note: ' + String(b.note).slice(0, 300) : ''}`);
    return { ok: true };
  }));
};
module.exports.VULN_CTE = VULN_CTE;
