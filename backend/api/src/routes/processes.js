'use strict';
// Process tree (docs/process-tree.md, migrations 032 + 034). READ ONLY.
//   GET /processes?range&asset&q&user&severity&limit&offset   process starts reported by endpoint sensors (newest first)
//   GET /process/tree?asset=&id=&lookback_h=&forward_h=       one process with its ancestors, its descendants and their outbound connections
// The tree is inferred from pid, ppid and time (no process GUID exists for auditd): every link carries its confidence (see src/proctree.js). Nothing here changes data or runs a response action.
const ch = require('../ch');
const { timeRange } = require('../filters');
const P = require('../proctree');

const str = (v, n = 200) => (typeof v === 'string' ? v.slice(0, n) : '');
const NOT_SET_UP = 'process telemetry is not set up yet: apply migration 032 (db/clickhouse/migrations/032_process_telemetry.sql) and its grants (db/clickhouse/grants/process_telemetry.grant.sql).';
const missing = (e) => /UNKNOWN_TABLE|doesn't exist|does not exist|ACCESS_DENIED|Not enough privileges/i.test(String((e && e.message) || e));
const clampInt = (v, lo, hi, d) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(Math.max(n, lo), hi) : d; };
const T = 'siem.process_events.ts';        // qualified: the select lists below have a text alias called ts
const COLS = 'event_id, toString(siem.process_events.ts) AS ts, action, pid, ppid, name, exe, cmdline, cwd, user, uid, auid, login_user, severity, rule_id, source, tty, session, exit_code, hostname, asset_id';
const iso = (ms) => new Date(ms).toISOString().replace('T', ' ').replace('Z', '');
const ints = (set) => [...set].map((n) => Math.trunc(Number(n))).filter((n) => Number.isFinite(n) && n >= 0 && n <= 4294967295).join(',');

module.exports = (app, h) => {
  const guard = (fn) => async (req, res) => { try { return await fn(req, res); } catch (e) { if (missing(e)) return { __status: 503, error: NOT_SET_UP, code: 'migration_required' }; throw e; } };

  app.get('/processes', ...h('read', guard(async (req) => {
    const t = timeRange(req); const p = { ...t.params };
    const lim = clampInt(req.query.limit, 1, 200, 50), off = clampInt(req.query.offset, 0, 100000, 0);
    let cond = `${T} >= {t_from:DateTime64(3)} AND ${T} <= {t_to:DateTime64(3)} AND action = 'start'`;
    const asset = str(req.query.asset); if (asset) { p.asset = asset; cond += ' AND asset_id = {asset:String}'; }
    const user = str(req.query.user, 100); if (user) { p.user = user; cond += ' AND (user = {user:String} OR login_user = {user:String})'; }
    const q = str(req.query.q, 120).trim(); if (q) { p.q = q; cond += ' AND (positionCaseInsensitive(name, {q:String}) > 0 OR positionCaseInsensitive(cmdline, {q:String}) > 0 OR positionCaseInsensitive(exe, {q:String}) > 0)'; }
    if (req.query.severity === 'flagged') cond += ' AND severity > 0';
    const [rows, total] = await Promise.all([
      ch.query(`SELECT event_id, toString(${T}) AS ts, asset_id, hostname, pid, ppid, name, exe, substringUTF8(cmdline, 1, 300) AS cmdline, user, login_user, severity, rule_id, source FROM siem.process_events WHERE ${cond} ORDER BY ${T} DESC, event_id LIMIT 1 BY event_id LIMIT ${lim} OFFSET ${off}`, p),
      ch.query(`SELECT uniqExact(event_id) AS n FROM siem.process_events WHERE ${cond}`, p)]);
    return { rows: rows.map((r) => ({ ...r, pid: Number(r.pid), ppid: Number(r.ppid), severity: Number(r.severity) })), total: Number(total[0].n), limit: lim, offset: off, range: { from: t.from, to: t.to } };
  })));

  app.get('/process/tree', ...h('read', guard(async (req) => {
    const id = str(req.query.id, 80), asset = str(req.query.asset, 200);
    if (!id || !asset) return { __status: 400, error: 'asset and id (the event id of a process start) are required' };
    const lookbackMs = clampInt(req.query.lookback_h, 1, 720, 24) * 3600000, forwardMs = clampInt(req.query.forward_h, 1, 168, 24) * 3600000;
    const base = { asset, id };
    const focusRows = await ch.query(`SELECT ${COLS} FROM siem.process_events WHERE event_id = {id:String} AND asset_id = {asset:String} AND action = 'start' LIMIT 1`, base);
    if (!focusRows.length) return { __status: 404, error: 'process not found for this host (it may have aged out of retention)' };
    const f0 = P.rowView(focusRows[0]); const hostname = focusRows[0].hostname || '';
    const rowsById = new Map(); const add = (rows) => { for (const r of rows) rowsById.set(`${r.action}:${r.event_id}`, r); };
    add(focusRows);
    const pool = () => { const all = [...rowsById.values()]; const list = P.instances(all.filter((r) => r.action === 'start')); const ends = P.endsByPid(all.filter((r) => r.action === 'end')); P.markEnds(list, ends); return { list, ends }; };
    const focusOf = (pl) => pl.list.find((n) => n.images.some((i) => i.event_id === id));
    const fetchPids = async (pids, fromMs, toMs, kind) => {
      const list = ints(pids); if (!list) return;
      const cond = kind === 'up' ? `pid IN (${list})` : `(pid IN (${list}) OR ppid IN (${list}))`;
      add(await ch.query(`SELECT ${COLS} FROM siem.process_events WHERE asset_id = {asset:String} AND ${cond} AND ${T} >= {from:DateTime64(3)} AND ${T} <= {to:DateTime64(3)} ORDER BY ${T} LIMIT 5000`, { asset, from: iso(fromMs), to: iso(toMs) }));
    };
    const notes = [];

    // ancestors: one lookup per level, only for a parent pid not looked up yet
    const asked = new Set(); let pl = pool(); let focus = focusOf(pl);
    for (let i = 0; i <= P.MAX_UP + 1; i++) {
      const up = P.ancestors(focus, pl);
      const need = up.stop.confidence === 'unseen' && up.stop.ppid && !asked.has(up.stop.ppid);
      if (!need) break;
      asked.add(up.stop.ppid);
      const last = up.chain.length ? up.chain[up.chain.length - 1].node : focus;
      await fetchPids(new Set([up.stop.ppid]), last.ms - lookbackMs, last.ms, 'up');
      pl = pool(); focus = focusOf(pl);
    }
    const up = P.ancestors(focus, pl);
    if (up.stop.confidence === 'unseen') notes.push(`The parent (pid ${up.stop.ppid}) was not seen in the ${lookbackMs / 3600000} hours before it started. It may have started earlier, never called exec, or not be collected.`);

    // descendants: one lookup per level for the pids that joined the tree
    const winEnd = Math.min(focus.ms + forwardMs, Date.now() + 60000); const down = new Set(); let tree;
    for (let level = 0; level <= P.MAX_DEPTH + 1; level++) {
      const want = new Set(level === 0 ? [focus.pid] : []);
      if (level) { const walk = (ns) => ns.forEach((c) => { want.add(c.node.pid); walk(c.children); }); walk(tree.tree); }
      const fresh = new Set([...want].filter((x) => !down.has(x)));
      if (!fresh.size) break;
      fresh.forEach((x) => down.add(x));
      await fetchPids(fresh, focus.ms, winEnd, 'down');
      pl = pool(); focus = focusOf(pl); tree = P.descendants(focus, pl);
      if (tree.count >= P.MAX_NODES) break;
    }
    tree = P.descendants(focus, pl);

    // outbound connections of the process and everything under it
    const pids = new Set([focus.pid]); const collect = (ns) => ns.forEach((c) => { pids.add(c.node.pid); collect(c.children); }); collect(tree.tree);
    let conns = new Map(); let connNote = '';
    try {
      const rows = await ch.query(`SELECT toString(siem.network_events.ts) AS ts, pid, direction, proto, src_ip, src_port, dst_ip, dst_port FROM siem.network_events WHERE asset_id = {asset:String} AND pid IN (${ints(pids)}) AND siem.network_events.ts >= {from:DateTime64(3)} AND siem.network_events.ts <= {to:DateTime64(3)} ORDER BY siem.network_events.ts LIMIT 5001`, { asset, from: iso(focus.ms), to: iso(winEnd) });
      if (rows.length > 5000) connNote = 'More than 5000 connections: the oldest are shown.';
      conns = P.attachConnections(pl.list, rows.slice(0, 5000));
    } catch (e) { connNote = missing(e) ? 'Connections are not available (the network table is missing).' : 'Connections could not be read.'; if (!missing(e)) console.error('process tree connections:', String(e.message).slice(0, 160)); }
    const withConn = (n, extra) => { const c = conns.get(n.id); return P.nodeView(n, { ...extra, connections: c ? { total: c.total, rows: c.rows } : { total: 0, rows: [] } }); };
    const shape = (list) => list.map((c) => ({ ...withConn(c.node, { link: c.link }), children: shape(c.children) }));
    if (tree.truncated) notes.push(`The tree is cut at ${P.MAX_NODES} processes or ${P.MAX_DEPTH} levels; narrow the time window to see the rest.`);
    const exits = [...pl.ends.values()].some((l) => l.length);
    if (!exits) notes.push('No process exits are recorded for this host in the data read (the agent reports them only when include_exit is on), so a reused pid cannot be detected: a "matched" link may be wrong.');
    return { asset_id: asset, hostname, focus: withConn(focus), ancestors: up.chain.map((a) => withConn(a.node, { link: a.link })).reverse(), ancestors_stop: { ...up.stop, text: P.CONFIDENCE_TEXT[up.stop.confidence] || up.stop.note || '' },
      tree: shape(tree.tree), counts: { descendants: tree.count, truncated: tree.truncated }, window: { lookback_h: lookbackMs / 3600000, forward_h: forwardMs / 3600000, to: iso(winEnd) }, confidence_text: P.CONFIDENCE_TEXT, exits_recorded: exits,
      connections_note: connNote, notes, method: 'Inferred from pid, ppid and time. No process GUID exists for this source, so a link is a likelihood, not a proof.' };
  })));
};
