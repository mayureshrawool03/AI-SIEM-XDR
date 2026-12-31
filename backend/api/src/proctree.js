'use strict';
// Process tree (docs/process-tree.md): parent / child links built from pid, ppid and time ONLY. auditd records no process GUID, so a link is an inference, and every link says how sure it is.
// Pure logic, no database: the route fetches rows, this module decides what they mean. Tested in test/proctree.test.cjs.
//
//   confidence of a parent link
//     matched    one process with the parent's pid started before the child, and nothing recorded says it ended first
//     ambiguous  several processes with that pid started before the child (pid reuse is possible): the newest one before the child is used
//     conflict   the parent's exit was recorded BEFORE the child started: the pid was reused or the data is wrong; no link is drawn
//     unseen     no start of that pid in the data read (it started before the window, never called exec, or is not collected): no link is drawn
//
// Known limits, not hidden: a process that was only forked (never exec'd) produces no record, so its children show an unseen or wrongly matched parent. Exits are only recorded when the agent
// reports them (collectors.auditd.include_exit), so without exits a recycled pid cannot be detected and a link may be "matched" when it is wrong.
const EXEC_CHAIN_MS = 5000;           // the same pid, same parent, started again within this: one process that exec'd again (sh -c curl), not a new one
const MAX_UP = 25;
const MAX_DEPTH = 8;
const MAX_NODES = 300;
const CONN_PER_NODE = 20;

const msOf = (t) => Date.parse(String(t || '').replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(String(t || '')) ? '' : 'Z'));
const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const UNSET = 4294967295;

/** a stored process_events row -> the fields the console needs. cmdline is already redacted by the agent and the processor. */
function rowView(r) {
  const uid = num(r.uid), auid = num(r.auid);
  return { event_id: r.event_id, ts: r.ts, ms: msOf(r.ts), pid: num(r.pid), ppid: num(r.ppid), name: r.name || '', exe: r.exe || '', cmdline: r.cmdline || '', cwd: r.cwd || '', user: r.user || '', uid: uid === UNSET ? null : uid,
    auid: auid === UNSET ? null : auid, login_user: r.login_user || '', severity: num(r.severity), rule_id: r.rule_id || '', source: r.source || '', tty: r.tty || '', session: r.session || '' };
}

/** group start rows of ONE host into processes: a re-exec of the same pid under the same parent within EXEC_CHAIN_MS is the same process (its images are kept, oldest first) */
function instances(startRows) {
  const seenIds = new Set();
  const rows = startRows.filter((r) => !seenIds.has(r.event_id) && seenIds.add(r.event_id)).map(rowView).filter((r) => r.pid > 0 && Number.isFinite(r.ms)).sort((a, b) => a.ms - b.ms || (a.event_id < b.event_id ? -1 : 1));
  const open = new Map(); const out = [];
  for (const r of rows) {
    const prev = open.get(r.pid);
    if (prev && prev.ppid === r.ppid && r.ms - prev.last_ms <= EXEC_CHAIN_MS && r.event_id !== prev.images[prev.images.length - 1].event_id) { prev.images.push(r); prev.last_ms = r.ms; Object.assign(prev, { name: r.name, exe: r.exe, cmdline: r.cmdline, cwd: r.cwd || prev.cwd, severity: Math.max(prev.severity, r.severity), rule_id: r.rule_id || prev.rule_id }); continue; }
    const n = { id: r.event_id, pid: r.pid, ppid: r.ppid, ts: r.ts, ms: r.ms, last_ms: r.ms, name: r.name, exe: r.exe, cmdline: r.cmdline, cwd: r.cwd, user: r.user, uid: r.uid, auid: r.auid, login_user: r.login_user,
      severity: r.severity, rule_id: r.rule_id, source: r.source, tty: r.tty, session: r.session, images: [r], end_ts: null, exit_code: null };
    open.set(r.pid, n); out.push(n);
  }
  return out;
}

/** index a list of instances by pid (each list ascending by start) */
const byPid = (list) => { const m = new Map(); for (const n of list) { if (!m.has(n.pid)) m.set(n.pid, []); m.get(n.pid).push(n); } return m; };

/** the end rows (action = end) of the same host: pid -> ascending list of ms */
function endsByPid(endRows) {
  const m = new Map();
  for (const r of endRows || []) { const v = rowView(r); if (!Number.isFinite(v.ms)) continue; if (!m.has(v.pid)) m.set(v.pid, []); m.get(v.pid).push({ ms: v.ms, ts: v.ts, exit_code: num(r.exit_code) }); }
  for (const l of m.values()) l.sort((a, b) => a.ms - b.ms);
  return m;
}

/** the next start of the same pid after this process, or Infinity: where this process's pid stops belonging to it */
const nextStart = (n, pidIndex) => { const l = pidIndex.get(n.pid) || []; const later = l.find((x) => x.ms > n.last_ms && x !== n); return later ? later.ms : Infinity; };

/** record the exit of every process that has one (the first end of its pid after it started and before the pid's next start) */
function markEnds(list, ends) {
  const idx = byPid(list);
  for (const n of list) {
    const stop = nextStart(n, idx); const e = (ends.get(n.pid) || []).find((x) => x.ms >= n.ms && x.ms < stop);
    if (e) { n.end_ts = e.ts; n.exit_code = e.exit_code >= 0 ? e.exit_code : null; n.end_ms = e.ms; }
  }
}

/** who is the parent of this process? -> { parent, confidence, gap_s, candidates }. pidIndex: pid -> instances; ends: pid -> end times */
function resolveParent(child, pidIndex, ends) {
  const none = (confidence, extra) => ({ parent: null, confidence, gap_s: null, candidates: 0, ...(extra || {}) });
  if (!child.ppid) return none('unseen', { note: 'a process with parent pid 0 (kernel)' });
  const earlier = (pidIndex.get(child.ppid) || []).filter((p) => p !== child && p.ms <= child.ms);
  if (!earlier.length) return none('unseen');
  const parent = earlier[earlier.length - 1];
  const gone = (ends.get(child.ppid) || []).find((e) => e.ms >= parent.ms && e.ms < child.ms);
  if (gone) return { parent: null, confidence: 'conflict', gap_s: Math.round((child.ms - parent.ms) / 1000), candidates: earlier.length, exited_before: gone.ts, would_be: parent };
  return { parent, confidence: earlier.length > 1 ? 'ambiguous' : 'matched', gap_s: Math.round((child.ms - parent.ms) / 1000), candidates: earlier.length };
}

const CONFIDENCE_TEXT = {
  matched: 'Matched by pid and time. No process GUID exists, so this is an inference.',
  ambiguous: 'Several processes with this pid started earlier (the pid was reused); the newest one before the child was used. May be wrong.',
  conflict: 'The parent process was recorded as ended before this one started: the pid was reused. No link is drawn.',
  unseen: 'The parent was not seen: it started before the data read, never called exec, or is not collected. No link is drawn.',
};

/** the ancestors of a process, nearest first. pool: { list: instances, ends }. Stops at the first unseen / conflict parent, at a loop, or at MAX_UP */
function ancestors(node, pool) {
  const idx = byPid(pool.list); const chain = []; const seen = new Set([node.id]); let cur = node; let stop = { confidence: 'unseen', note: '' };
  for (let i = 0; i < MAX_UP; i++) {
    const r = resolveParent(cur, idx, pool.ends);
    if (!r.parent) { stop = { confidence: r.confidence, ppid: cur.ppid, exited_before: r.exited_before || null, note: r.note || '' }; break; }
    if (seen.has(r.parent.id)) { stop = { confidence: 'conflict', ppid: cur.ppid, note: 'a loop in the data' }; break; }
    seen.add(r.parent.id); chain.push({ node: r.parent, link: { confidence: r.confidence, gap_s: r.gap_s, candidates: r.candidates } }); cur = r.parent;
    if (i === MAX_UP - 1) stop = { confidence: 'truncated', ppid: cur.ppid, note: `more than ${MAX_UP} levels above` };
  }
  return { chain, stop };
}

/** descendants of a process as a tree. A child belongs to the process resolveParent picks, so a recycled pid does not collect the wrong children. { tree, truncated, count } */
function descendants(node, pool, opts = {}) {
  const maxDepth = opts.maxDepth || MAX_DEPTH, maxNodes = opts.maxNodes || MAX_NODES; const idx = byPid(pool.list);
  const kids = new Map();
  for (const n of pool.list) { if (n === node) continue; const r = resolveParent(n, idx, pool.ends); if (r.parent) { if (!kids.has(r.parent.id)) kids.set(r.parent.id, []); kids.get(r.parent.id).push({ n, link: { confidence: r.confidence, gap_s: r.gap_s, candidates: r.candidates } }); } }
  let count = 0, truncated = false; const seen = new Set([node.id]);
  const grow = (p, depth) => {
    const list = (kids.get(p.id) || []).sort((a, b) => a.n.ms - b.n.ms); const out = [];
    for (const k of list) {
      if (seen.has(k.n.id)) continue;
      if (depth >= maxDepth || count >= maxNodes) { truncated = true; continue; }
      seen.add(k.n.id); count++; out.push({ node: k.n, link: k.link, children: grow(k.n, depth + 1) });
    }
    return out;
  };
  return { tree: grow(node, 0), truncated, count };
}

/** connections (network_events rows) -> per process: the ones whose pid matches and that happened while this process owned the pid (from its start to the pid's next start) */
function attachConnections(list, connRows) {
  const idx = byPid(list); const per = new Map();
  for (const c of connRows || []) {
    const ms = msOf(c.ts), pid = num(c.pid); const l = idx.get(pid); if (!l || !Number.isFinite(ms)) continue;
    let owner = null; for (const n of l) { if (n.ms <= ms) owner = n; else break; }
    if (!owner) continue;
    if (!per.has(owner.id)) per.set(owner.id, { total: 0, rows: [] });
    const e = per.get(owner.id); e.total++;
    if (e.rows.length < CONN_PER_NODE) e.rows.push({ ts: c.ts, direction: c.direction || '', proto: c.proto || '', dst_ip: c.dst_ip || '', dst_port: num(c.dst_port), src_ip: c.src_ip || '', src_port: num(c.src_port) });
  }
  return per;
}

/** one node as the API returns it */
function nodeView(n, extra = {}) {
  return { id: n.id, pid: n.pid, ppid: n.ppid, ts: n.ts, name: n.name, exe: n.exe, cmdline: n.cmdline, cwd: n.cwd, user: n.user, uid: n.uid, auid: n.auid, login_user: n.login_user, severity: n.severity, rule_id: n.rule_id,
    source: n.source, tty: n.tty, session: n.session, end_ts: n.end_ts, exit_code: n.exit_code, images: n.images.length > 1 ? n.images.map((i) => ({ ts: i.ts, name: i.name, exe: i.exe, cmdline: i.cmdline })) : [], ...extra };
}

module.exports = { rowView, instances, byPid, endsByPid, markEnds, resolveParent, ancestors, descendants, attachConnections, nodeView, msOf, CONFIDENCE_TEXT, EXEC_CHAIN_MS, MAX_UP, MAX_DEPTH, MAX_NODES, CONN_PER_NODE };
