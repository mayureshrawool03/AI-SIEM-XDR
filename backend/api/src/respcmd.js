'use strict';
// Dispatching a response command to a host (docs/response-channel-design.md, Phase 3e-2). The API never signs and never reaches a host: it asks the SIGNER to sign one approved action, records the
// signed command (ClickHouse, no TTL), hands it to ingest's queue, and later reads back what the responder reported. Every decision that matters is the signer's (it re-reads the approval).
//
//   dispatch(req, id, body)   POST /response/actions/:id/dispatch   permission dispatch_response (super_admin only until granted), kill switch RESPONSE_DISPATCH_ENABLED (default off)
//   command(req, id)          GET  /response/actions/:id/command    what became of it (refreshes from ingest first)
//   results(req, id)          GET  /response/actions/:id/results    the triage the host's responder sent back (permission investigate; each view audited)
//   channel()                 GET  /response/channel                is dispatch on, is the signer up, how many responders
//   responders()              GET  /response/responders
//   enrollToken(req, body)    POST /response/responders/token       a single-use token for the ONE host a responder will serve
//
// States of a command (siem.response_commands): signed -> queued -> delivered -> completed | failed | rejected | no_result, or expired / push_failed (it never reached the queue).
// States an ACTION shows (siem.response_actions.status): approved -> dispatched -> completed | failed. A failed or expired command ends the action: it must be requested again.
const OPEN_CMD = ['signed', 'queued', 'delivered', 'push_failed'];
const FAIL_STATES = ['failed', 'rejected', 'expired', 'no_result'];
const SKEW_S = 60;
const SIGNER_REFUSAL_STATUS = [400, 403, 404, 409, 429, 503];
const ONLINE_S = 300;
const SECTION_ORDER = ['processes', 'sockets', 'logins', 'scheduled', 'accounts', 'ssh_keys', 'tmp'];
const RESULT_ROW_CAP = 2000;                                  // stored chunks read for one command (a section is at most a few dozen chunks; this is a bound, not a target)

/** the stored chunks of one command -> sections with their rows in order. A section is "complete" only when every chunk it announced arrived: a missing one is said, never hidden. */
function assembleResults(stored) {
  const by = new Map(); let unreadable = 0;
  for (const r of stored) {
    let d; try { d = JSON.parse(r.data); } catch (e) { unreadable++; continue; }
    if (!d || typeof d !== 'object' || !SECTION_ORDER.includes(d.section) || !Array.isArray(d.rows) || !Number.isInteger(d.chunk) || !Number.isInteger(d.chunks)) { unreadable++; continue; }
    if (!by.has(d.section)) by.set(d.section, { section: d.section, announced: 0, parts: new Map(), truncated: false, dropped_rows: 0, note: '', total_rows: 0 });
    const s = by.get(d.section); s.announced = Math.max(s.announced, d.chunks); s.parts.set(d.chunk, d.rows);
    if (d.truncated || d.dropped_rows) s.truncated = true; s.dropped_rows += Number(d.dropped_rows) || 0; if (d.note && !s.note) s.note = String(d.note).slice(0, 300); if (Number.isFinite(d.total_rows)) s.total_rows = Math.max(s.total_rows, d.total_rows);
  }
  const sections = SECTION_ORDER.filter((n) => by.has(n)).map((n) => {
    const s = by.get(n); const have = [...s.parts.keys()].sort((a, b) => a - b); const rows = have.flatMap((k) => s.parts.get(k));
    return { section: n, chunks: s.announced, received: have.length, complete: have.length === s.announced, rows, row_count: rows.length, total_rows: s.total_rows, truncated: s.truncated, dropped_rows: s.dropped_rows, note: s.note };
  });
  return { sections, unreadable };
}

const trunc = (v, n) => String(v === undefined || v === null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);

function realDeps() {
  const ch = require('./ch'); const audit = require('./audit');
  const SIGNER = () => (process.env.SIGNER_URL || 'http://signer:8095').replace(/\/$/, '');
  const INGEST = () => (process.env.INGEST_ADMIN_URL || 'http://ingest:8483').replace(/\/$/, '');
  const call = async (url, headers, method, body, ms) => {
    const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(ms) });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  };
  return {
    ch, audit, now: () => Date.now(),
    enabled: () => /^(1|true|yes)$/i.test(process.env.RESPONSE_DISPATCH_ENABLED || ''),
    signer: (method, path, body) => call(SIGNER() + path, { 'X-Service-Token': process.env.SIGNER_TOKEN || '' }, method, body, 10000),
    ingest: (method, path, body) => call(INGEST() + path, { 'X-Admin-Token': process.env.INGEST_ADMIN_TOKEN || '' }, method, body, 10000),
  };
}

function create(deps, putAction) {
  const { ch, audit } = deps;
  const iso = (sec) => ch.ts(new Date(sec * 1000));
  const getAction = async (id) => (await ch.query('SELECT * FROM siem.response_actions FINAL WHERE action_id = {id:String}', { id }))[0];
  const cmdRows = (where, params) => ch.query(`SELECT cmd_id, action_id, asset_id, agent_id, state, reason, detail, toUnixTimestamp(issued_ts) AS issued, toUnixTimestamp(not_after_ts) AS not_after, requested_by, approved_by, dispatched_by, key_id, wire FROM siem.response_commands FINAL WHERE ${where} ORDER BY updated_ts DESC LIMIT 200`, params);
  const putCmd = (r) => ch.insert('response_commands', [{ ...r, updated_ts: ch.ts(new Date(deps.now())) }]);
  const view = (r) => ({ cmd_id: r.cmd_id, action_id: r.action_id, asset_id: r.asset_id, agent_id: r.agent_id, state: r.state, reason: r.reason || '', detail: r.detail || '', issued: Number(r.issued), not_after: Number(r.not_after),
    requested_by: r.requested_by, approved_by: r.approved_by, dispatched_by: r.dispatched_by, key_id: r.key_id });
  const fail = (status, error, code) => ({ __status: status, error, code });

  async function setAction(action, status, who, note) {
    if (!action || action.status === status) return;
    await putAction({ ...action, status, completed_by: status === 'completed' || status === 'failed' ? who : action.completed_by, outcome_note: note ? trunc(note, 1000) : action.outcome_note });
  }

  /** the console-visible outcome of a command that ended: -> [action status, note] */
  const outcome = (c) => {
    if (c.state === 'completed') return ['completed', 'Triage collected by the responder on ' + (c.asset_id) + (c.detail ? ': ' + c.detail : '') + '. Results are under the host\'s events.'];
    if (c.state === 'rejected') return ['failed', 'The host\'s responder refused the command (' + (c.reason || 'no reason given') + ')' + (c.detail ? ': ' + c.detail : '') + '. Nothing was run. Request the action again if it is still needed.'];
    if (c.state === 'failed') return ['failed', 'The responder started the command and it failed' + (c.detail ? ': ' + c.detail : '') + '. Request the action again if it is still needed.'];
    if (c.state === 'expired') return ['failed', 'The command expired before the host fetched it (the responder may be offline). Nothing was run. Request the action again if it is still needed.'];
    if (c.state === 'no_result') return ['failed', 'The command was handed to the host but no result came back. Check the responder on that host, then request the action again.'];
    return null;
  };

  /** read back what ingest knows about open commands and bring the records up to date. Safe to run often and from several API replicas (the writes repeat the same state). */
  async function reconcile(onlyAction) {
    const rows = await cmdRows(`state IN ('signed', 'queued', 'delivered', 'push_failed')${onlyAction ? ' AND action_id = {a:String}' : ''}`, onlyAction ? { a: onlyAction } : {});
    const now = Math.floor(deps.now() / 1000); let changed = 0;
    for (const r of rows.slice(0, 50)) {
      let state = r.state; let reason = r.reason; let detail = r.detail;
      if (state === 'signed' || state === 'push_failed') { if (now > Number(r.not_after) + SKEW_S) { state = 'expired'; detail = detail || 'never reached the queue'; } }
      else {
        let got;
        try { got = await deps.ingest('GET', '/v1/admin/commands?cmd_id=' + encodeURIComponent(r.cmd_id)); } catch (e) { continue; }          // ingest unreachable: keep what we know
        if (got.status !== 200) continue;
        const c = got.body && got.body.command;
        if (c) { state = c.state; reason = c.reason || ''; detail = c.detail || ''; }
        else if (now > Number(r.not_after) + SKEW_S) { state = 'no_result'; detail = 'the queue no longer knows this command'; }
      }
      if (state === r.state && reason === r.reason && detail === r.detail) continue;
      changed++;
      await putCmd({ ...r, issued_ts: iso(Number(r.issued)), not_after_ts: iso(Number(r.not_after)), issued: undefined, not_after: undefined, state, reason: reason || '', detail: detail || '' });
      const out = outcome({ state, reason, detail, asset_id: r.asset_id });
      const action = await getAction(r.action_id);
      if (out && action && ['dispatched', 'approved'].includes(action.status)) await setAction(action, out[0], 'responder', out[1]);
      else if (state === 'queued' || state === 'delivered') { if (action && action.status === 'approved') await setAction(action, 'dispatched'); }
    }
    return changed;
  }

  async function dispatch(req, id, body) {
    const b = body || {};
    if (!deps.enabled()) return fail(503, 'Response dispatch is switched off (RESPONSE_DISPATCH_ENABLED). Nothing was sent.', 'dispatch_disabled');
    const action = await getAction(id);
    if (!action) return fail(404, 'not found', 'not_found');
    if (action.action !== 'collect_triage') return fail(409, 'Only host triage can be sent to a host in this release. Do other actions by hand and record the outcome.', 'action_not_supported');
    if (b.confirm !== action.target) return fail(400, 'confirmation does not match the target host', 'bad_confirm');
    let sections = b.sections;
    if (sections !== undefined && (!Array.isArray(sections) || sections.length < 1 || sections.length > 16 || sections.some((s) => typeof s !== 'string'))) return fail(400, 'sections must be a list of names', 'bad_request');
    const existing = (await cmdRows('action_id = {a:String}', { a: id }))[0];
    let wire; let row = null;
    if (existing) {
      const live = ['signed', 'push_failed'].includes(existing.state) && Math.floor(deps.now() / 1000) <= Number(existing.not_after);
      if (!live) return fail(409, 'This action was already dispatched (' + existing.state + '). An action is sent once: request it again if needed.', 'already_dispatched');
      try { wire = JSON.parse(existing.wire); } catch (e) { return fail(500, 'the stored command cannot be read', 'record_unreadable'); }
      row = existing;                                                                      // retry handing the SAME signed command to the queue: nothing new is signed
    } else {
      if (action.status !== 'approved') return fail(409, 'Only an approved action can be dispatched (this one is ' + action.status + ').', 'not_approved');
      let r;
      try { r = await deps.signer('POST', '/v1/sign', { action_id: id, dispatcher: req.user.name, ...(sections ? { params: { sections } } : {}) }); }
      catch (e) { audit.log(req, 'response.dispatch', id, 'signer unreachable', 'error'); return fail(503, 'The signer could not be reached. Nothing was sent.', 'signer_unreachable'); }
      if (r.status !== 200 || !r.body || !r.body.envelope) {
        const code = trunc(r.body && r.body.code, 40) || 'signer_error';
        audit.log(req, 'response.dispatch', id, `refused by the signer: ${code}`, 'denied');
        return fail(SIGNER_REFUSAL_STATUS.includes(r.status) ? r.status : 502, trunc((r.body && r.body.error) || 'the signer refused', 300), code);
      }
      wire = r.body; const e = wire.envelope;
      row = { cmd_id: e.cmd_id, action_id: id, asset_id: e.asset_id, agent_id: e.agent_id, state: 'signed', reason: '', detail: '', issued: e.issued_at, not_after: e.not_after, requested_by: e.requested_by, approved_by: e.approved_by,
        dispatched_by: e.dispatched_by, key_id: e.key_id, wire: JSON.stringify(wire) };
      try { await putCmd({ ...row, issued_ts: iso(e.issued_at), not_after_ts: iso(e.not_after), issued: undefined, not_after: undefined }); }
      catch (err) {
        console.error('response command signed but not recorded:', e.cmd_id, String(err.message).slice(0, 120));
        audit.log(req, 'response.dispatch', id, `signed ${e.cmd_id} but the record could not be written`, 'error');
        return fail(500, 'The command was signed but could not be recorded, so it was not sent. It cannot be signed again: cancel this action and request it again.', 'record_failed');
      }
    }
    let pushed;
    try { pushed = await deps.ingest('POST', '/v1/admin/commands', { command: wire }); } catch (e) { pushed = { status: 0, body: {} }; }
    const e = wire.envelope;
    if (pushed.status !== 200) {
      const d = pushed.body && pushed.body.detail; const why = trunc(d && typeof d === 'object' ? d.error || d.code : d, 200) || 'ingest could not be reached';
      await putCmd({ ...row, issued_ts: iso(e.issued_at), not_after_ts: iso(e.not_after), issued: undefined, not_after: undefined, state: 'push_failed', detail: why });
      audit.log(req, 'response.dispatch', id, `signed ${e.cmd_id} but not queued: ${why}`, 'error');
      return fail(502, `The command was signed but could not be queued (${why}). Try again within ${Math.max(0, e.not_after - Math.floor(deps.now() / 1000))} seconds; after that it expires and the action must be requested again.`, 'queue_failed');
    }
    await putCmd({ ...row, issued_ts: iso(e.issued_at), not_after_ts: iso(e.not_after), issued: undefined, not_after: undefined, state: 'queued', detail: '' });
    await setAction(action, 'dispatched');
    audit.log(req, 'response.dispatch', id, `${e.action} on ${e.asset_id} (command ${e.cmd_id}, approved by ${e.approved_by}, expires ${iso(e.not_after)})`);
    return { ok: true, command: { cmd_id: e.cmd_id, state: 'queued', not_after: e.not_after, asset_id: e.asset_id, params: e.params }, note: 'Handed to the queue. The host\'s responder picks it up on its next poll; the command expires if it does not.' };
  }

  async function command(req, id) {
    const action = await getAction(id);
    if (!action) return fail(404, 'not found', 'not_found');
    try { await reconcile(id); } catch (e) { console.error('response reconcile failed:', String(e.message).slice(0, 120)); }
    const r = (await cmdRows('action_id = {a:String}', { a: id }))[0];
    return { command: r ? view(r) : null, action_status: (await getAction(id)).status };
  }

  /** what the host's responder sent back for this action's command: read-only, sensitive (accounts, processes, key fingerprints), so it needs `investigate` and every view is audited */
  async function results(req, id) {
    const action = await getAction(id);
    if (!action) return fail(404, 'not found', 'not_found');
    if (action.action !== 'collect_triage') return fail(409, 'only host triage has results', 'action_not_supported');
    const c = (await cmdRows('action_id = {a:String}', { a: id }))[0];
    if (!c) return { command: null, results: null, note: 'This action was never dispatched, so there are no results.' };
    const from = new Date((Number(c.issued) - 3600) * 1000); const to = new Date(deps.now() + 86400 * 1000);
    const stored = await ch.query("SELECT event_id, data FROM siem.events WHERE family = 'response.result' AND asset_id = {a:String} AND siem.events.ts >= {from:DateTime64(3)} AND siem.events.ts <= {to:DateTime64(3)} AND JSONExtractString(data, 'cmd_id') = {c:String} ORDER BY siem.events.ts LIMIT 1 BY event_id LIMIT " + (RESULT_ROW_CAP + 1),
      { a: c.asset_id, c: c.cmd_id, from: ch.ts(from), to: ch.ts(to) });
    const capped = stored.length > RESULT_ROW_CAP; const asm = assembleResults(stored.slice(0, RESULT_ROW_CAP));
    audit.log(req, 'response.results.view', id, `${asm.sections.length} section(s) of command ${c.cmd_id} on ${c.asset_id}`);
    return { command: view(c), results: asm.sections, unreadable: asm.unreadable, partial: capped,
      notes: [...(asm.sections.some((s) => !s.complete) ? ['Some parts of the results have not arrived (yet); the sections marked incomplete are shown as far as they came.'] : []), ...(capped ? ['More stored parts exist than are read here.'] : []), ...(asm.unreadable ? [`${asm.unreadable} stored part(s) could not be read and were skipped.`] : [])] };
  }

  /** the Response Actions list: bring the (few) actions that are with a host up to date first, so the page never shows "sent to the host" for something that has already finished.
   *  Bounded (10 actions per request) and never fails the list: if ingest is down the rows are returned as they are. -> the rows, refreshed */
  async function refresh(list) {
    const open = (list || []).filter((r) => r.status === 'dispatched').slice(0, 10); let changed = 0;
    for (const r of open) { try { changed += await reconcile(r.action_id); } catch (e) { /* keep what is stored */ } }
    if (!changed) return list;
    const fresh = new Map();
    for (const r of open) { try { const a = await getAction(r.action_id); if (a) fresh.set(r.action_id, a); } catch (e) { /* keep */ } }
    return list.map((r) => fresh.get(r.action_id) || r);
  }

  async function channel() {
    let signer = { configured: !!process.env.SIGNER_TOKEN, reachable: false }; let responders = null;
    try { const r = await deps.signer('GET', '/healthz'); signer.reachable = r.status === 200; signer.dispatch_enabled = !!(r.body && r.body.dispatch_enabled); } catch (e) { /* stays unreachable */ }
    try { const r = await deps.ingest('GET', '/v1/admin/responders'); if (r.status === 200) responders = (r.body.responders || []).filter((x) => !x.revoked).length; } catch (e) { /* unknown */ }
    return { dispatch_enabled: deps.enabled(), signer, responders };
  }

  async function responders() {
    const r = await deps.ingest('GET', '/v1/admin/responders');
    if (r.status !== 200) return fail(502, 'the queue service could not be asked', 'ingest_unavailable');
    const now = Math.floor(deps.now() / 1000);
    return { responders: (r.body.responders || []).map((x) => ({ agent_id: x.agent_id, asset_id: x.asset_id, hostname: x.hostname, created: x.created, last_seen: x.last_seen, version: x.version, revoked: !!x.revoked, online: !x.revoked && !!x.last_seen && now - x.last_seen < ONLINE_S })) };
  }

  async function enrollToken(req, body) {
    const b = body || {}; const asset = trunc(b.asset_id, 128);
    if (!asset || b.confirm !== asset) return fail(400, 'type the host\'s asset id to confirm', 'bad_confirm');
    const a = (await ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind FROM siem.assets WHERE asset_id = {id:String} GROUP BY asset_id', { id: asset }))[0];
    if (!a) return fail(404, 'asset not found', 'not_found');
    if (a.kind !== 'host') return fail(400, 'a responder can only serve a host', 'not_a_host');
    let hours = 4; if (b.ttl_hours !== undefined) { hours = Number(b.ttl_hours); if (!Number.isInteger(hours) || hours < 1 || hours > 24) return fail(400, 'ttl_hours must be 1..24', 'bad_request'); }
    const r = await deps.ingest('POST', '/v1/admin/tokens', { kind: 'responder', scope: asset, ttl_hours: hours, max_uses: 1, label: trunc(`responder for ${a.hostname} by ${req.user.name}`, 80) });
    if (r.status !== 200) return fail(502, 'the token could not be created', 'ingest_unavailable');
    audit.log(req, 'response.responder_token', asset, `single-use responder token for ${a.hostname}, ${hours} h`);
    return { token: r.body.token, asset_id: asset, hostname: a.hostname, expires: r.body.expires, note: 'Shown once. It enrols ONE responder for this host, once. Install the responder only on hosts you have chosen.' };
  }

  return { dispatch, command, results, refresh, channel, responders, enrollToken, reconcile, view };
}

/** the periodic read-back, only when dispatch is on. Errors are logged, never thrown. */
function startReconciler(service, deps, ms = 30000) {
  const t = setInterval(() => { if (deps.enabled()) service.reconcile().catch((e) => console.error('response reconcile failed:', String(e.message).slice(0, 120))); }, ms);
  if (t.unref) t.unref();
  return t;
}

module.exports = { create, realDeps, startReconciler, assembleResults, SECTION_ORDER, OPEN_CMD, FAIL_STATES };
