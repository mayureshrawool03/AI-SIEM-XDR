'use strict';
// Alert tracker rules (docs/alert-tracker.md): lifecycle, who may do what, closure rules, the hash chain and the Jira mapping of states.
// Pure functions only (no database, no network) so every rule is unit-tested (test/tracker.test.cjs). The routes call these and then write.
const crypto = require('crypto');

const OPEN_STATES = ['tracked', 'acknowledged', 'reviewed', 'action_taken', 'reopened'];
const STATES = [...OPEN_STATES, 'closed'];
const CLOSE_REASONS = ['remediated', 'false_positive', 'benign', 'duplicate', 'accepted_risk', 'no_action_needed'];
const NO_REVIEW_NEEDED = ['duplicate', 'false_positive'];        // these may be closed without a recorded review: they say "there was nothing to handle"
const NOTE_MIN = 15;
const SEP = '\x1f';

// action -> what it needs. `perm` is checked against the caller's role; `note` is the minimum note length.
const ACTIONS = {
  acknowledge: { perm: 'alert_track', note: 0 },
  review: { perm: 'alert_track', note: NOTE_MIN },          // a review is a statement by a person about what they looked at and concluded
  action: { perm: 'alert_track', note: NOTE_MIN },          // an action taken: what was done
  note: { perm: 'alert_track', note: 5 },
  assign: { perm: 'alert_track', note: 0 },                 // self-assignment; assigning anyone else needs alert_assign (checked in check())
  set_due: { perm: 'alert_assign', note: 0 },
  request_close: { perm: 'alert_close', note: NOTE_MIN },
  close: { perm: 'alert_close', note: NOTE_MIN },
  approve_close: { perm: 'alert_close_approve', note: 5 },
  reject_close: { perm: 'alert_close_approve', note: NOTE_MIN },
  reopen: { perm: 'alert_assign', note: NOTE_MIN },
  jira_dispatch: { perm: 'alert_dispatch', note: 0 },
};
// the event written for an action (approve_close is recorded as a `close` that names both people)
const EVENT_OF = { approve_close: 'close' };

// tracker state -> Jira operation queued after the event (the Jira status NAME comes from JIRA_STATUS_MAP in the ai service; this file never names a Jira status)
const JIRA_STATE_OF = { acknowledge: 'acknowledged', review: 'reviewed', action: 'action_taken', close: 'closed', reopen: 'reopened' };
// what the legacy per-alert status (siem.alert_status, read by other pages) shows for each tracker event
function mirrorStatus(action, reason) {
  if (['acknowledge', 'review', 'action', 'reopen'].includes(action)) return 'investigating';
  if (action === 'close') return ['false_positive', 'benign', 'duplicate'].includes(reason) ? 'false_positive' : 'resolved';
  return '';
}

const nz = (ts) => (ts && !String(ts).startsWith('1970-') ? ts : null);
const parseJ = (v) => { try { return v ? JSON.parse(v) : {}; } catch { return {}; } };

/** Current state of an alert from its events (ordered by seq). Mirrors the SQL in routes/tracker.js (STATE_SQL); a test pins the two together. */
function derive(events) {
  const ev = events.slice().sort((a, b) => a.seq - b.seq);
  const s = { state: 'tracked', assignee: '', due_ts: '', pending_close: null, closure: null, first: { tracked: null, acknowledge: null, review: null, action: null, close: null }, cycle: { acknowledge: null, review: null, action: null }, reopened: false, last_seq: 0, last_ts: null };
  let lastClose = '';
  let lastReq = null;
  for (const e of ev) {
    s.last_seq = e.seq; s.last_ts = e.ts;
    const d = typeof e.data === 'string' ? parseJ(e.data) : (e.data || {});
    if (e.action === 'tracked') s.first.tracked = e.ts;
    if (['acknowledge', 'review', 'action'].includes(e.action)) { s.cycle[e.action] = e; if (!s.first[e.action]) s.first[e.action] = e.ts; }
    if (e.action === 'assign') s.assignee = d.assignee || '';
    if (e.action === 'set_due') s.due_ts = d.due_ts || '';
    if (['request_close', 'reject_close', 'close', 'reopen'].includes(e.action)) lastReq = e.action === 'request_close' ? { by: e.actor, ts: e.ts, seq: e.seq, reason: e.reason, note: e.note } : null;
    if (e.action === 'close') { lastClose = 'close'; s.closure = { by: e.actor, ts: e.ts, reason: e.reason, note: e.note, requested_by: d.requested_by || '', approved_by: d.approved_by || '', seq: e.seq }; if (!s.first.close) s.first.close = e.ts; }
    if (e.action === 'reopen') { lastClose = 'reopen'; s.reopened = true; s.cycle = { acknowledge: null, review: null, action: null }; s.closure = null; }
  }
  s.pending_close = lastReq;
  s.state = lastClose === 'close' ? 'closed' : s.cycle.action ? 'action_taken' : s.cycle.review ? 'reviewed' : s.cycle.acknowledge ? 'acknowledged' : s.reopened ? 'reopened' : 'tracked';
  return s;
}

const isCritical = (severity) => severity === 'critical';

/** Validate an action against the alert's current state, the caller and the input. Returns '' when allowed, else { status, error }. */
function check(action, { role, user, severity, derived, input, can, assignable }) {
  const def = ACTIONS[action];
  if (!def) return { status: 400, error: 'action must be one of ' + Object.keys(ACTIONS).join(', ') };
  const st = derived.state; const b = input || {};
  const note = String(b.note || '').trim();
  const need = (perm) => (can(role, perm) ? null : { status: 403, error: `requires permission '${perm}'` });
  if (action === 'assign') {
    const who = String((b.data || {}).assignee === undefined ? '' : (b.data || {}).assignee).trim();
    const own = who === user || (who === '' && derived.assignee === user);
    const e = need(own ? 'alert_track' : 'alert_assign'); if (e) return e;
    if (who && !assignable.has(who)) return { status: 400, error: 'assignee must be an enabled console account with the analyst role or higher (or empty to unassign)' };
  } else { const e = need(def.perm); if (e) return e; }
  if (note.length < def.note) return { status: 400, error: `a note of at least ${def.note} characters is required for this action` };
  if (st === 'closed' && !['note', 'reopen', 'jira_dispatch'].includes(action)) return { status: 409, error: 'this alert is closed; reopen it first' };
  if (action === 'reopen' && st !== 'closed') return { status: 409, error: 'only a closed alert can be reopened' };
  if (action === 'acknowledge' && st !== 'tracked' && st !== 'reopened') return { status: 409, error: 'this alert is already ' + st };
  if (action === 'set_due') {
    const raw = String((b.data || {}).due_ts === undefined ? '' : (b.data || {}).due_ts).trim();
    if (raw) {
      const ms = Date.parse(raw);
      if (!Number.isFinite(ms)) return { status: 400, error: 'due_ts must be a date and time (ISO 8601), or empty to clear it' };
      if (ms < Date.now() - 86400000) return { status: 400, error: 'the due date cannot be more than a day in the past' };
      if (ms > Date.now() + 366 * 86400000) return { status: 400, error: 'the due date cannot be more than a year ahead' };
    }
  }
  if (action === 'request_close' || action === 'close') {
    const reason = String(b.reason || '');
    if (!CLOSE_REASONS.includes(reason)) return { status: 400, error: 'reason must be one of ' + CLOSE_REASONS.join(', ') };
    if (action === 'close' && isCritical(severity)) return { status: 409, error: 'a critical alert needs a second approver: request the closure (request_close); another person with approval rights then approves it' };
    if (action === 'request_close' && !isCritical(severity)) return { status: 409, error: 'only a critical alert needs a closure request; close this one directly' };
    if (derived.pending_close) return { status: 409, error: 'a closure request by ' + derived.pending_close.by + ' is already waiting for approval' };
    if (reason === 'remediated' && !derived.cycle.action) return { status: 409, error: "'remediated' needs a recorded action (action_taken) first" };
    if (!NO_REVIEW_NEEDED.includes(reason) && !derived.cycle.review && !derived.cycle.action) return { status: 409, error: `closing as '${reason}' needs a recorded review first` };
    if (reason === 'accepted_risk' && !String((b.data || {}).risk_owner || '').trim()) return { status: 400, error: 'accepted_risk needs data.risk_owner: the person who accepts the risk' };
  }
  if (action === 'approve_close' || action === 'reject_close') {
    if (!derived.pending_close) return { status: 409, error: 'there is no closure request waiting for approval' };
    if (derived.pending_close.by === user) return { status: 403, error: 'you requested this closure; a second person must approve or reject it' };
  }
  return '';
}

/** The event row for an action (without seq, hash, ts: the writer adds them). */
function buildEvent(action, { user, role, derived, input }) {
  const b = input || {}; const note = String(b.note || '').trim().slice(0, 1000); const d = b.data || {};
  const ev = { action: EVENT_OF[action] || action, actor: user, actor_type: 'user', role, from_state: derived.state, to_state: '', reason: '', note, data: {} };
  if (action === 'acknowledge') ev.to_state = 'acknowledged';
  if (action === 'review') { ev.to_state = 'reviewed'; if (d.conclusion) ev.data.conclusion = String(d.conclusion).slice(0, 40); }
  if (action === 'action') ev.to_state = 'action_taken';
  if (action === 'assign') ev.data.assignee = String(d.assignee === undefined ? '' : d.assignee).trim().slice(0, 64);
  if (action === 'set_due') { const raw = String(d.due_ts === undefined ? '' : d.due_ts).trim(); ev.data.due_ts = raw ? new Date(Date.parse(raw)).toISOString() : ''; }
  if (action === 'request_close' || action === 'reject_close') { ev.reason = String(b.reason || (derived.pending_close && derived.pending_close.reason) || ''); ev.to_state = derived.state; }
  if (action === 'close') { ev.reason = String(b.reason || ''); ev.to_state = 'closed'; ev.data = { requested_by: '', approved_by: '' }; if (d.risk_owner) ev.data.risk_owner = String(d.risk_owner).trim().slice(0, 64); }
  if (action === 'approve_close') { const p = derived.pending_close; ev.reason = p.reason; ev.to_state = 'closed'; ev.data = { requested_by: p.by, approved_by: user, request_seq: p.seq, request_note: p.note.slice(0, 200), approval_note: note }; ev.note = p.note; }
  if (action === 'reject_close') ev.data = { requested_by: derived.pending_close.by, request_seq: derived.pending_close.seq };
  if (action === 'reopen') ev.to_state = 'reopened';
  if (action === 'jira_dispatch') ev.data = {};
  return ev;
}

// ------------------------------------------------------------------ tamper-evident history: identical algorithm to chain_hash() in backend/services/ai/alert_tracker.py
function chainHash(key, prevHash, e) {
  const msg = ['v1', e.alert_id, String(Number(e.seq)), e.ts, e.actor, e.actor_type, e.role, e.action, e.from_state, e.to_state, e.reason, e.note, e.data, prevHash].join(SEP);
  if (key) return 'hm:' + crypto.createHmac('sha256', key).update(msg, 'utf8').digest('hex');
  return 'h:' + crypto.createHash('sha256').update(msg, 'utf8').digest('hex');
}

/** Check one alert's history. status: ok | broken | unverifiable (signed with a key this process does not have) | empty. */
function verifyChain(events, key) {
  const ev = events.slice().sort((a, b) => a.seq - b.seq || String(a.ts).localeCompare(String(b.ts)));
  if (!ev.length) return { status: 'empty', checked: 0, problems: [] };
  const problems = []; let prev = ''; let expect = 1; let unverifiable = false;
  for (const e of ev) {
    if (Number(e.seq) !== expect) { problems.push({ seq: Number(e.seq), problem: Number(e.seq) < expect ? 'two events share sequence ' + e.seq + ' (a fork)' : 'sequence jumps from ' + (expect - 1) + ' to ' + e.seq + ' (an event is missing)' }); expect = Number(e.seq) + 1; }
    else expect += 1;
    if (e.prev_hash !== prev) problems.push({ seq: Number(e.seq), problem: 'does not follow the previous event' });
    if (String(e.hash).startsWith('hm:') && !key) { unverifiable = true; }
    else if (chainHash(String(e.hash).startsWith('hm:') ? key : '', e.prev_hash, e) !== e.hash) problems.push({ seq: Number(e.seq), problem: 'content does not match its hash (changed after it was written)' });
    prev = e.hash;
  }
  return { status: problems.length ? 'broken' : unverifiable ? 'unverifiable' : 'ok', checked: ev.length, problems: problems.slice(0, 10), keyed: ev.some((e) => String(e.hash).startsWith('hm:')) };
}

// ------------------------------------------------------------------ SLA (due date when nobody set one): hours from detection by severity, configurable
function slaHours(environ = process.env) {
  const d = { critical: 4, high: 24, medium: 72, low: 168 };
  try {
    const j = JSON.parse(environ.TRACKER_SLA_HOURS || '{}');
    for (const k of Object.keys(d)) { const v = Number(j[k]); if (Number.isFinite(v) && v >= 1 && v <= 24 * 365) d[k] = Math.round(v); }
  } catch { /* defaults */ }
  return d;
}

const isOverdue = (dueIso, state, now = Date.now()) => !!dueIso && OPEN_STATES.includes(state) && Date.parse(dueIso) < now;

/** What this caller may do right now (for the console buttons; the server checks again on every write). */
function allowedActions({ role, user, severity, derived, can, hasJiraLink }) {
  const out = [];
  const probe = (a, input) => { const r = check(a, { role, user, severity, derived, input, can, assignable: new Map([[user, role]]) }); return !r || (r.status === 400 && /note|reason|assignee|risk_owner|due_ts/.test(r.error)); };
  for (const a of ['acknowledge', 'review', 'action', 'note', 'assign', 'set_due', 'request_close', 'close', 'approve_close', 'reject_close', 'reopen']) if (probe(a, { note: 'x'.repeat(NOTE_MIN), reason: 'duplicate', data: { assignee: user } })) out.push(a);
  if (can(role, 'alert_dispatch') && !hasJiraLink) out.push('jira_dispatch');
  return out;
}

module.exports = { OPEN_STATES, STATES, CLOSE_REASONS, NOTE_MIN, ACTIONS, JIRA_STATE_OF, derive, check, buildEvent, mirrorStatus, chainHash, verifyChain, slaHours, isOverdue, allowedActions, nz, parseJ, EVENT_OF };
