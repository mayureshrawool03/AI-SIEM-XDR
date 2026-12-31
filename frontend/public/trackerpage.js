// Alert Tracker page (#/tracker, docs/alert-tracker.md): every tracked alert from creation to closure, who did what and when, and whether Jira is in step.
// The state shown comes ONLY from recorded analyst actions. A Jira issue is shown separately and never means "handled". Text only ever becomes text nodes.
import { h, api, qs, table, pager, drawer, section, empty, errBox, stat, kv, ftime, ago, num, toast, closeDrawer } from './lib.js';

export const STATE = { tracked: ['Tracked', 'b-muted', 'Recorded in the tracker. Nobody has acknowledged or reviewed it yet.'], acknowledged: ['Acknowledged', 'b-medium', 'Someone has taken it on. It has not been reviewed.'],
  reviewed: ['Reviewed', 'b-medium', 'An analyst recorded what they looked at and concluded.'], action_taken: ['Action taken', 'b-high', 'An action was recorded. It is not closed.'], reopened: ['Reopened', 'b-high', 'Closed earlier, then reopened.'],
  closed: ['Closed', 'b-ok', 'Closed with a reason, by a named person.'] };
export const JIRA = { not_sent: ['No Jira issue', 'b-muted'], queued: ['Queued for Jira', 'b-medium'], linked: ['In Jira', 'b-ok'], syncing: ['Updating Jira', 'b-medium'], attention: ['Jira needs attention', 'b-critical'],
  failed: ['Jira failed', 'b-critical'], unsupported: ['Jira cannot do this', 'b-critical'], none: ['Not in Jira', 'b-muted'] };
const VIEWS = [['open', 'Open'], ['unassigned', 'Unassigned'], ['assigned', 'Assigned'], ['overdue', 'Overdue'], ['pending_close', 'Waiting for approval'], ['closed', 'Closed'], ['all', 'All']];
export const REASONS = ['remediated', 'false_positive', 'benign', 'duplicate', 'accepted_risk', 'no_action_needed'];
const ACTION_LABEL = { acknowledge: 'Acknowledge', review: 'Record a review', action: 'Record an action taken', note: 'Add a note', assign: 'Assign to me', set_due: 'Set due date', request_close: 'Request closure (second approver needed)', close: 'Close', approve_close: 'Approve closure', reject_close: 'Reject closure', reopen: 'Reopen', jira_dispatch: 'Send to Jira' };
const NEEDS_NOTE = ['review', 'action', 'note', 'request_close', 'close', 'approve_close', 'reject_close', 'reopen'];

const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const badge = (map, key) => { const [t, c, n] = map[key] || [key || '—', 'b-muted']; return h('span', { class: 'badge ' + c, title: n || null }, t); };
const sev = (s) => h('span', { class: 'badge b-' + (s || 'low') }, s || '—');
const dur = (s) => (s === null || s === undefined ? '—' : s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} days`);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));

export function trackerDrawer(id, ui, done) {
  drawer('Tracked alert', async (b) => {
    let d;
    try { d = await api('/tracker/' + encodeURIComponent(id)); } catch (e) { put(b, errBox(e, () => trackerDrawer(id, ui, done))); return; }
    const t = d.tracker; const L = d.jira.link;
    const refresh = () => { closeDrawer(); trackerDrawer(id, ui, done); done && done(); };
    const note = h('textarea', { rows: 3, 'aria-label': 'Note', placeholder: 'What you looked at, found or did (at least 15 characters for a review, an action or a closure)' });
    const reason = h('select', { 'aria-label': 'Closure reason' }, REASONS.map((r) => h('option', { value: r }, r.replace('_', ' '))));
    const owner = h('input', { type: 'text', 'aria-label': 'Risk owner', placeholder: 'who accepts the risk (accepted_risk only)' });
    const msg = h('div', { class: 'small', role: 'status' });
    const send = async (action) => {
      msg.textContent = 'Saving…';
      try {
        const body = { action, note: note.value };
        if (['close', 'request_close'].includes(action)) { body.reason = reason.value; if (owner.value) body.data = { risk_owner: owner.value }; }
        if (action === 'assign') body.data = { assignee: ui.me() };
        const r = await api('/tracker/' + encodeURIComponent(id) + '/actions', { method: 'POST', body });
        toast(r.jira_warning ? 'Recorded. ' + r.jira_warning : 'Recorded');
        refresh();
      } catch (e) { msg.textContent = e.message; }
    };
    put(b,
      h('div', { class: 'row' }, sev(t.severity), h('b', {}, t.description), badge(STATE, d.state)),
      d.derived.pending_close ? h('div', { class: 'notice', role: 'status' }, `Closure requested by ${d.derived.pending_close.by} (${d.derived.pending_close.reason}). A different person with approval rights must approve or reject it.`) : null,
      d.chain.status !== 'ok' ? h('div', { class: 'notice', role: 'alert' }, d.chain.status === 'broken' ? 'The history of this alert failed its integrity check: ' + (d.chain.problems[0] || {}).problem + '. No change is accepted until an administrator has looked at it.' : d.chain.status === 'unverifiable' ? 'The history is signed with a key this server does not have, so it cannot be checked here.' : '') : null,
      h('div', { class: 'row' }, h('button', { onclick: () => ui.openAlert(id) }, d.source_alert_present ? 'Open the original alert' : 'Original alert (expired: the copy below is kept)'), d.incident ? h('a', { class: 'btn', href: ui.href('incident', { id: d.incident.incident_id }) }, 'Incident: ' + d.incident.title) : null),
      kv({ 'Alert id': h('span', { class: 'mono' }, id), Detected: ftime(t.alert_ts), Source: t.source, Rule: t.rule_id, Asset: `${t.hostname || ''} ${t.asset_id || ''}`.trim(), User: t.user, 'Source address': t.src_ip, 'Process': t.process,
        'ATT&CK': (t.mitre_ids || []).join(', '), 'Evidence (event ids)': (t.event_ids || []).slice(0, 10).join(', '), Assigned: d.derived.assignee || 'nobody',
        Due: `${ftime(d.derived.due_ts)}${d.derived.due_is_default ? ' (default for its severity)' : ''}${d.derived.overdue ? ' — OVERDUE' : ''}`, 'Closed': d.derived.closure ? `${ftime(d.derived.closure.ts)} by ${d.derived.closure.by} as ${d.derived.closure.reason}${d.derived.closure.approved_by ? ` (requested by ${d.derived.closure.requested_by}, approved by ${d.derived.closure.approved_by})` : ''}` : '' }),
      h('h4', {}, 'Jira'),
      h('p', { class: 'small muted' }, d.jira.note),
      L ? kv({ Issue: h('a', { href: L.issue_url, target: '_blank', rel: 'noopener noreferrer' }, L.issue_key), 'Status in Jira': L.jira_status || 'not read yet', 'Jira shows done': L.jira_done ? 'yes — the alert is NOT closed by that' : 'no', Sync: L.sync_state === 'error' ? 'error: ' + L.last_error : 'ok' })
        : h('div', { class: 'muted' }, 'No Jira issue yet.'),
      d.jira.drift ? h('div', { class: 'notice', role: 'status' }, 'Jira shows this issue as done but the alert is still open here. Close the alert here (with a reason) or reopen the issue in Jira.') : null,
      d.jira.outbox.length ? table([{ label: 'Operation', render: (o) => o.kind }, { label: 'State', render: (o) => h('span', { class: 'badge ' + (['dead', 'unsupported'].includes(o.status) ? 'b-critical' : o.status === 'sent' ? 'b-ok' : 'b-muted') }, o.status) }, { label: 'Attempts', cls: 'num', key: 'attempts' }, { label: 'Detail', cls: 'wide', render: (o) => o.last_error || '' }], d.jira.outbox) : null,
      h('h4', {}, 'Actions'),
      d.allowed.length ? h('div', {}, note, h('div', { class: 'row' }, h('label', {}, 'Closure reason ', reason), owner),
        h('div', { class: 'row' }, d.allowed.map((a) => h('button', { class: ['close', 'approve_close'].includes(a) ? 'primary' : '', onclick: () => send(a) }, ACTION_LABEL[a] || a))), msg) : h('div', { class: 'muted' }, 'You cannot change this alert (your role, or its state, does not allow it).'),
      h('h4', {}, `History (${d.events.length} events, hash-chained)`),
      table([{ label: '#', cls: 'num', key: 'seq' }, { label: 'When', cls: 'nw', render: (e) => ftime(e.ts) }, { label: 'Who', render: (e) => `${e.actor}${e.role ? ' (' + e.role + ')' : ''}` }, { label: 'What', cls: 'nw', render: (e) => e.action.replace(/_/g, ' ') + (e.reason ? ': ' + e.reason : '') },
        { label: 'Note', cls: 'wide', render: (e) => e.note || (e.data && e.data.issue_key ? e.data.issue_key : e.data && e.data.to ? `Jira status ${e.data.from || '?'} → ${e.data.to}` : '') }], d.events));
  });
}

function healthCards(box) {
  section(box, () => api('/tracker-health'), (s) => {
    const sy = s.sync; const f = (s.outbox.dead || 0) + (s.outbox.unsupported || 0);
    const tone = !sy ? 'warn' : sy.state === 'ok' ? 'ok' : sy.state === 'disabled' ? 'info' : 'bad';
    return h('div', {}, h('div', { class: 'stats' },
      stat('Jira synchronisation', sy ? sy.state.replace('_', ' ') : 'no report', { tone, sub: sy ? (sy.last_success_ts ? 'last success ' + ago(sy.last_success_ts) : 'no success yet') : 'worker has not reported' }),
      stat('Waiting to send', (s.outbox.pending || 0) + (s.outbox.sending || 0), { tone: 'info', sub: s.oldest_pending_ts ? 'oldest ' + ago(s.oldest_pending_ts) : '' }), stat('Failed or unsupported', f, { tone: f ? 'bad' : 'ok', sub: 'need an operator' }),
      stat('Tracked alerts', num(s.tracked_alerts), { tone: 'info', sub: s.last_tracked_ts ? 'latest ' + ago(s.last_tracked_ts) : '' })),
      sy && sy.detail ? h('div', { class: 'notice', role: tone === 'bad' ? 'alert' : 'status' }, sy.detail) : null, h('p', { class: 'small muted' }, s.note),
      s.failures.length ? card('Operations that did not reach Jira', table([{ label: 'Alert', cls: 'mono', key: 'alert_id' }, { label: 'Operation', key: 'kind' }, { label: 'State', key: 'status' }, { label: 'Attempts', cls: 'num', key: 'attempts' }, { label: 'Why', cls: 'wide', key: 'last_error' }], s.failures)) : null);
  });
}

export function trackerPage(f, ui) {
  const out = h('div', {}); const hb = h('div', {}); const box = h('div', {}); const rep = h('div', {});
  const sel = (name, lab, opts) => h('label', {}, lab, h('select', { 'aria-label': lab, onchange: (e) => ui.setF({ [name]: e.target.value, offset: '' }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[name] || '') === v }, l))));
  out.append(ui.header('Alert Tracker', 'Every tracked alert from creation to closure: who took it, what they did and why it was closed. The state comes only from recorded actions; a Jira issue is a copy for coordination and never means an alert was handled.',
    h('div', { class: 'row' }, h('button', { onclick: () => api('/tracker-verify').then((v) => toast(v.broken.length ? `${v.broken.length} history(ies) failed the integrity check` : `${v.ok} of ${v.checked} histories verified${v.unverifiable ? `, ${v.unverifiable} cannot be checked here` : ''}`)).catch((e) => toast(e.message)) }, 'Verify histories'),
      ui.can('jira_admin') ? h('button', { onclick: () => api('/tracker-outbox/requeue', { method: 'POST', body: {} }).then((r) => { toast(`${r.requeued} operation(s) re-queued`); ui.setF({}); }).catch((e) => toast(e.message)) }, 'Re-queue failed Jira operations') : null)),
    hb, h('div', { class: 'toolbar', role: 'search' }, sel('view', 'Show', VIEWS), sel('severity', 'Severity', [['', 'Any'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']]),
      sel('jira', 'Jira', [['', 'Any'], ['linked', 'Linked'], ['none', 'Not sent'], ['failed', 'Failed'], ['drift', 'Done in Jira, open here']]), sel('assignee', 'Assignee', [['', 'Anyone'], ['me', 'Me'], ['none', 'Nobody']]),
      h('label', {}, 'Search', h('input', { type: 'search', value: f.q || '', placeholder: 'alert, rule, host or Jira key', 'aria-label': 'Search tracked alerts', onkeydown: (e) => e.key === 'Enter' && ui.setF({ q: e.target.value, offset: '' }) }))),
    box, card('Handling times and monthly counts', rep));
  healthCards(hb);
  section(box, () => api('/tracker' + qs({ view: f.view || 'open', severity: f.severity, jira: f.jira, assignee: f.assignee, q: f.q, limit: f.limit, offset: f.offset })), (d) => {
    const fa = d.facets;
    return h('div', {}, h('div', { class: 'stats' }, stat('Overdue', fa.overdue_open, { tone: fa.overdue_open ? 'bad' : 'ok' }), stat('Unassigned', fa.unassigned_open, { tone: fa.unassigned_open ? 'warn' : 'ok' }),
      stat('Waiting for approval', fa.pending_close, { tone: 'info' }), stat('Jira needs attention', fa.jira_attention, { tone: fa.jira_attention ? 'bad' : 'ok' }), stat('Done in Jira, open here', fa.jira_drift, { tone: fa.jira_drift ? 'warn' : 'ok' })),
      d.rows.length ? h('div', {}, table([
        { label: 'Detected', cls: 'nw', render: (r) => ftime(r.alert_ts) }, { label: 'Severity', cls: 'nw', render: (r) => sev(r.severity) },
        { label: 'Alert', cls: 'wide', render: (r) => h('div', {}, h('b', {}, r.description), h('div', { class: 'small muted' }, `${r.rule_id} · ${r.hostname || r.asset_id}`)) },
        { label: 'State', cls: 'nw', render: (r) => badge(STATE, r.state) }, { label: 'Assigned', render: (r) => r.assignee || h('span', { class: 'dim' }, 'nobody') },
        { label: 'Due', cls: 'nw', render: (r) => h('span', { class: r.overdue ? 'badge b-critical' : '' }, r.overdue ? 'overdue ' + ago(r.due_at) : ftime(r.due_at)) },
        { label: 'Jira', cls: 'nw', render: (r) => h('span', {}, badge(JIRA, r.jira), r.jira_key ? ' ' + r.jira_key : '') }],
      d.rows, { onRow: (r) => trackerDrawer(r.alert_id, ui, () => ui.setF({})) }), pager(d.total, d.limit, d.offset, (o) => ui.setF({ offset: o }), (n) => ui.setF({ limit: String(n), offset: '' })))
        : empty('No alert matches.', 'Alerts at or above the configured severity appear here shortly after they are raised, once the tracker is switched on (docs/alert-tracker.md).'), h('p', { class: 'small muted' }, d.note));
  });
  section(rep, () => api('/tracker-report'), (r) => h('div', {}, h('p', { class: 'small muted' }, r.measures),
    r.monthly_generated.length ? table([{ label: 'Month', key: 'month' }, { label: 'Alerts tracked', cls: 'num', key: 'generated' }, { label: 'Critical', cls: 'num', key: 'critical' }, { label: 'High', cls: 'num', key: 'high' },
      { label: 'Acknowledged', cls: 'num', render: (x) => num((r.monthly_handled.find((m) => m.month === x.month) || {}).acknowledged || 0) }, { label: 'Reviewed', cls: 'num', render: (x) => num((r.monthly_handled.find((m) => m.month === x.month) || {}).reviewed || 0) },
      { label: 'Closed', cls: 'num', render: (x) => num((r.monthly_handled.find((m) => m.month === x.month) || {}).closed || 0) }], r.monthly_generated) : empty('Nothing tracked yet.'),
    r.handling_times.length ? table([{ label: 'Severity (closed)', render: (x) => sev(x.severity) }, { label: 'Closed', cls: 'num', key: 'closed' }, { label: 'To acknowledge (median)', cls: 'num', render: (x) => dur(x.ack.median_s) }, { label: 'To review (median)', cls: 'num', render: (x) => dur(x.review.median_s) },
      { label: 'To first action (median)', cls: 'num', render: (x) => dur(x.action.median_s) }, { label: 'To close (median)', cls: 'num', render: (x) => dur(x.close.median_s) }, { label: 'To close (90th pct)', cls: 'num', render: (x) => dur(x.close.p90_s) }], r.handling_times) : null));
  return out;
}
