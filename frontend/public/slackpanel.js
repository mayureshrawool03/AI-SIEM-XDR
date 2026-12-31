// Slack notifications for findings (Administration > Slack notifications). The webhook is a secret of the AI service: this page never receives it and has no field for it.
import { h, api, ApiError, table, errBox, modal, toast, section, ftime, kv } from './lib.js';
import * as SL from './slack.js';

const field = (label, input) => h('label', { class: 'tk-field' }, label, input);
const note = (tone, ...kids) => h('div', { class: 'notice' + (tone === 'bad' ? ' tk-bad' : tone === 'ok' ? ' sl-ok' : '') }, ...kids);

export function slackPanels() {
  const root = h('div', { class: 'sl' });
  let reload = () => {};
  reload = section(root, () => api('/admin/slack').catch((e) => { if (e.status === 401) throw e; throw new ApiError(e.status, SL.loadError(e)); }), (d) => render(d, () => reload()), 'Nothing to show.');
  return [root];
}

function render(d, reload) {
  const conn = d.connection; const channel = (conn && conn.channel) || '#team-secops';
  const state = SL.connectionText(conn, d.connection_error);
  const testOut = h('div', { 'aria-live': 'polite' });
  const test = h('button', { type: 'button', disabled: !(conn && conn.configured), onclick: async () => {
    test.disabled = true; testOut.replaceChildren(h('div', { class: 'muted small' }, 'Sending…'));
    try {
      const r = await api('/admin/slack/test', { method: 'POST' });
      testOut.replaceChildren(r.ok ? note('ok', `Slack accepted the test message. Check that it appeared in ${channel}.`) : note('bad', 'The test message was not delivered: ' + r.detail));
    } catch (e) { testOut.replaceChildren(errBox(e)); }
    test.disabled = false;
  } }, 'Send test message');

  const connection = h('div', { class: 'panel' }, h('h3', {}, 'Slack connection'), h('div', {},
    note(state.tone, state.text),
    kv({ 'Intended channel': channel, 'Webhook': conn ? (conn.webhook_set ? 'Set (kept in the AI service, never shown)' : 'Not set or not usable') : 'Not known',
      'Links in messages': conn ? (conn.console_link || 'None: PUBLIC_BASE_URL is not set') : 'Not known', 'Last message sent': conn && conn.last_sent ? ftime(new Date(conn.last_sent * 1000).toISOString()) : 'None since the AI service started', 'Last delivery error': (conn && conn.last_error) || 'None reported' }),
    h('p', { class: 'muted small' }, `A Slack incoming webhook posts to the one channel chosen when it was created. Create it for ${channel}; the name above is only a label and cannot move messages to another channel. To set it, add NOTIFY_SLACK_WEBHOOK_URL to the AI service's secret and restart that service. Do not paste it here or in a chat.`),
    h('div', { class: 'row' }, test), testOut));

  let settingsPanel;
  if (!d.settings) settingsPanel = h('div', { class: 'panel' }, h('h3', {}, 'What gets posted'), h('div', {}, note('bad', d.settings_error || 'The settings are not available.')));
  else {
    const s = d.settings;
    const enabled = h('input', { type: 'checkbox', checked: !!s.enabled }); const updates = h('input', { type: 'checkbox', checked: !!s.notify_updates });
    const severity = h('select', { 'aria-label': 'Severity threshold' }, Object.entries(SL.THRESHOLD_LABEL).map(([v, l]) => h('option', { value: v, selected: v === s.min_severity }, l)));
    const num = (key, label) => h('input', { type: 'number', min: d.limits[key][0], max: d.limits[key][1], step: 1, value: String(s[key]), inputmode: 'numeric', 'aria-label': label });
    const cooldown = num('cooldown_hours', 'Cooldown in hours'); const perHour = num('max_per_hour', 'Messages per hour');
    const boxes = Object.entries(d.categories).map(([key, label]) => ({ key, label, box: h('input', { type: 'checkbox', checked: s.categories.includes(key) }) }));
    const o = s.owasp || { enabled: false, severities: [], statuses: [] }; const options = d.owasp_options;
    const checks = (values, chosen, label) => values.map((v) => ({ v, box: h('input', { type: 'checkbox', checked: chosen.includes(v) }), label: label(v) }));
    const oOn = h('input', { type: 'checkbox', checked: !!o.enabled });
    const oSev = options ? checks(options.severities, o.severities, (v) => v) : []; const oStatus = options ? checks(options.statuses, o.statuses, (v) => SL.OWASP_STATUS_LABEL[v] || v) : [];
    const ticked = (list) => list.filter((x) => x.box.checked).map((x) => x.v);
    const group = (title, list) => h('fieldset', { class: 'sl-cats' }, h('legend', {}, title), list.map((x) => h('label', { class: 'sl-check' }, x.box, h('span', {}, x.label))));
    const owaspForm = options ? h('div', {}, h('h4', {}, 'OWASP Top 10:2025 alerts'),
      h('label', { class: 'sl-check sl-main' }, oOn, h('span', {}, 'Post OWASP-mapped alerts to the same channel, one message for each alert, with its evidence and a link back')),
      group('Severities to send', oSev), group('Statuses to send', oStatus),
      h('p', { class: 'muted small' }, 'False positives are never sent. A resolved finding is sent only while it is still reported: configuration and port findings that simply stop appearing send no message.')) : note('bad', 'This API does not offer OWASP alert settings: deploy the new API image.');
    const a = s.ai_suggestions || { enabled: false, min_severity: 'high' }; const aiOpt = d.ai_suggestion_options;
    const aiOn = h('input', { type: 'checkbox', checked: !!a.enabled });
    const aiSev = h('select', { 'aria-label': 'AI suggestion severity threshold' }, (aiOpt ? aiOpt.severities : []).map((v) => h('option', { value: v, selected: v === a.min_severity }, SL.THRESHOLD_LABEL[v] || v)));
    const aiForm = aiOpt ? h('div', {}, h('h4', {}, 'AI suggestions for Server Configuration Risk'),
      h('label', { class: 'sl-check sl-main' }, aiOn, h('span', {}, 'Generate an AI suggestion with the local model for each open configuration risk finding and post it to the same channel, once, with its evidence, uncertainty and official documentation links')),
      h('div', { class: 'tk-form' }, field('Severity threshold', aiSev)),
      h('p', { class: 'muted small' }, `Suggestions are AI-generated and unverified, and nothing is applied automatically. The model runs locally; up to ${aiOpt.max_started_per_pass} are started per check, so a backlog arrives gradually (a CPU model needs minutes for each).`)) : note('bad', 'This API does not offer AI suggestion alert settings: deploy the new API image.');
    const out = h('div', { 'aria-live': 'polite' });
    const save = (settings) => async () => {
      out.replaceChildren(h('div', { class: 'muted small' }, 'Saving…'));
      try {
        const r = await api('/admin/slack/settings', { method: 'POST', body: { settings, confirm: true } });
        toast(r.first_check ? 'Saved. ' + SL.checkText(r.first_check) : 'Saved'); reload();
      } catch (e) { out.replaceChildren(errBox(e)); }
    };
    const review = () => {
      const f = SL.readForm({ ai_suggestions: aiOpt ? { enabled: aiOn.checked, min_severity: aiSev.value } : null, owasp: options ? { enabled: oOn.checked, severities: ticked(oSev), statuses: ticked(oStatus) } : null, enabled: enabled.checked, notify_updates: updates.checked, min_severity: severity.value, categories: boxes.filter((b) => b.box.checked).map((b) => b.key), cooldown_hours: cooldown.value, max_per_hour: perHour.value }, d.limits);
      if (f.error) { out.replaceChildren(note('bad', f.error)); return; }
      out.replaceChildren();
      modal('Review notification settings', (b, close) => b.replaceChildren(h('ul', { class: 'sl-review' }, SL.reviewLines(s, f.settings, channel, d.categories).map((t) => h('li', {}, t))),
        h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: () => { close(); save(f.settings)(); } }, 'Confirm and save'), h('button', { type: 'button', onclick: close }, 'Cancel'))));
    };
    settingsPanel = h('div', { class: 'panel' }, h('h3', {}, 'What gets posted'), h('div', {},
      h('form', { novalidate: true, onsubmit: (e) => { e.preventDefault(); review(); } },
        h('label', { class: 'sl-check sl-main' }, enabled, h('span', {}, 'Post new findings to Slack, one message for each affected host')),
        h('div', { class: 'tk-form' }, field('Severity threshold', severity), field(`Cooldown, hours (${d.limits.cooldown_hours.join('-')})`, cooldown), field(`Messages per hour (${d.limits.max_per_hour.join('-')})`, perHour)),
        h('label', { class: 'sl-check' }, updates, h('span', {}, 'Post an update when a finding materially changes on that host: higher severity, or a new account, destination, affected item or linked host (after the cooldown)')),
        h('fieldset', { class: 'sl-cats' }, h('legend', {}, 'Categories'), boxes.map((b) => h('label', { class: 'sl-check' }, b.box, h('span', {}, b.label)))),
        owaspForm, aiForm,
        h('div', { class: 'row' }, h('button', { type: 'submit', class: 'primary' }, 'Review and save'))),
      h('p', { class: 'muted small' }, `The same finding on the same host is never posted twice. Findings without an identified host are not posted. Findings are checked every ${d.interval_s} seconds. ${d.updated_by ? `Last changed by ${d.updated_by}` + (d.updated_ts ? ', ' : '.') : 'Not saved yet.'}`, d.updated_by && d.updated_ts ? [ftime(d.updated_ts), '.'] : null),
      out));
  }

  const checkOut = h('div', { class: 'muted small', 'aria-live': 'polite' }, SL.checkText(conn && conn.last_evaluation));
  const owaspOn = !!(d.settings && d.settings.owasp && d.settings.owasp.enabled);
  const owaspOut = h('div', { class: 'muted small', 'aria-live': 'polite' }, SL.owaspCheckText(conn && conn.last_owasp));
  const aiOut = h('div', { class: 'muted small', 'aria-live': 'polite' }, SL.aiSuggestionCheckText(conn && conn.last_cfgrisk_ai));
  const check = h('button', { type: 'button', disabled: !(d.settings && (d.settings.enabled || owaspOn || (d.settings.ai_suggestions && d.settings.ai_suggestions.enabled))), onclick: async () => {
    check.disabled = true; checkOut.replaceChildren('Checking…');
    try { const r = await api('/admin/slack/check', { method: 'POST' }); checkOut.replaceChildren(SL.checkText(r)); if (r.owasp) owaspOut.replaceChildren(SL.owaspCheckText(r.owasp)); if (r.ai_suggestions) aiOut.replaceChildren(SL.aiSuggestionCheckText(r.ai_suggestions)); } catch (e) { checkOut.replaceChildren(errBox(e)); }
    check.disabled = false;
  } }, 'Check findings now');
  const dead = (d.counts && d.counts.dead) || 0;
  const requeue = dead ? h('button', { type: 'button', onclick: () => modal('Send failed messages again', (b, close) => b.replaceChildren(h('p', {}, `${dead} message(s) gave up after repeated attempts. They will be tried again, with the content they had when they were queued. If Slack did receive one before, it can appear twice.`),
    h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: async () => { close(); try { const r = await api('/admin/slack/requeue', { method: 'POST' }); toast(`${r.requeued} message(s) queued again`); reload(); } catch (e) { toast('Not queued again: ' + e.message); } } }, 'Send again'), h('button', { type: 'button', onclick: close }, 'Cancel')))) }, `Retry ${dead} failed`) : null;

  const counts = d.counts ? Object.entries(d.counts).map(([k, v]) => h('span', { class: 'badge ' + SL.statusTone(k) }, `${SL.statusLabel(k)}: ${v}`)) : null;
  const delivery = h('div', { class: 'panel' }, h('h3', {}, 'Delivery status'), h('div', {},
    SL.failureText(d) ? h('div', { class: 'notice tk-bad', role: 'alert' }, h('b', {}, 'Delivery problem. '), SL.failureText(d)) : null,
    h('div', { class: 'row' }, check, requeue, h('button', { type: 'button', onclick: reload }, 'Refresh')), checkOut, owaspOut, aiOut,
    d.deliveries_error ? note('bad', d.deliveries_error) : null,
    counts && counts.length ? h('div', { class: 'row sl-counts' }, counts) : null,
    d.deliveries ? (d.deliveries.length ? table([
      { label: 'Queued', render: (x) => ftime(x.created_ts) }, { label: 'Type', render: (x) => SL.kindLabel(x.kind) },
      { label: 'Message', cls: 'wide', render: (x) => h('div', {}, x.title || x.ref, h('div', { class: 'muted small mono' }, SL.refText(x.ref))) },
      { label: 'Status', render: (x) => h('span', { class: 'badge ' + SL.statusTone(x.status) }, SL.statusLabel(x.status)) }, { label: 'Attempts', render: (x) => String(x.attempts) },
      { label: 'Details', cls: 'wide', render: (x) => (x.status === 'sent' ? h('span', {}, 'Accepted by Slack ', ftime(x.sent_ts)) : x.error ? h('span', {}, x.error, x.next_ts ? [' Next attempt ', ftime(x.next_ts)] : null) : x.status === 'pending' ? 'Not tried yet' : '—') }], d.deliveries)
      : h('div', { class: 'muted small' }, 'No Slack message has been queued yet.')) : null,
    d.deliveries && d.deliveries.length === 50 ? h('div', { class: 'muted small' }, 'Only the 50 newest messages are listed; the totals above count all of them.') : null));

  return h('div', {}, connection, settingsPanel, announcePanel(d, reload), delivery);
}

/** one-time announcement of findings that already existed when notifications were switched on (they were recorded, not posted) */
function announcePanel(d, reload) {
  const on = !!(d.settings && d.settings.enabled); const cats = d.categories || {};
  const sev = h('select', { 'aria-label': 'Lowest severity to announce' }, ['critical', 'high', 'medium', 'low'].map((v) => h('option', { value: v }, SL.THRESHOLD_LABEL[v] || v)));
  const limit = h('input', { type: 'number', min: 1, max: SL.ANNOUNCE.max_limit, value: SL.ANNOUNCE.default_limit, 'aria-label': 'Most messages to post' });
  const boxes = Object.entries(cats).map(([k, label]) => h('label', { class: 'blast-check' }, h('input', { type: 'checkbox', value: k, checked: k === 'vulnerability', disabled: !on }), ' ' + (typeof label === 'string' ? label : k)));
  const out = h('div', { class: 'muted small', role: 'status', 'aria-live': 'polite' }); const list = h('div', {});
  const form = () => SL.readAnnounce({ min_severity: sev.value, limit: limit.value, categories: boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.value) }, cats);
  const preview = h('button', { type: 'button', disabled: !on, onclick: async () => {
    const f = form(); if (f.error) { out.replaceChildren(f.error); return; }
    out.replaceChildren('Checking…'); list.replaceChildren();
    try { const r = await api('/admin/slack/announce', { method: 'POST', body: { ...f.value, dry_run: true } }); out.replaceChildren(SL.announceText(r, true));
      if (r.preview && r.preview.length) list.replaceChildren(table([{ label: 'Host', render: (x) => x.host || '—' }, { label: 'Severity', render: (x) => x.severity || '—' }, { label: 'Category', render: (x) => x.category || '—' }, { label: 'Finding', cls: 'wide', render: (x) => x.title || '—' }], r.preview)); } catch (e) { out.replaceChildren(errBox(e)); }
  } }, 'Preview');
  const announce = h('button', { type: 'button', class: 'primary', disabled: !on, onclick: () => {
    const f = form(); if (f.error) { out.replaceChildren(f.error); return; }
    modal('Announce existing findings', (b, close) => b.replaceChildren(h('p', {}, `This posts to Slack, once, the findings that already exist at ${f.value.min_severity} or above in ${f.value.categories.join(', ')}: at most ${f.value.limit} messages, one per finding and host. Findings that are resolved or dismissed are not posted. It is recorded in the audit log.`),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: async () => { close(); out.replaceChildren('Posting…'); try { const r = await api('/admin/slack/announce', { method: 'POST', body: { ...f.value, confirm: true } }); out.replaceChildren(SL.announceText(r, false)); list.replaceChildren(); reload(); } catch (e) { out.replaceChildren(errBox(e)); } } }, 'Post to Slack'), h('button', { type: 'button', onclick: close }, 'Cancel'))));
  } }, 'Announce…');
  return h('div', { class: 'panel' }, h('h3', {}, 'Announce existing findings'), h('div', {},
    h('p', { class: 'muted small' }, 'Alerts are posted for findings that are new after notifications were switched on; what already existed was only recorded. Use this once to post existing findings at or above a severity. It is capped, posts each finding once, and a preview shows what would go out first.'),
    on ? null : note('bad', 'Switch finding notifications on and save before announcing: an announcement uses the same Slack setup.'),
    h('div', { class: 'row', style: { gap: '12px', flexWrap: 'wrap', alignItems: 'center' } }, field('Lowest severity', sev), field(`Most messages (1 to ${SL.ANNOUNCE.max_limit})`, limit)),
    h('div', { class: 'row', style: { gap: '10px', flexWrap: 'wrap' }, role: 'group', 'aria-label': 'Categories' }, boxes),
    h('div', { class: 'row' }, preview, announce), out, list));
}
