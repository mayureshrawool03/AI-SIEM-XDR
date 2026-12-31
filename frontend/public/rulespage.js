// Detection rules pages (docs/detection-rules.md): list, rule drawer, guided editor with preview, import / export, change history and match explanations.
// Everything shown as "engine" or "facts" comes from the deterministic engine; anything from the model is inside a box labelled AI-generated. Rule text is only ever written as text nodes.
import { h, api, qs, section, panel, table, pager, drawer, closeDrawer, modal, toast, empty, loading, errBox, pre, kv, tags, barList, levelBadge, ftime, ago, num, stat, downloadFile } from './lib.js';
import * as M from './rules.js';

let UI = null;                       // { setF, go, href, header, can } from app.js
export const setRulesUi = (ui) => { UI = ui; };
const badge = (map, key, title) => { const [text, cls, note] = M.label(map, key); return h('span', { class: 'badge ' + cls, title: title || note || null }, text); };
const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const banner = (b) => (b ? h('div', { class: 'notice rl-banner', role: 'status' }, b.text) : null);
const issuesList = (issues) => (issues && issues.length ? h('ul', { class: 'rl-issues' }, issues.map((i) => h('li', {}, badge({ invalid: ['Invalid', 'b-critical'], unsupported: ['Unsupported', 'b-high'], partial: ['Differs', 'b-medium'], note: ['Note', 'b-muted'] }, i.kind), ' ', i.message))) : null);
const lines = (list) => (list && list.length ? h('ul', { class: 'rl-list' }, list.map((x) => h('li', {}, x))) : null);
const condTable = (conds) => table([
  { label: 'Result', cls: 'nw', render: (c) => h('span', { class: 'badge ' + (c.passed ? 'b-ok' : 'b-muted') }, c.passed ? 'held' : 'did not hold') },
  { label: 'Clause', cls: 'nw', key: 'where' }, { label: 'Field', render: (c) => h('span', { class: 'mono' }, c.field) }, { label: 'Compared with', render: (c) => h('span', { class: 'mono small' }, c.test) },
  { label: 'Value in the event', cls: 'wide', render: (c) => h('span', { class: 'mono small' }, c.value || '(missing)', c.found && c.found !== c.value ? h('div', { class: 'muted' }, `matched part: ${c.found}`) : null) }], conds.map(M.conditionRow));

/** why an alert matched: only what the engine recorded when it raised it */
export function matchExplanation(context, eventLink) {
  const ctx = context || {}; if (!Array.isArray(ctx.matched) || !ctx.matched.length) return null;
  const wazuh = ctx.matched[0] && ctx.matched[0].conditions;
  const evs = (ids) => (ids && ids.length ? h('div', { class: 'small' }, 'Earlier events counted: ', ids.slice(0, 10).map((id) => h('span', {}, eventLink(id), ' '))) : null);
  return h('div', { class: 'rl-why' },
    h('p', { class: 'small muted' }, 'Recorded by the rule engine when the alert was raised. A match means these conditions held; it does not show that an attack happened.'),
    wazuh ? ctx.matched.map((m) => h('div', {}, h('h4', {}, `Rule ${m.rule_id} · level ${m.level}${m.managed ? ' · managed' : ''}`),
      ['if_sid', 'if_group', 'if_matched_sid', 'if_matched_group'].filter((k) => m[k]).map((k) => h('div', { class: 'small muted' }, `${k}: ${m[k].join(', ')}`)),
      m.conditions.length ? condTable(m.conditions) : h('div', { class: 'muted small' }, 'No own condition: it matched through its parent.'),
      m.correlation ? h('div', { class: 'small' }, `Correlation: frequency ${m.correlation.frequency} within ${m.correlation.timeframe_s} s${m.correlation.same.length ? ', same ' + m.correlation.same.join(', ') : ''}.`, evs(m.correlation.earlier_event_ids)) : null))
      : h('div', {}, condTable(ctx.matched), ctx.threshold ? h('p', { class: 'small' }, `Threshold: ${ctx.threshold.count} matching events within ${ctx.threshold.window_s} s for ${Object.entries(ctx.threshold.group || {}).map(([k, v]) => `${k}=${v}`).join(', ') || 'all events together'}.`) : null),
    ctx.recommendation ? h('p', {}, h('b', {}, 'Rule author’s recommendation (nothing is run automatically): '), ctx.recommendation) : null,
    ctx.truncated ? h('p', { class: 'small muted' }, 'Part of the match detail was too large to keep with the alert.') : null);
}

// ------------------------------------------------------------------ optional model help
function aiResult(a) {
  if (a.status !== 'ok') return h('div', { class: 'notice', role: 'alert' }, a.error || 'The AI request failed.');
  const r = a.result; const refs = (x) => h('span', { class: 'muted small' }, ` [${x.refs.join(', ')}]`);
  const group = (title, items) => (items && items.length ? h('div', {}, h('h4', {}, title), h('ul', { class: 'rl-list' }, items.map((x) => h('li', {}, x.text, refs(x))))) : null);
  return h('div', { class: 'rl-ai' }, h('div', { class: 'row' }, h('span', { class: 'badge b-medium' }, 'AI-generated · advisory'), h('span', { class: 'muted small' }, `${a.model || ''} · ${num(Math.round((a.duration_ms || 0) / 1000))} s`)),
    h('p', { class: 'small muted' }, a.disclaimer),
    r.summary ? h('p', {}, r.summary) : null, group('Details', r.points), group('Possible false positives', r.false_positives), group('Possible gaps', r.gaps), group('Performance', r.performance),
    r.mitre && r.mitre.length ? h('div', {}, h('h4', {}, 'ATT&CK (only techniques the rule or alert already carries)'), h('ul', { class: 'rl-list' }, r.mitre.map((x) => h('li', {}, h('span', { class: 'mono' }, x.id), ' ', x.because, refs(x))))) : null,
    a.evidence && a.evidence.length ? h('details', {}, h('summary', {}, `Evidence the model was given (${a.evidence.length}), from the rule engine and stored data`), h('ul', { class: 'rl-list small' }, a.evidence.map((e) => h('li', {}, h('b', {}, e.ref + ' '), e.text)))) : null,
    a.dropped && a.dropped.length ? h('details', {}, h('summary', {}, `${a.dropped.length} statement(s) removed by the checks`), lines(a.dropped)) : null);
}
/** buttons that ask the model about something; the answer stays in its own box */
export function aiHelp(buttons) {
  if (!UI.can('ai')) return null;
  const out = h('div', { 'aria-live': 'polite' });
  const row = h('div', { class: 'row' }, buttons.map(([text, body]) => {
    const b = h('button', { type: 'button', class: 'mini-btn' }, text);
    b.addEventListener('click', async () => {
      row.querySelectorAll('button').forEach((x) => { x.disabled = true; });
      put(out, loading('Asking the local model. On a CPU this can take a few minutes; the rest of the page keeps working.'));
      try { put(out, aiResult(await api('/rules/ai', { method: 'POST', body: body() }))); } catch (e) { put(out, h('div', { class: 'notice', role: 'alert' }, e.message)); }
      row.querySelectorAll('button').forEach((x) => { x.disabled = false; });
    });
    return b;
  }));
  return h('div', { class: 'rl-aibox' }, h('h4', {}, 'AI help (optional, advisory)'), row, out);
}

// ------------------------------------------------------------------ actions that change detection: always an explicit confirmation
function confirmAction(title, intro, { path, body, button, needNote, done }) {
  modal(title, (b, close) => {
    const err = h('div', { role: 'alert' }); const note = h('input', { type: 'text', maxlength: '300', 'aria-label': 'Note', placeholder: needNote ? 'Reason (required)' : 'Note for the history (optional)' });
    const go = h('button', { class: 'primary' }, button); const acks = {};
    const send = async () => {
      put(err); go.disabled = true;
      try { const r = await post(path, { ...body, ...acks, confirm: true, note: note.value.trim() }); close(); toast(r.warning || r.takes_effect ? `${title}: done. ${r.warning || 'Takes effect ' + r.takes_effect + '.'}` : `${title}: done`); done(); }
      catch (e) {
        go.disabled = false;
        const d = e.detailBody || {};
        if (e.code === 'acknowledge_partial' || e.code === 'acknowledge_dependents') {
          const key = e.code === 'acknowledge_partial' ? 'acknowledge_partial' : 'acknowledge_dependents';
          const box = h('input', { type: 'checkbox', onchange: (ev) => { acks[key] = ev.target.checked; go.disabled = !ev.target.checked; } }); go.disabled = true;
          put(err, h('div', { class: 'notice' }, h('p', {}, e.message), issuesList(d.issues), d.dependents && d.dependents.length ? lines(d.dependents.map((x) => `${x.uid}: ${x.name}`)) : null,
            d.descendant_ids ? h('p', { class: 'small mono' }, d.descendant_ids.join(', ')) : null, h('label', { class: 'row' }, box, 'I have read this and want to continue')));
        } else put(err, h('div', { class: 'notice' }, e.message, lines(e.errors), e.code === 'stale' ? h('button', { onclick: () => { close(); done(); } }, 'Reload') : null));
      }
    };
    go.addEventListener('click', send);
    put(b, intro, h('label', { class: 'fl' }, needNote ? 'Reason' : 'Note', note), err, h('div', { class: 'row' }, go, h('button', { onclick: close }, 'Cancel')));
  });
}

// api() keeps only some keys of an error answer, so actions fetch the whole refusal themselves
async function post(path, body) {
  const r = await fetch('/api' + path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'siem-ui' }, body: JSON.stringify(body) });
  let j = {}; try { j = await r.json(); } catch { /* empty */ }
  if (r.status === 401) { window.dispatchEvent(new Event('siem-unauth')); }
  if (!r.ok) { const e = new Error(j.error || r.statusText); e.status = r.status; e.code = j.code; e.errors = j.errors; e.detailBody = j; throw e; }
  return j;
}

function ruleActions(d, reload) {
  const r = d.rule; if (!UI.can('admin') || d.setup) return null;
  const base = { expected_revision: d.revision };
  const act = (verb, title, text, opts = {}) => h('button', { type: 'button', class: opts.primary ? 'primary' : '', onclick: () => confirmAction(title, h('p', {}, text), { path: `/rules/${encodeURIComponent(r.uid)}/${verb}`, body: base, button: title, needNote: opts.needNote, done: reload }) }, opts.label || title);
  const out = []; const runner = 'The processor';
  if (r.source === 'builtin') {
    if (r.status === 'enabled') out.push(act('disable', 'Switch off', `Built-in rule ${r.id} will stop matching. Child rules that only run below it stop too. To quiet it for one host or account only, use a suppression instead.`, { needNote: true }));
    if (r.status === 'disabled') out.push(act('enable', 'Switch back on', `Built-in rule ${r.id} will run again.`, { primary: true }));
    return h('div', { class: 'row rl-actions' }, out, h('button', { onclick: () => { closeDrawer(); UI.go('rules', { tab: 'editor', kind: 'wazuh', from: r.uid }); } }, 'Create an override from this rule'));
  }
  if (r.status !== 'deleted') out.push(h('button', { onclick: () => { closeDrawer(); UI.go('rules', { tab: 'editor', uid: r.uid }); } }, 'Edit'));
  if (r.status === 'draft' || r.status === 'disabled') out.push(act('enable', 'Enable', `Version ${r.version} becomes active: the processor will raise alerts from it. No response action is run.`, { primary: true }));
  if (r.status === 'enabled' && r.pending_changes) out.push(act('enable', `Activate version ${r.version}`, `Version ${r.version} replaces version ${r.active_version}, which is running now. ${runner} switches at its next pass.`, { primary: true }));
  if (r.status === 'enabled') out.push(act('disable', 'Disable', `${runner} will stop evaluating this rule. Existing alerts and findings are kept.`));
  if (r.status === 'draft' || r.status === 'disabled') out.push(act('delete', 'Delete', 'The rule is removed from the list. Its history is kept.'));
  return h('div', { class: 'row rl-actions' }, out);
}

export function ruleDrawer(id) {
  drawer(/^\d+$/.test(id) ? `Rule ${id}` : 'Rule', async (b) => {
    const load = async () => {
      let d;
      try { d = await api('/rules/' + encodeURIComponent(id)); } catch (e) { put(b, errBox(e, load)); return; }
      if (M.isOldDetail(d)) { put(b, h('div', { class: 'notice', role: 'alert' }, M.OLD_API)); return; }
      const r = d.rule; const reload = () => { load(); UI.refresh(); };
      const exportIt = async () => { try { await downloadFile('/rules/export', { format: r.source === 'custom' ? 'custom' : 'wazuh', uids: r.uid }); } catch (e) { toast('Export failed: ' + e.message); } };
      put(b,
        h('div', { class: 'row' }, levelBadge(r.level), h('b', {}, r.description)),
        h('div', { class: 'row' }, badge(M.STATUS, r.status), badge(M.COMPAT, r.compat), r.running ? badge(M.RUNNING, r.running.state, r.running.note) : null, r.pending_changes ? h('span', { class: 'badge b-medium' }, `version ${r.version} not activated`) : null, r.overrides_builtin ? h('span', { class: 'badge b-muted' }, 'overrides built-in') : null),
        r.running && r.running.state !== 'running' ? h('div', { class: 'notice' }, r.running.note) : null,
        d.engine.state !== 'ok' ? h('div', { class: 'notice' }, d.engine.note) : null, d.note ? h('div', { class: 'notice' }, d.note) : null,
        ruleActions(d, reload),
        kv(Object.fromEntries(Object.entries({ Source: M.SOURCE[r.source], 'Alert rule id': h('span', { class: 'mono' }, r.rule_id), Groups: tags(r.groups), 'ATT&CK': r.techniques.map((t) => h('a', { class: 'tag tech', href: 'https://attack.mitre.org/techniques/' + t.id.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer', title: t.name }, t.id)),
          Folder: r.folder, File: r.file, 'Last change': r.updated ? `${ftime(r.updated)} by ${r.updated_by}` : '', 'Alerts (30 d)': `${num(d.fired.n)}${d.fired.n ? ' · last ' + ago(d.fired.last) : ''}` }).filter(([, v]) => v && !(Array.isArray(v) && !v.length)))),
        d.issues.length ? h('div', {}, h('h4', {}, 'Compatibility'), issuesList(d.issues)) : null,
        d.ref_problems && d.ref_problems.length ? h('div', { class: 'notice' }, h('b', {}, 'It cannot be enabled as things stand:'), lines(d.ref_problems)) : null,
        d.facts.length ? h('div', {}, h('h4', {}, 'What it does (generated by the rule engine)'), lines(d.facts)) : null,
        d.content ? h('div', {}, h('div', { class: 'row' }, h('h4', {}, r.source === 'custom' ? 'Rule (JSON)' : 'Rule (Wazuh XML)'), UI.can('admin') ? h('button', { class: 'mini-btn', onclick: exportIt }, 'Export') : null), pre(d.content)) : null,
        d.active_content ? h('details', {}, h('summary', {}, `The version that is running now (version ${r.active_version})`), pre(d.active_content)) : null,
        d.fired.n ? h('div', { class: 'row' }, h('button', { onclick: () => { closeDrawer(); UI.go('security-events', { rule: r.rule_id, range: '30d' }); } }, 'Show alerts'), h('button', { onclick: () => { closeDrawer(); UI.go('discover', { index: 'alerts', q: `rule_id:${r.rule_id}`, range: '30d' }); } }, 'Hunt in Threat Hunting')) : null,
        d.hosts.length ? h('div', {}, h('h4', {}, 'Hosts where it fired'), barList(d.hosts)) : null,
        d.dependents.length ? h('div', {}, h('h4', {}, 'Enabled console rules that depend on it'), lines(d.dependents.map((x) => `${x.uid}: ${x.name}`))) : null,
        d.children.length ? h('div', {}, h('h4', {}, `Built-in child rules (${d.descendants} below it in total)`), table([{ label: 'ID', render: (x) => h('span', { class: 'mono' }, x.id) }, { label: 'Level', render: (x) => levelBadge(x.level) }, { label: 'Description', key: 'description' }], d.children, { onRow: (x) => ruleDrawer(x.id) })) : null,
        d.history.length ? h('div', {}, h('h4', {}, 'Change history'), table([{ label: 'When', cls: 'nw', render: (x) => ftime(x.ts) }, { label: 'Who', render: (x) => `${x.actor} (${x.actor_role})` }, { label: 'Change', render: (x) => `${x.action.replace('_', ' ')} → ${x.status}` }, { label: 'Version', render: (x) => `${x.version}${Number(x.active_version) ? ` (running ${x.active_version})` : ''}` }, { label: 'Note', cls: 'wide', key: 'note' }], d.history)) : null,
        aiHelp([['Explain this rule', () => ({ task: 'explain', uid: r.uid })], ['Review: false positives, gaps, cost', () => ({ task: 'review', uid: r.uid })]]));
    };
    await load();
  });
}

// ------------------------------------------------------------------ import
function importDialog(done) {
  modal('Import rules', (b, close) => {
    const file = h('input', { type: 'file', accept: '.xml,.json', 'aria-label': 'Rule file' }); const folder = h('input', { type: 'text', maxlength: '60', 'aria-label': 'Folder', placeholder: 'optional label' });
    const replace = h('input', { type: 'checkbox' }); const out = h('div', { 'aria-live': 'polite' }); let text = ''; let name = '';
    const check = h('button', { class: 'primary' }, 'Check file');
    const reset = () => put(out);
    file.addEventListener('change', reset); replace.addEventListener('change', reset);
    check.addEventListener('click', async () => {
      const f = file.files && file.files[0]; const why = M.fileProblem(f); if (why) { put(out, h('div', { class: 'notice', role: 'alert' }, why)); return; }
      check.disabled = true; put(out, loading('Checking every rule in the file. Nothing is saved yet.'));
      try {
        text = await f.text(); name = f.name;
        const r = await post('/rules/import', { content: text, filename: name, dry_run: true, replace: replace.checked });
        const skip = h('input', { type: 'checkbox' }); const save = h('button', { class: 'primary', disabled: !r.importable }, 'Import as drafts');
        const result = h('div', { role: 'alert' });
        save.addEventListener('click', async () => {
          save.disabled = true; put(result);
          try { const x = await post('/rules/import', { content: text, filename: name, dry_run: false, confirm: true, replace: replace.checked, skip_invalid: skip.checked, folder: folder.value.trim() || undefined }); close(); toast(`${x.saved.length} rule(s) saved. Nothing was enabled.`); done(); }
          catch (e) { save.disabled = false; put(result, h('div', { class: 'notice' }, 'Import failed: ' + e.message, lines(e.errors))); }
        });
        put(out, r.errors.length ? h('div', { class: 'notice', role: 'alert' }, h('b', {}, 'The file cannot be imported:'), lines(r.errors)) : null, h('p', {}, h('b', {}, M.importSummary(r))),
          r.rules.length ? table([{ label: 'Rule', render: (x) => h('span', { class: 'mono' }, x.id) }, { label: 'Compatibility', render: (x) => badge(M.COMPAT, x.status) }, { label: 'Result', render: (x) => M.IMPORT_ACTION[x.action] || x.action },
            { label: 'Description and findings', cls: 'wide', render: (x) => h('div', {}, x.name, issuesList(x.issues), x.ref_problems && x.ref_problems.length ? h('div', { class: 'small muted' }, 'Before it can be enabled: ' + x.ref_problems.join('; ')) : null) }], r.rules) : null,
          r.tally.rejected && !r.errors.length ? h('label', { class: 'row' }, skip, `Import the valid rules and leave out the ${r.tally.rejected} rejected one(s)`) : null, result, h('div', { class: 'row' }, save));
      } catch (e) { put(out, h('div', { class: 'notice', role: 'alert' }, 'Import check failed: ' + e.message, lines(e.errors))); }
      check.disabled = false;
    });
    put(b, h('p', { class: 'small muted' }, `Wazuh rule files (.xml) or custom rule files (.json), up to ${M.MAX_FILE / 1024} KB. Imported rules are never enabled by the import.`),
      h('label', { class: 'fl' }, 'File', file), h('label', { class: 'fl' }, 'Folder', folder), h('label', { class: 'row' }, replace, 'If a rule already exists, save the file’s copy as a new version'), h('div', { class: 'row' }, check, h('button', { onclick: close }, 'Close')), out);
  });
}

// ------------------------------------------------------------------ list
let OPEN_NEXT = '';       // a just-saved rule: its drawer opens when the list is drawn, never on a timer that could cover another page
export function rulesList(out, f) {
  if (OPEN_NEXT) { const uid = OPEN_NEXT; OPEN_NEXT = ''; queueMicrotask(() => ruleDrawer(uid)); }
  const box = h('div', {}); const kp = h('div', {}); const top = h('div', {});
  const select = (name, label, opts) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => UI.setF({ [name]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[name] || '') === v }, l))));
  const group = h('select', { 'aria-label': 'Group', onchange: (e) => UI.setF({ group: e.target.value }) }, h('option', { value: '' }, 'Any group'));
  const tech = h('select', { 'aria-label': 'ATT&CK mapping', onchange: (e) => UI.setF({ mitre: e.target.value }) }, [['', 'Any ATT&CK'], ['any', 'Mapped'], ['none', 'Not mapped']].map(([v, l]) => h('option', { value: v, selected: (f.mitre || '') === v }, l)));
  const exp = async (format) => { try { await downloadFile('/rules/export', { format }); } catch (e) { toast('Export: ' + e.message); } };
  if (UI.can('admin')) out.append(h('div', { class: 'row rl-actions' }, h('button', { class: 'primary', onclick: () => UI.go('rules', { tab: 'editor', kind: 'custom' }) }, 'New custom rule'), h('button', { onclick: () => UI.go('rules', { tab: 'editor', kind: 'wazuh' }) }, 'New Wazuh rule'),
    h('button', { onclick: () => importDialog(UI.refresh) }, 'Import…'), h('button', { onclick: () => exp('wazuh') }, 'Export Wazuh rules'), h('button', { onclick: () => exp('custom') }, 'Export custom rules')));
  out.append(h('div', { class: 'toolbar' }, h('label', {}, 'Search', h('input', { type: 'search', value: f.q || '', placeholder: 'id, description, group, folder', onkeydown: (e) => e.key === 'Enter' && UI.setF({ q: e.target.value }) })),
    select('source', 'Source', [['', 'All sources'], ['builtin', 'Built-in Wazuh'], ['wazuh', 'Managed Wazuh'], ['custom', 'Custom']]),
    select('status', 'Status', [['', 'Any status'], ['enabled', 'Enabled'], ['disabled', 'Disabled'], ['draft', 'Draft'], ['changes', 'Unactivated changes'], ['not_loaded', 'Not loaded'], ['replaced', 'Replaced'], ['deleted', 'Deleted']]),
    select('severity', 'Severity', [['', 'Any severity'], ['critical', 'Critical (13+)'], ['high', 'High (10-12)'], ['medium', 'Medium (7-9)'], ['low', 'Low (0-6)']]), h('label', {}, 'Group', group),
    select('compat', 'Compatibility', [['', 'Any'], ['supported', 'Supported'], ['partial', 'Partial'], ['unsupported', 'Unsupported'], ['invalid', 'Invalid'], ['unknown', 'Unknown']]), h('label', {}, 'ATT&CK mapping', tech),
    select('fired', 'Fired', [['', 'All rules'], ['1', 'In last 30 days']])), top, kp, panel('ru.rules', 'Rules', box));
  section(kp, () => api('/rules' + qs({ q: f.q, source: f.source, status: f.status, severity: f.severity, group: f.group, level: f.level, compat: f.compat, mitre: f.mitre, fired: f.fired, limit: f.limit || 50, offset: f.offset })), (d) => {
    if (M.isOldList(d)) { put(top); put(box); return h('div', { class: 'notice', role: 'alert' }, M.OLD_API); }
    group.replaceChildren(h('option', { value: '' }, 'Any group'), ...d.groups.map((x) => h('option', { value: x.k, selected: x.k === f.group }, `${x.k} (${x.n})`)));
    while (tech.options.length > 3) tech.remove(3);
    d.techniques.forEach((x) => tech.append(h('option', { value: x.k, selected: x.k === f.mitre }, `${x.k} (${x.n})`)));
    put(top, banner(M.enginebanner(d.engine, d.compat_note, d.setup)));
    put(box, d.rows.length ? h('div', {}, table([
      { label: 'ID', cls: 'nw', render: (x) => h('b', { class: 'mono' }, x.id) }, { label: 'Severity', cls: 'nw', render: (x) => levelBadge(x.level) }, { label: 'Description', cls: 'wide', render: (x) => h('div', {}, x.description, x.folder ? h('div', { class: 'muted small' }, 'folder: ' + x.folder) : null) },
      { label: 'Source', cls: 'nw', render: (x) => h('span', {}, M.SOURCE[x.source], x.overrides_builtin ? h('div', { class: 'muted small' }, 'overrides built-in') : null) },
      { label: 'Status', cls: 'nw', render: (x) => h('div', {}, badge(M.STATUS, x.status), x.pending_changes ? h('div', { class: 'small muted' }, 'new version not activated') : null, x.running && x.running.state !== 'running' ? h('div', {}, badge(M.RUNNING, x.running.state, x.running.note)) : null) },
      { label: 'Compatibility', cls: 'nw', render: (x) => badge(M.COMPAT, x.compat) }, { label: 'Groups', render: (x) => tags(x.groups.slice(0, 3)) },
      { label: 'ATT&CK', render: (x) => (x.techniques.length ? x.techniques.slice(0, 3).map((t) => h('span', { class: 'tag tech', title: t.name }, t.id)) : h('span', { class: 'dim' }, '—')) }, { label: 'Alerts (30 d)', cls: 'num', render: (x) => num(x.fired_30d) }],
    d.rows, { onRow: (x) => ruleDrawer(x.uid) }), pager(d.total, d.limit, d.offset, (o) => UI.setF({ offset: o }), (n) => UI.setF({ limit: String(n), offset: '' })))
      : empty('No rule matches these filters.', d.kpis.managed ? 'Clear a filter to see more.' : 'No custom or imported rule exists yet.'));
    return h('div', { class: 'stats' }, stat('Rules', d.kpis.rules, { tone: 'info' }), stat('Built-in', d.kpis.builtin, { tone: 'info', sub: d.kpis.not_loaded ? `${d.kpis.not_loaded} not loaded (unsupported)` : '' }), stat('Console rules', d.kpis.managed, { tone: 'info', sub: `${d.kpis.enabled_managed} enabled` }), stat('Fired in 30 days', d.kpis.fired, { tone: 'ok' }));
  });
}

export function changesTab(out) {
  const box = h('div', {}); out.append(panel('ru.changes', 'Rule changes (newest first)', box));
  section(box, () => api('/rules/changes'), (d) => (d.rows.length ? table([{ label: 'When', cls: 'nw', render: (x) => ftime(x.ts) }, { label: 'Who', render: (x) => `${x.actor} (${x.actor_role})` }, { label: 'Change', cls: 'nw', render: (x) => x.action.replace('_', ' ') },
    { label: 'Rule', render: (x) => h('button', { class: 'lnk mono', onclick: () => ruleDrawer(x.rule_uid) }, x.rule_uid) }, { label: 'Name', cls: 'wide', key: 'name' }, { label: 'Status', key: 'status' }, { label: 'Version', key: 'version' }, { label: 'Note', cls: 'wide', key: 'note' }], d.rows) : empty('No rule has been created, imported, changed or switched off yet.')));
}

// ------------------------------------------------------------------ preview
function previewView(p) {
  if (!p.ok) return h('div', { class: 'notice', role: 'alert' }, 'The draft did not pass validation, so it was not previewed.', validationView(p.validation));
  const sample = (m, matched) => h('details', { class: 'rl-sample' }, h('summary', {}, h('span', { class: 'mono small' }, m.event.ts || m.event.event_id), ' ', m.event.hostname, ' · ', (m.event.message || '').slice(0, 140), matched && !m.alert ? h('span', { class: 'badge b-muted' }, 'no alert') : null),
    m.reason ? h('div', { class: 'notice' }, m.reason) : null, m.excluded_by ? h('div', { class: 'small' }, `Removed by exclusion ${m.excluded_by}.`) : null,
    m.chain ? m.chain.map((c) => h('div', {}, h('h4', {}, `Rule ${c.rule_id} · level ${c.level}`), c.conditions.length ? condTable(c.conditions) : h('div', { class: 'muted small' }, 'No own condition.'))) : condTable(m.conditions || []),
    m.decoded ? h('div', { class: 'small muted' }, `decoder: ${m.decoded.decoder || 'none'} · ${Object.entries(m.decoded.fields).map(([k, v]) => `${k}=${v}`).join(' ')}`) : null,
    m.threshold ? h('div', { class: 'small' }, `This match reached the threshold (${m.threshold.count} events).`) : null);
  return h('div', { class: 'rl-preview' },
    h('p', {}, h('b', {}, `Preview only: nothing was saved or enabled. ${num(p.matches)} match(es) and ${num(p.alerts)} alert(s) from ${num(p.applicable)} applicable ${p.input || 'stored events'}.`),
      p.excluded ? ` ${num(p.excluded)} removed by exclusions.` : '', p.alerts_per_day !== null && p.alerts_per_day !== undefined ? ` About ${num(Math.round(p.alerts_per_day))} alerts a day at this rate.` : '', p.per_event_us ? ` ${p.per_event_us} µs per event.` : ''),
    p.truncated_note ? h('div', { class: 'notice' }, p.truncated_note) : null, p.warnings.length ? h('div', { class: 'notice', role: 'alert' }, lines(p.warnings)) : null,
    p.hosts && p.hosts.length ? h('div', { class: 'small' }, 'Matches by host: ', p.hosts.map(([k, n]) => `${k || '(none)'} ${n}`).join(' · ')) : null,
    p.groups && p.groups.length ? h('div', { class: 'small' }, 'Matches by threshold group: ', p.groups.map(([k, n]) => `${k} → ${n}`).join(' · ')) : null,
    h('h4', {}, `Matching samples (${p.matched_samples.length})`), p.matched_samples.length ? p.matched_samples.map((m) => sample(m, true)) : h('div', { class: 'muted' }, 'None.'),
    h('h4', {}, `Closest non-matching samples (${p.unmatched_samples.length})`), p.unmatched_samples.length ? p.unmatched_samples.map((m) => sample(m, false)) : h('div', { class: 'muted' }, 'None.'),
    p.replaced_samples && p.replaced_samples.length ? h('div', {}, h('h4', {}, 'Existing detections this draft would change'), table([{ label: 'Event', cls: 'wide', render: (x) => x.event.message }, { label: 'Today', render: (x) => `rule ${x.was} (level ${x.was_level})` }, { label: 'With the draft', render: (x) => (x.now ? `rule ${x.now} (level ${x.now_level})` : 'no rule') }], p.replaced_samples)) : null,
    h('details', {}, h('summary', {}, 'What a preview cannot show'), lines(p.caveats)));
}
function validationView(v) {
  if (!v) return null;
  if (v.kind === 'custom') return h('div', {}, v.ok ? h('div', { class: 'row' }, h('span', { class: 'badge b-ok' }, 'Valid'), 'It is not active.') : h('div', {}, h('span', { class: 'badge b-critical' }, 'Not valid'), lines(v.errors)),
    v.warnings.length ? h('div', { class: 'notice' }, lines(v.warnings)) : null, v.facts ? h('div', {}, h('h4', {}, 'What it does (generated by the rule engine)'), lines(v.facts)) : null);
  return h('div', {}, v.errors.length ? h('div', { class: 'notice', role: 'alert' }, lines(v.errors)) : null, v.rules.map((r) => h('div', {}, h('div', { class: 'row' }, h('b', { class: 'mono' }, `rule ${r.id || '?'}`), badge(M.COMPAT, r.status)), issuesList(r.issues),
    r.ref_problems.length ? h('div', { class: 'notice' }, 'Before it can be enabled: ', r.ref_problems.join('; ')) : null, r.facts ? lines(r.facts) : null)));
}

// ------------------------------------------------------------------ editor (the draft lives here, so a re-render or an AI request never loses what was typed)
let DRAFT = null;
export function editorTab(out, f) {
  if (!UI.can('admin')) { out.append(empty('Only administrators can write rules.')); return; }
  const key = [f.uid || '', f.kind || '', f.from || '', f.events || ''].join('|');
  const host = h('div', {}, loading()); out.append(host);
  if (DRAFT && DRAFT.key === key) { drawEditor(host); return; }
  (async () => {
    const d = { key, uid: f.uid || '', kind: f.kind === 'wazuh' ? 'wazuh' : 'custom', content: '', form: M.blankForm(), json: false, folder: '', revision: 0, events: (f.events || '').split(',').filter(Boolean).slice(0, 4), request: '', source: null };
    if (d.uid) {
      const r = await api('/rules/' + encodeURIComponent(d.uid));
      Object.assign(d, { kind: r.rule.source, content: r.content, folder: r.rule.folder, revision: r.revision, source: r.rule });
    } else if (f.from) {
      const r = await api('/rules/' + encodeURIComponent(f.from));
      d.kind = 'wazuh'; d.content = r.content ? r.content.replace(/<rule\s/, '<rule overwrite="yes" ') : '';
    }
    if (d.kind === 'wazuh' && !d.content) { let id = 100001; try { id = (await api('/rules/validate', { method: 'POST', body: { kind: 'wazuh', content: M.WAZUH_TEMPLATE(100001) } })).suggested_id; } catch { /* the template id stays */ } d.content = M.WAZUH_TEMPLATE(id); }
    if (d.kind === 'custom' && d.content) { const x = M.fromDocument(d.content); if (x.form) d.form = x.form; else d.json = true; }
    DRAFT = d; drawEditor(host);
  })().catch((e) => put(host, errBox(e, () => { DRAFT = null; UI.go('rules', {}); })));
}

function drawEditor(host) {
  const d = DRAFT; let catalog = d.catalog || null;
  const content = () => (d.kind === 'custom' && !d.json ? JSON.stringify(M.toDocument(d.form), null, 2) : d.content);
  const result = h('div', { 'aria-live': 'polite' }); const aiOut = h('div', { 'aria-live': 'polite' }); const body = h('div', {});
  const busy = (el, text) => put(el, loading(text));
  const fail = (el, e) => put(el, h('div', { class: 'notice', role: 'alert' }, e.message, lines(e.errors), e.detailBody && e.detailBody.validation ? validationView(e.detailBody.validation) : null));

  const input = (obj, k, attrs = {}) => h('input', { type: 'text', value: obj[k] ?? '', ...attrs, oninput: (e) => { obj[k] = e.target.value; } });
  const area = (obj, k, attrs = {}) => { const t = h('textarea', { rows: '3', ...attrs, oninput: (e) => { obj[k] = e.target.value; } }); t.value = obj[k] || ''; return t; };

  function guided() {
    const form = d.form; const listId = 'rl-fields';
    const datalist = h('datalist', { id: listId }, M.fieldOptions(catalog, form.families).map((o) => h('option', { value: o.value }, o.note)));
    const ops = catalog ? catalog.ops : [{ op: 'equals', label: 'is' }];
    const conds = (list, title, hint) => {
      const wrap = h('fieldset', { class: 'rl-conds' }, h('legend', {}, title), hint ? h('div', { class: 'small muted' }, hint) : null,
        list.map((c, i) => h('div', { class: 'rl-cond' }, input(c, 'field', { list: listId, placeholder: 'field', 'aria-label': `${title} field ${i + 1}` }),
          h('select', { 'aria-label': `${title} operator ${i + 1}`, onchange: (e) => { c.op = e.target.value; redraw(); } }, ops.map((o) => h('option', { value: o.op, selected: c.op === o.op }, o.label))),
          M.NO_VALUE_OPS.includes(c.op) ? h('span', { class: 'muted small' }, 'no value') : input(c, 'value', { placeholder: ['in', 'cidr', 'not_cidr'].includes(c.op) ? 'values separated by commas' : 'value', 'aria-label': `${title} value ${i + 1}` }),
          h('button', { type: 'button', class: 'mini-btn', 'aria-label': 'Remove condition', onclick: () => { list.splice(i, 1); redraw(); } }, '✕'))),
        h('button', { type: 'button', class: 'mini-btn', onclick: () => { list.push({ field: '', op: 'equals', value: '' }); redraw(); } }, '+ condition'));
      return wrap;
    };
    const fam = h('fieldset', { class: 'rl-families' }, h('legend', {}, 'Event types (required)'), (catalog ? catalog.families : []).map((x) => h('label', { class: 'row' }, h('input', { type: 'checkbox', checked: form.families.includes(x), onchange: (e) => { form.families = e.target.checked ? [...form.families, x] : form.families.filter((y) => y !== x); redraw(); } }), x, h('span', { class: 'dim small' }, catalog.events_7d ? `${num(catalog.events_7d[x] || 0)} in 7 d` : ''))));
    return h('div', {}, datalist,
      h('label', { class: 'fl' }, 'Name (the alert title)', input(form, 'name', { maxlength: '120' })), h('label', { class: 'fl' }, 'Description', area(form, 'description', { maxlength: '1000', rows: '2' })),
      h('label', { class: 'fl' }, 'Severity (required, chosen by you)', h('select', { onchange: (e) => { form.severity = e.target.value === '' ? '' : Number(e.target.value); } }, [...M.SEVERITY_LEVELS, ...(form.severity !== '' && !M.SEVERITY_LEVELS.some(([v]) => v === form.severity) ? [[form.severity, `Level ${form.severity}`]] : [])].map(([v, l]) => h('option', { value: v, selected: form.severity === v }, l)))),
      fam, conds(form.all, 'All of these must hold'), conds(form.any, 'At least one of these (optional)'),
      form.exclude.map((g, i) => h('div', {}, conds(g, `Exclusion ${i + 1}`, 'The event is ignored when every condition here holds.'), h('button', { type: 'button', class: 'mini-btn', onclick: () => { form.exclude.splice(i, 1); redraw(); } }, `Remove exclusion ${i + 1}`))),
      h('button', { type: 'button', class: 'mini-btn', onclick: () => { form.exclude.push([{ field: '', op: 'equals', value: '' }]); redraw(); } }, '+ exclusion'),
      h('fieldset', {}, h('legend', {}, 'Threshold and grouping'), h('label', { class: 'row' }, h('input', { type: 'checkbox', checked: form.useThreshold, onchange: (e) => { form.useThreshold = e.target.checked; redraw(); } }), 'Alert only after several matching events'),
        form.useThreshold ? h('div', { class: 'rl-cond' }, h('label', {}, 'Count', input(form, 'count', { type: 'number', min: '2', max: '1000' })), h('label', {}, 'Within seconds', input(form, 'window_s', { type: 'number', min: '10', max: '86400' })), h('label', {}, 'Counted per (up to 3 fields)', input(form, 'group_by', { list: listId, placeholder: 'asset_id, user' }))) : null),
      h('label', { class: 'fl' }, 'ATT&CK technique ids (optional)', input(form, 'mitre', { placeholder: 'T1110' })), h('label', { class: 'fl' }, 'Groups (optional)', input(form, 'groups', { placeholder: 'k8s, local' })),
      h('label', { class: 'fl' }, 'Response recommendation (shown with the alert; nothing is run)', area(form, 'recommendation', { maxlength: '1000', rows: '2' })));
  }

  function raw() {
    const t = h('textarea', { class: 'mono rl-code', rows: '20', spellcheck: 'false', 'aria-label': d.kind === 'wazuh' ? 'Wazuh rule XML' : 'Rule JSON', oninput: (e) => { d.content = e.target.value; } }); t.value = d.content; return t;
  }

  // sample events: for drafting with the model, found with the same search as Threat Hunting
  function samples() {
    const q = h('input', { type: 'search', placeholder: 'e.g. family:k8s.audit and message:secrets', 'aria-label': 'Search sample events' }); const found = h('div', {});
    const chosen = h('div', { class: 'small' }, `${d.events.length} sample event(s) selected (at most 4)`);
    const search = async () => {
      busy(found, 'Searching the last 24 hours…');
      try {
        const r = await api('/discover' + qs({ index: 'events', range: '24h', q: q.value, limit: 8 }));
        put(found, r.rows.length ? r.rows.map((x) => h('label', { class: 'row small' }, h('input', { type: 'checkbox', checked: d.events.includes(x._id), onchange: (e) => { d.events = e.target.checked ? [...d.events, x._id].slice(-4) : d.events.filter((y) => y !== x._id); chosen.textContent = `${d.events.length} sample event(s) selected (at most 4)`; } }), `${x.ts || ''} ${x.hostname || ''} ${(x.message || x.rule_description || '').slice(0, 120)}`)) : h('div', { class: 'muted' }, 'No event found.'));
      } catch (e) { fail(found, e); }
    };
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); search(); } });
    return h('div', {}, h('div', { class: 'row' }, q, h('button', { type: 'button', onclick: search }, 'Find events')), chosen, found);
  }

  function assist() {
    if (!UI.can('ai')) return null;
    const status = h('div', { class: 'small muted' }, 'Checking the local model…');
    api('/rules/ai/status').then((s) => put(status, s.state === 'ready' ? `Local model ready: ${s.model}. Drafts are suggestions only.` : `${s.message} Writing, testing and saving rules work without it.`)).catch((e) => put(status, 'The model check failed: ' + e.message));
    const ask = h('button', { type: 'button' }, 'Suggest a draft');
    ask.addEventListener('click', async () => {
      ask.disabled = true; busy(aiOut, 'Asking the local model. On a CPU this can take a few minutes; your rule is not changed.');
      try {
        const a = await post('/rules/ai', { task: d.kind === 'wazuh' ? 'draft_wazuh' : 'draft_custom', description: d.request, event_ids: d.events });
        if (a.status !== 'ok') put(aiOut, h('div', { class: 'notice', role: 'alert' }, a.error));
        else put(aiOut, h('div', { class: 'rl-ai' }, h('span', { class: 'badge b-medium' }, 'AI-generated draft · not saved'), h('p', { class: 'small muted' }, a.disclaimer), a.result.rationale ? h('p', {}, a.result.rationale) : null, lines(a.result.notes),
          a.dropped.length ? h('details', {}, h('summary', {}, `${a.dropped.length} suggestion(s) removed by the checks`), lines(a.dropped)) : null, pre(a.result.content),
          a.validation ? h('div', {}, h('h4', {}, 'Engine validation of this draft'), validationView(a.validation)) : h('div', { class: 'notice' }, 'The rule engine could not validate the draft.'),
          h('button', { type: 'button', onclick: () => { if (d.kind === 'wazuh') d.content = a.result.content; else { const x = M.fromDocument(a.result.content); if (x.form) { d.form = x.form; d.json = false; } else { d.json = true; d.content = a.result.content; } } put(result); redraw(); toast('Draft copied into the editor. Nothing is saved yet.'); } }, 'Replace the editor content with this draft')));
      } catch (e) { fail(aiOut, e); }
      ask.disabled = false;
    });
    return h('div', { class: 'rl-aibox' }, h('h4', {}, 'AI help (optional, advisory)'), status,
      h('label', { class: 'fl' }, 'What should the rule detect?', area(d, 'request', { maxlength: '600', rows: '2' })),
      h('details', { open: d.events.length ? true : null }, h('summary', {}, 'Sample events (required for a Wazuh draft)'), samples()), h('div', { class: 'row' }, ask), aiOut,
      aiHelp([['Explain what is in the editor', () => ({ task: 'explain', kind: d.kind, content: content(), uid: d.uid || undefined })], ['Review what is in the editor', () => ({ task: 'review', kind: d.kind, content: content(), uid: d.uid || undefined })]]));
  }

  const range = h('select', { 'aria-label': 'Preview window', onchange: (e) => { d.range = e.target.value; } }, ['1h', '6h', '24h', '7d', '30d'].map((x) => h('option', { value: x, selected: (d.range || '24h') === x }, 'last ' + x)));
  const run = async (button, fn) => { button.disabled = true; try { await fn(); } catch (e) { fail(result, e); } button.disabled = false; };
  const validateBtn = h('button', { type: 'button' }, 'Validate');
  validateBtn.addEventListener('click', () => run(validateBtn, async () => { busy(result, 'Validating…'); const v = await post('/rules/validate', { kind: d.kind, content: content(), uid: d.uid || undefined }); put(result, v.problem ? h('div', { class: 'notice' }, v.problem) : null, validationView(v)); }));
  const previewBtn = h('button', { type: 'button' }, 'Test on stored events');
  previewBtn.addEventListener('click', () => run(previewBtn, async () => {
    const pasted = d.kind === 'wazuh' && (d.lines || '').trim() ? d.lines.split('\n').filter((l) => l.trim()) : undefined;
    busy(result, pasted ? 'Testing the pasted lines…' : 'Testing on stored events. The rule is not enabled.'); put(result, previewView(await post('/rules/preview', { kind: d.kind, content: content(), uid: d.uid || undefined, range: d.range || '24h', lines: pasted })));
  }));
  const saveBtn = h('button', { type: 'button', class: 'primary' }, d.uid ? 'Save new version' : 'Save as draft');
  saveBtn.addEventListener('click', () => run(saveBtn, async () => {
    const r = await post(d.uid ? `/rules/${encodeURIComponent(d.uid)}/update` : '/rules', { kind: d.kind, content: content(), folder: d.folder, expected_revision: d.revision });
    toast(r.note || 'Saved. Nothing was enabled.'); DRAFT = null; OPEN_NEXT = r.uid; UI.go('rules', { tab: 'rules', source: r.uid.split(':')[0] });
  }));

  function redraw() {
    const toggle = d.kind === 'custom' ? h('button', { type: 'button', class: 'mini-btn', onclick: () => {
      if (!d.json) { d.content = content(); d.json = true; } else { const x = M.fromDocument(d.content); if (!x.form) { put(result, h('div', { class: 'notice', role: 'alert' }, x.error)); return; } d.form = x.form; d.json = false; }
      redraw();
    } }, d.json ? 'Guided form' : 'View as JSON') : null;
    put(body, d.source && d.source.status === 'enabled' ? h('div', { class: 'notice' }, `Version ${d.source.active_version} is running. Saving creates a new version that waits until you activate it.`) : null,
      h('div', { class: 'row' }, h('b', {}, d.kind === 'wazuh' ? 'Wazuh rule (native XML)' : 'Custom rule'), toggle),
      d.kind === 'custom' && !d.json ? guided() : raw(),
      d.kind === 'wazuh' ? h('details', {}, h('summary', {}, 'Test on pasted log lines instead of stored events'), area(d, 'lines', { rows: '4', class: 'mono rl-code', placeholder: 'one raw log line per row', 'aria-label': 'Log lines to test' })) : null,
      h('label', { class: 'fl' }, 'Folder (optional label)', input(d, 'folder', { maxlength: '60' })));
  }
  redraw();
  put(host, h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => { DRAFT = null; UI.go('rules', {}); } }, '← Back to rules'), h('h3', {}, d.uid ? `Edit ${d.uid}` : d.kind === 'wazuh' ? 'New Wazuh rule' : 'New custom rule')),
    h('div', { class: 'rl-editor' }, h('div', {}, body, h('div', { class: 'row rl-editor-actions' }, validateBtn, previewBtn, range, saveBtn), h('p', { class: 'small muted' }, 'Saving never activates a rule. Enable it from its page after testing.'), result), h('div', {}, assist())));
  if (!catalog) api('/rules/fields').then((c) => { if (DRAFT !== d) return; d.catalog = catalog = c; if (d.kind === 'custom' && !d.json) redraw(); if (c.note) put(result, h('div', { class: 'notice' }, c.note)); }).catch((e) => put(result, h('div', { class: 'notice', role: 'alert' }, 'The list of fields could not be loaded: ' + e.message)));
}
