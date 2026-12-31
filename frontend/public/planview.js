// One remediation plan beside its evidence and official sources, used for vulnerability and configuration findings. Every value is shown as text.
import { h, api, toast, errBox } from './lib.js';
import * as R from './remediation.js';
import { badge, card, muted, listOf, when } from './labels.js';
import { safeLink } from './recommendations.js';

const outside = (url, text) => (/^https:\/\//.test(url || '') ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, text) : h('span', {}, text));
const basisBadge = (b) => { const x = R.BASIS[b] || R.BASIS.general; return badge(x[0], x[1], x[2]); };

/** steps: the ordered plan. d.progress: what people marked. io.mark(step, state) records a mark */
export function planCard(steps, d, io, reload) {
  const p = d.progress || { steps: {}, saveable: false, save_note: '', note: '' };
  const err = h('div', { 'aria-live': 'polite' });
  const mark = (step, state) => async (e) => { e.currentTarget.disabled = true; try { await io.mark(step, state); toast('Recorded in the audit history'); reload(); } catch (x) { err.replaceChildren(errBox(x)); } };
  const controls = (s) => {
    const m = p.steps[s.id]; const can = d.can.triage && p.saveable;
    return h('div', { class: 'row rm-track' }, m ? badge(m.state === 'completed' ? 'b-medium' : 'b-low', R.markLabel(m.state), p.note) : badge('b-muted', 'Not marked'),
      m ? h('span', { class: 'muted small' }, `${m.user}, `, when(m.ts)) : null,
      can && (!m || m.state !== 'reviewed') ? h('button', { type: 'button', class: 'mini-btn', onclick: mark(s.id, 'reviewed') }, 'Mark reviewed') : null,
      can && (!m || m.state !== 'completed') ? h('button', { type: 'button', class: 'mini-btn', onclick: mark(s.id, 'completed') }, 'Mark completed') : null,
      can && m ? h('button', { type: 'button', class: 'mini-btn', onclick: mark(s.id, 'cleared') }, 'Clear') : null);
  };
  return card('Remediation plan, in order',
    h('div', { class: 'notice', role: 'note' }, 'Marking a step records what you did. It does not verify the system: a finding is shown as fixed only when later scan evidence shows it. KAVACH runs no command and changes nothing.'),
    !p.saveable && p.save_note ? muted('Steps cannot be marked: ' + p.save_note) : null, p.error ? h('div', { class: 'notice rc-warn' }, p.error) : null,
    h('ol', { class: 'rm-steps' }, steps.map((s) => h('li', {}, h('h4', {}, s.title), controls(s), s.items.map((i) => h('div', { class: 'rm-item' }, basisBadge(i.basis), ' ', i.text, ' ', (i.refs || []).filter(Boolean).map((r) => h('span', { class: 'tag' }, r)),
      i.command ? h('div', { class: 'rm-cmd' }, muted('Suggested command, for an administrator to review and run'), h('pre', {}, i.command), muted(i.command_note)) : null))))), err);
}

/** the official pages behind this finding: what was retrieved, when, which step each one supports, and any conflict */
export function sourcesCard(s, d, io, reload) {
  const err = h('div', { 'aria-live': 'polite' });
  const run = async (e) => { const b = e.currentTarget; b.disabled = true; b.textContent = 'Retrieving…'; try { const out = await io.retrieve(); const failed = out.results.filter((r) => r.status === 'failed'); toast(failed.length ? `${failed.length} page(s) could not be retrieved` : 'Official pages checked'); reload(); } catch (x) { err.replaceChildren(errBox(x)); b.disabled = false; b.textContent = 'Retrieve official pages'; } };
  const one = (x) => {
    const [tone, label] = R.sourceState(x);
    return h('li', { class: 'rm-source' }, h('div', { class: 'row' }, h('span', { class: 'tag' }, x.ref), badge(tone, label), x.stale ? badge('b-high', 'older than 30 days') : null, x.changed ? badge('b-high', 'page changed') : null),
      h('div', {}, outside(x.url, x.title)), h('dl', { class: 'kv' }, [['Publisher', x.publisher], ['Applies to', x.applies], ['Published or updated', x.updated ? `${x.updated}${x.updated_basis === 'http_header' ? ' (server header; may be a build date)' : ' (stated on the page)'}` : 'Not stated'], ['Retrieved', x.retrieved_ts ? when(x.retrieved_ts) : 'Not retrieved']].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      x.supports.length ? h('div', {}, h('b', { class: 'small' }, 'Supports:'), h('ul', { class: 'rc-list' }, x.supports.map((u) => h('li', {}, h('b', {}, R.stepLabel(u.step) + ': '), u.excerpt)))) : null,
      x.missing.length ? muted(`Wording not found for: ${[...new Set(x.missing.map((m) => R.stepLabel(m.step)))].join(', ')}`) : null,
      x.last_error ? muted('Latest retrieval failed: ' + x.last_error) : null);
  };
  return card('Official sources',
    muted('A source counts as support only after its page was retrieved and the quoted wording was found on it. Retrieved text is treated as untrusted and shown as quoted text.'),
    s.conflicts.length ? h('div', { class: 'notice rc-warn', role: 'alert' }, h('b', {}, 'Stale or conflicting guidance'), listOf(s.conflicts, '')) : null,
    !s.fetch_enabled ? h('div', { class: 'notice' }, 'Retrieving pages is switched off on this server, so nothing new can be checked. The findings and the general guidance work without it.') : null,
    s.sources.length ? h('ul', { class: 'rm-sources' }, s.sources.map(one)) : h('div', { class: 'notice' }, 'No authoritative source is registered or stored for this finding. The guidance above is general.'),
    s.sources.length && s.fetch_enabled && d.can.triage ? h('div', { class: 'row' }, h('button', { type: 'button', onclick: run }, 'Retrieve official pages'), h('span', { class: 'muted small' }, 'Only the page addresses are sent to those sites.')) : null, err);
}
export { outside, safeLink };
