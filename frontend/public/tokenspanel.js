// Enrollment tokens (Administration > Agents & enrollment): create one for one device or a limited group, see how far it is used, cancel it.
// A token is shown once, right after it is made. It is never stored by the console.
import { h, api, ApiError, table, pre, errBox, modal, toast, section, ftime } from './lib.js';
import * as T from './tokens.js';

const field = (label, input) => h('label', { class: 'tk-field' }, label, input);

export function tokenPanels() {
  const kind = h('select', { 'aria-label': 'Kind' }, h('option', {}, 'agent'), h('option', {}, 'collector'));
  const label = h('input', { placeholder: 'e.g. finance laptops', 'aria-label': 'Label', maxlength: 80 });
  const scope = h('input', { placeholder: 'e.g. container:', 'aria-label': 'Scope' });
  const devices = h('input', { type: 'number', min: 1, max: T.MAX_DEVICES, step: 1, value: '1', inputmode: 'numeric', 'aria-label': 'Number of devices' });
  const hours = h('select', { 'aria-label': 'Valid for' }, T.VALIDITY.map(([v, l]) => h('option', { value: v, selected: v === 24 }, l)));
  const scopeField = field('Scope (collectors only)', scope); scopeField.hidden = true;
  kind.addEventListener('change', () => { scopeField.hidden = kind.value !== 'collector'; });
  const result = h('div', { 'aria-live': 'polite' }); const list = h('div', {});
  let reload = () => {};

  async function create(body) {
    result.replaceChildren(h('div', { class: 'muted small' }, 'Creating…'));
    try {
      const r = await api('/admin/tokens', { method: 'POST', body });
      const uses = r.max_uses || body.max_uses;
      result.replaceChildren(
        h('p', {}, h('b', {}, 'Token (shown only now): '), `registers up to ${uses} device${uses === 1 ? '' : 's'}, valid ${T.validityText(r.expires_in_hours)}.`), pre(r.token),
        h('div', { class: 'row' }, h('button', { type: 'button', onclick: async () => { try { await navigator.clipboard.writeText(r.token); toast('Token copied'); } catch { toast('Copy failed: select the token and copy it by hand'); } } }, 'Copy token'), h('button', { type: 'button', onclick: () => result.replaceChildren() }, 'Hide')),
        h('div', { class: 'muted small' }, 'By hand: run the enrollment script on the device and paste the token when asked. Automated: give it to your rollout tool as a secret, in the SIEM_ENROLL_TOKEN environment variable. Never put it on a command line, in a chat or in a file in your repository.'));
      reload();
    } catch (e) { result.replaceChildren(errBox(e)); }
  }
  function submit() {
    const t = T.tokenRequest({ kind: kind.value, label: label.value, scope: scope.value, devices: devices.value, hours: hours.value });
    if (t.error) { result.replaceChildren(h('div', { class: 'notice tk-bad', role: 'alert' }, t.error)); return; }
    const warning = T.reviewText(t.body);
    if (!warning) { create(t.body); return; }
    modal('Create a token for several devices', (b, close) => b.replaceChildren(h('p', {}, warning),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: () => { close(); create(t.body); } }, `Create token for ${t.body.max_uses} devices`), h('button', { type: 'button', onclick: close }, 'Cancel'))));
  }
  const cancel = (t) => modal('Cancel this enrollment token', (b, close) => {
    const err = h('div', { role: 'alert' });
    b.replaceChildren(h('p', {}, h('b', {}, t.label || t.id), ` (used ${T.usedText(t)})`), h('p', {}, T.cancelText(t)), err,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'danger', onclick: async (e) => { e.target.disabled = true; try { await api(`/admin/tokens/${encodeURIComponent(t.id)}/revoke`, { method: 'POST' }); close(); toast('Token cancelled'); reload(); } catch (x) { e.target.disabled = false; err.replaceChildren(h('div', { class: 'notice tk-bad' }, 'Not cancelled: ' + x.message)); } } }, 'Cancel token'),
        h('button', { type: 'button', onclick: close }, 'Keep it')));
  });
  reload = section(list, () => api('/admin/tokens').catch((e) => { if (e.status === 401) throw e; throw new ApiError(e.status, T.listError(e)); }), (d) => (d.tokens.length ? h('div', {}, table([
    { label: 'Label', render: (t) => h('span', {}, t.label || h('span', { class: 'dim' }, 'No label'), h('div', { class: 'muted small mono' }, t.id)) }, { label: 'Type', key: 'kind' },
    { label: 'Devices used', render: (t) => T.usedText(t) }, { label: 'State', render: (t) => h('span', { class: 'badge ' + (T.STATE_TONE[t.state] || 'b-muted') }, T.STATE_LABEL[t.state] || t.state) },
    { label: 'Expires', render: (t) => (t.expires ? ftime(new Date(t.expires * 1000).toISOString()) : 'No expiry') }, { label: 'Registered with it', cls: 'wide', render: (t) => T.devicesText(t) },
    { label: '', render: (t) => (t.state === 'active' ? h('button', { type: 'button', class: 'danger', onclick: () => cancel(t) }, 'Cancel') : '') }], d.tokens),
    d.more ? h('div', { class: 'muted small' }, 'Only the 100 newest tokens are listed.') : null) : null), 'No enrollment token has been created yet.');

  return [
    h('div', { class: 'panel' }, h('h3', {}, 'Create enrollment token'), h('div', {},
      h('form', { class: 'tk-form', novalidate: true, onsubmit: (e) => { e.preventDefault(); submit(); } }, field('Type', kind), field('Label (optional)', label), scopeField, field(`Number of devices (1-${T.MAX_DEVICES})`, devices), field('Valid for', hours), h('button', { type: 'submit', class: 'primary' }, 'Create token')),
      result)),
    h('div', { class: 'panel' }, h('h3', {}, 'Enrollment tokens'), list),
  ];
}
