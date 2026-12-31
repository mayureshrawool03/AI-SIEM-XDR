// Response channel pages (docs/response-channel-design.md, docs/responder.md): the status of the channel and its responders, the dispatch dialog for an APPROVED host-triage action, and the command
// state with the results the host sent back. Text nodes only: a command line, a user name or a file name from a host is never interpreted as markup.
// This file only asks the API to do things. Whether a command is allowed is decided by the signer (approval, four eyes, ledger), ingest and the host's own responder.
import { h, api, table, section, empty, errBox, ftime, modal, toast, kv } from './lib.js';
import * as X from './respcmd.js';

const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const ALL = Object.keys(X.SECTIONS);
const SHOW = 200;                       // rows drawn per section: a host can send thousands and the page must stay usable

/** the panel under the Response Actions table: is sending on, is the signer up, who can be commanded, and (for dispatch holders) how to enrol a responder */
export function responseChannelPanel(ui) {
  const body = h('div', {});
  section(body, async () => {
    const [chan, resp] = await Promise.all([api('/response/channel'), ui.can('admin') ? api('/response/responders').catch((e) => ({ error: e })) : Promise.resolve(null)]);
    return { chan, resp };
  }, ({ chan, resp }) => {
    const [tone, headline, details] = X.channelSummary(chan);
    return h('div', {},
      h('div', { class: 'notice' + (tone === 'warn' ? ' warn' : ''), role: 'status' }, h('b', {}, headline), details.map((t) => h('div', { class: 'small' }, t))),
      h('p', { class: 'muted small' }, 'A responder is a small optional program on a host you chose. It only collects read-only triage (processes, connections, logins, scheduled jobs, account names, SSH key fingerprints, temporary-file names) after a person approved it and a different person sent it. It changes nothing on the host, and it does nothing unless that host\'s own configuration enables it.'),
      resp && resp.error ? h('div', { class: 'muted small' }, 'The responder list is not available: ' + (resp.error.message || resp.error)) : null,
      resp && resp.responders ? (resp.responders.length ? table([{ label: 'Host', render: (r) => h('div', {}, h('b', {}, r.hostname || r.asset_id), h('div', { class: 'mono small' }, r.asset_id)) }, { label: 'Responder', render: (r) => h('span', { class: 'mono small' }, r.agent_id) },
        { label: 'State', render: (r) => h('span', { class: 'badge ' + (r.revoked ? 'b-muted' : r.online ? 'b-ok' : 'b-high') }, r.revoked ? 'revoked' : r.online ? 'online' : 'not seen recently') }, { label: 'Last seen', render: (r) => (r.last_seen ? ftime(new Date(r.last_seen * 1000).toISOString()) : '—') }, { label: 'Version', key: 'version' }], resp.responders)
        : empty('No responder is enrolled.', 'Nothing can be sent to a host until one is.')) : null,
      ui.can('dispatch_response') ? h('div', { class: 'row' }, h('button', { onclick: () => enrolModal(ui) }, 'Enrol a responder for a host…')) : h('div', { class: 'muted small' }, 'Enrolling a responder needs the dispatch permission.'));
  });
  return h('div', { class: 'panel' }, h('h3', {}, 'Host responders (read-only triage)'), body);
}

function enrolModal(ui) {
  modal('Enrol a responder', (b, close) => {
    const asset = h('input', { 'aria-label': 'Host asset id', placeholder: 'asset id of the host, e.g. ag-1a2b3c4d5e6f', autocomplete: 'off' });
    const conf = h('input', { 'aria-label': 'Type the asset id again', placeholder: 'type it again to confirm', autocomplete: 'off' });
    const hours = h('input', { type: 'number', min: 1, max: 24, value: 4, 'aria-label': 'Hours the token stays valid' });
    const err = h('div', { class: 'state err', role: 'alert' }); const out = h('div', {});
    const go = h('button', { class: 'primary', onclick: async () => {
      err.textContent = '';
      try {
        const r = await api('/response/responders/token', { method: 'POST', body: { asset_id: asset.value.trim(), confirm: conf.value.trim(), ttl_hours: Number(hours.value) } });
        put(out, h('div', { class: 'notice' }, 'Shown once. Copy it now.'), h('label', { class: 'fl' }, 'Single-use token (for ' + (r.hostname || r.asset_id) + ')', h('input', { readonly: true, value: r.token, class: 'mono', onclick: (e) => e.target.select() })),
          h('label', { class: 'fl' }, 'On the host, as root', h('input', { readonly: true, value: X.installLine(r.token), class: 'mono', onclick: (e) => e.target.select() })),
          h('p', { class: 'muted small' }, 'The token enrols ONE responder for THAT host, once. The host\'s responder configuration (the signer\'s public key, and whether triage is enabled at all) is set by whoever manages the host: nothing here can change it.'));
        go.disabled = true; toast('Token created (audited)');
      } catch (e) { err.textContent = X.dispatchText(e.code, e.message); }
    } }, 'Create token');
    put(b, h('p', {}, 'Creates a single-use enrolment token for the responder of ONE host. It does not install anything and does not enable anything.'), h('label', { class: 'fl' }, 'Host', asset), h('label', { class: 'fl' }, 'Confirm', conf), h('label', { class: 'fl' }, 'Valid for (hours, 1-24)', hours), err, out, h('div', { class: 'row' }, go, h('button', { onclick: close }, 'Close')));
  });
}

/** the dialog that sends an APPROVED triage action to its host */
export function dispatchModal(x, ui) {
  modal('Send host triage to ' + (x.hostname || x.target), (b, close) => {
    const picks = ALL.map((s) => [s, h('input', { type: 'checkbox', checked: true, 'aria-label': X.sectionMeta(s).title })]);
    const typed = h('input', { 'aria-label': 'Type the host id to confirm', placeholder: x.target, autocomplete: 'off' });
    const err = h('div', { class: 'state err', role: 'alert' });
    const send = h('button', { class: 'primary', disabled: true, onclick: async () => {
      const f = check(); if (!f.ok) return;
      send.disabled = true; err.textContent = '';
      try { const r = await api(`/response/actions/${x.action_id}/dispatch`, { method: 'POST', body: f.body }); toast('Sent to the queue'); close(); ui.render(); if (r.command) setTimeout(() => commandModal({ ...x, status: 'dispatched' }, ui), 300); }
      catch (e) { err.textContent = X.dispatchText(e.code, e.message); send.disabled = false; }
    } }, 'Send to the host');
    const check = () => { const f = X.dispatchForm(x, typed.value.trim(), picks.filter(([, i]) => i.checked).map(([s]) => s), ALL); send.disabled = !f.ok; return f; };
    for (const [, i] of picks) i.addEventListener('change', check); typed.addEventListener('input', check);
    put(b, kv({ Action: 'Host triage (read-only)', Host: h('b', { class: 'mono' }, x.target), Requested: `${x.requested_by}`, Approved: x.decided_by || '—', Reason: x.reason }),
      h('div', { class: 'notice', role: 'note' }, h('b', {}, 'What will happen. '), 'The signer re-checks the approval and signs ONE command for this host, valid for 5 minutes and usable once. The host\'s responder verifies it with its own configuration and, only if triage is enabled there, collects the sections below and sends them back. ', h('b', {}, 'Nothing on the host is changed. '), 'No file contents, password hashes or private keys are collected.'),
      h('fieldset', {}, h('legend', {}, 'Sections to collect'), ALL.map((s) => h('div', { style: { margin: '6px 0' } }, h('label', { class: 'row' }, picks.find(([n]) => n === s)[1], h('b', {}, X.sectionMeta(s).title)), h('div', { class: 'muted small', style: { marginLeft: '26px' } }, X.sectionMeta(s).note)))),
      h('label', { class: 'fl' }, 'Type the host id to confirm', typed), err, h('div', { class: 'row' }, send, h('button', { onclick: close }, 'Cancel')));
  });
}

/** the state of a dispatched action's command, and (for people who may see it) what the host sent back */
export function commandModal(x, ui) {
  modal('Host triage: ' + (x.hostname || x.target), (b, close) => {
    const box0 = b.closest('.modal'); if (box0) { box0.style.width = 'min(1180px, 96vw)'; box0.style.maxWidth = '96vw'; }          // the tables are wide: use the room
    const box = h('div', {}); put(b, box, h('div', { class: 'row' }, h('button', { onclick: () => draw() }, 'Refresh'), h('button', { onclick: close }, 'Close')));
    const draw = async () => {
      box.replaceChildren(h('div', { class: 'loading', role: 'status' }, 'Reading…'));
      let d;
      try { d = await (ui.can('investigate') ? api(`/response/actions/${x.action_id}/results`) : api(`/response/actions/${x.action_id}/command`)); } catch (e) { return put(box, errBox(e, draw)); }
      const c = d.command;
      if (!c) return put(box, empty('This action was never sent to a host.', d.note || ''));
      const [label, cls, text] = X.stateInfo(c.state);
      put(box,
        h('div', { class: 'row' }, h('span', { class: 'badge ' + cls }, label), h('span', { class: 'muted small mono' }, 'command ' + c.cmd_id.slice(0, 8)), X.isOpen(c.state) ? h('span', { class: 'muted small' }, `expires in ${X.secondsLeft(c.not_after, Date.now())} s unless fetched`) : null),
        h('p', {}, text), c.reason ? h('div', { class: 'notice', role: 'status' }, X.rejectText(c.reason)) : null, c.detail ? h('div', { class: 'muted small' }, c.detail) : null,
        kv({ 'Requested by': c.requested_by, 'Approved by': c.approved_by, 'Sent by': c.dispatched_by, Host: c.asset_id, Responder: h('span', { class: 'mono small' }, c.agent_id) }),
        d.results ? results(d) : (ui.can('investigate') ? null : h('div', { class: 'muted small' }, 'Seeing the collected data needs the investigate permission.')));
    };
    draw();
  });
}

function results(d) {
  if (!d.results.length) return h('div', {}, h('h4', {}, 'Results'), empty('Nothing has arrived yet.', d.command && X.isOpen(d.command.state) ? 'It arrives as the host works; refresh in a moment.' : ''), (d.notes || []).map((t) => h('div', { class: 'notice' }, t)));
  return h('div', {}, h('h4', {}, 'What the host sent'), (d.notes || []).map((t) => h('div', { class: 'notice', role: 'status' }, t)),
    d.results.map((s) => { const m = X.sectionMeta(s.section); return h('details', { open: s.section === d.results[0].section },
      h('summary', {}, h('b', {}, m.title), ' ', h('span', { class: s.complete && !s.truncated ? 'muted small' : 'small' }, X.sectionStatus(s))),
      h('div', { class: 'muted small' }, m.note + (X.hostNote(s.note) ? ' ' + X.hostNote(s.note) : '')),
      s.rows.length ? h('div', { style: { overflowX: 'auto' } }, table(m.cols.map(([k, l]) => ({ label: l, render: (r) => h('span', { class: 'mono small', title: X.cell(r[k]) }, X.cell(r[k])) })), s.rows.slice(0, SHOW)), s.rows.length > SHOW ? h('div', { class: 'muted small' }, `Showing the first ${SHOW} of ${s.rows.length} rows.`) : null) : empty('Nothing found in this section.')); }));
}
