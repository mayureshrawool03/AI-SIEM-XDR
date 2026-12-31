// Response channel in the console (docs/response-channel-design.md, docs/responder.md): the wording and the decisions, with no DOM so they are tested directly (test/respcmd.test.cjs).
// Nothing here decides anything about SAFETY: the signer, ingest and the host's responder do that. This file only explains what they said and refuses to offer a button that cannot work.

/** statuses the Response Actions table gains (merged into RA_BADGE / RA_LABEL in app.js) */
export const RA_BADGE_EXTRA = { dispatched: 'b-medium', failed: 'b-high' };
export const RA_LABEL_EXTRA = { dispatched: 'sent to the host', failed: 'failed (nothing more will run)' };

/** state of a COMMAND -> [short label, badge class, what it means and what to do] */
export const STATE = {
  signed: ['signed', 'b-medium', 'Signed, not yet in the queue.'],
  push_failed: ['not queued', 'b-high', 'The command was signed but could not be queued. Dispatch again within its time limit to retry the same command.'],
  queued: ['waiting for the host', 'b-medium', 'In the queue. The host\'s responder fetches it on its next poll (usually within a minute). It expires after 5 minutes if the host does not.'],
  delivered: ['with the host', 'b-medium', 'The host fetched it and is working. Results arrive as events.'],
  completed: ['done', 'b-ok', 'The host collected the triage and sent it back.'],
  rejected: ['refused by the host', 'b-high', 'The host\'s responder checked the command and refused it. Nothing was run. The reason is shown.'],
  failed: ['failed on the host', 'b-high', 'The responder started the command and it failed. Nothing was changed on the host.'],
  expired: ['expired', 'b-muted', 'Nobody fetched it in time (the responder may be offline). Nothing was run.'],
  no_result: ['no result', 'b-high', 'The host fetched it but no result came back. Check the responder on that host.'],
};
export const stateInfo = (s) => STATE[s] || [String(s || 'unknown'), 'b-muted', ''];
export const isOpen = (s) => ['signed', 'push_failed', 'queued', 'delivered'].includes(s);

/** the host's own reasons (a fixed list) */
export const REJECT_TEXT = {
  unknown_key: 'The command was signed with a key this host does not trust. Is the signer key in its responder configuration?',
  bad_signature: 'The signature did not verify. The command was changed, or signed by another key.',
  wrong_agent: 'The command was for another responder.',
  expired: 'The command had expired when the host looked at it. Check that the host\'s clock is right.',
  not_yet_valid: 'The host\'s clock is behind the signer\'s by more than a minute.',
  too_long_lived: 'The command lived longer than 5 minutes.',
  action_disabled: 'Triage is not enabled on this host: its responder\'s own configuration lists no enabled action. That is the default, and only the host\'s owner can change it.',
  bad_params: 'The host refused the requested sections (its configuration limits which are allowed).',
  replay: 'The host had already seen this command.',
  malformed: 'The command was not in the documented form.',
  unsupported: 'The responder collects from Linux hosts only.',
  error: 'The responder could not record the command (its state directory is not writable), so it ran nothing.',
};
export const rejectText = (r) => REJECT_TEXT[r] || (r ? 'Refused: ' + r : '');

/** what the signer or API said when a dispatch was refused -> a sentence a person can act on */
export const DISPATCH_TEXT = {
  dispatch_disabled: 'Dispatch is switched off on the server (RESPONSE_DISPATCH_ENABLED). Nothing was sent.',
  dispatcher_is_approver: 'You approved this action yourself. A different person with the dispatch permission must send it.',
  self_approved: 'The requester approved their own request, which the signer does not accept. Cancel it and request it again.',
  no_human_approval: 'The action was approved automatically, not by a person. Triage needs a person\'s approval.',
  not_approved: 'Only an approved action can be sent.',
  approval_stale: 'The approval is more than 24 hours old. Request the action again.',
  no_responder: 'No responder is registered for this host. Enrol one first (below), then try again.',
  already_dispatched: 'This action already has a command. An action is sent once: request it again if it is still needed.',
  rate_limited: 'Too many commands were signed recently. Wait a minute and try again.',
  signer_unreachable: 'The signer could not be reached. Nothing was sent.',
  queue_failed: 'The command was signed but could not be queued.',
  record_failed: 'The command was signed but could not be recorded, so it was not sent. Cancel this action and request it again.',
  action_not_supported: 'Only host triage can be sent to a host in this release.',
  bad_confirm: 'The host id you typed does not match.',
  bad_target: 'This action does not name exactly one host, so it cannot be sent. Request it again for a single host.',
};
export const dispatchText = (code, fallback) => DISPATCH_TEXT[code] || fallback || 'The command was not sent.';

/** which buttons a row of the Response Actions table gets for host triage. perms: ME.permissions, me: user name */
export function triageButtons(x, perms, me) {
  if (!x || x.action !== 'collect_triage') return { dispatch: false, view: false, why: '' };
  const has = (p) => (perms || []).includes(p);
  const dispatch = x.status === 'approved' && has('dispatch_response');
  const view = ['dispatched', 'completed', 'failed'].includes(x.status) && has('read');
  let why = '';
  if (x.status === 'approved' && !has('dispatch_response')) why = 'Approved. Sending it to the host needs the dispatch permission (a different person from the approver).';
  else if (dispatch && x.decided_by === me) why = 'You approved this one: a different person must send it.';
  return { dispatch, view, why };
}

export const SECTIONS = {
  processes: { title: 'Processes', note: 'Running processes. Command lines have secrets removed.', cols: [['pid', 'PID'], ['ppid', 'Parent'], ['user', 'User'], ['name', 'Name'], ['exe', 'Program'], ['cmdline', 'Command line'], ['started', 'Started']] },
  sockets: { title: 'Sockets', note: 'Listening and open connections with the process that holds them (blank when no process does).', cols: [['proto', 'Proto'], ['state', 'State'], ['local_ip', 'Local'], ['local_port', 'Port'], ['remote_ip', 'Remote'], ['remote_port', 'Port'], ['user', 'User'], ['process', 'Process'], ['pid', 'PID']] },
  logins: { title: 'Logins', note: 'Current sessions (utmp) and the last 50 logins (wtmp).', cols: [['source', 'Source'], ['user', 'User'], ['tty', 'Terminal'], ['host', 'From'], ['remote_ip', 'Address'], ['time', 'Time']] },
  scheduled: { title: 'Scheduled jobs', note: 'Cron jobs, systemd timer units and at jobs. Commands have secrets removed.', cols: [['kind', 'Kind'], ['user', 'User'], ['schedule', 'Schedule'], ['command', 'Command'], ['source', 'Where']] },
  accounts: { title: 'Accounts', note: 'Local accounts. Password hashes are never read.', cols: [['name', 'Name'], ['uid', 'UID'], ['uid_zero', 'UID 0'], ['login_shell', 'Can log in'], ['shell', 'Shell'], ['home', 'Home'], ['privileged_groups', 'Privileged groups']] },
  ssh_keys: { title: 'SSH keys', note: 'authorized_keys entries: the key itself is never sent, only its fingerprint.', cols: [['path', 'File'], ['key_type', 'Type'], ['fingerprint', 'Fingerprint'], ['comment', 'Comment'], ['options', 'Options'], ['has_forced_command', 'Forced command'], ['file_mode', 'Mode']] },
  tmp: { title: 'Temporary directories', note: 'Names, sizes and times in /tmp, /var/tmp and /dev/shm. No file contents.', cols: [['dir', 'Directory'], ['name', 'Name'], ['type', 'Type'], ['size', 'Size'], ['mode', 'Mode'], ['executable', 'Executable'], ['hidden', 'Hidden'], ['mtime', 'Changed']] },
};
export const sectionMeta = (s) => SECTIONS[s] || { title: s, note: '', cols: [] };

/** notes the responder attaches to a section that merely repeat what the console already says about it (kept in step with the collectors by a test in backend/tests/test_responder.py) */
export const STATIC_HOST_NOTES = ['password hashes are never read', 'keys are never sent', 'names, sizes and times only', 'job commands are shown'];
export const hostNote = (note) => { const n = String(note || '').trim(); return !n || STATIC_HOST_NOTES.some((p) => n.toLowerCase().startsWith(p)) ? '' : n; };

/** one cell as text (booleans in words, empty as a dash): never HTML */
export const cell = (v) => (v === true ? 'yes' : v === false ? 'no' : v === null || v === undefined || v === '' ? '—' : String(v));

/** the result of a section as a line of honest status */
export function sectionStatus(s) {
  const bits = [`${s.row_count} row${s.row_count === 1 ? '' : 's'}`];
  if (!s.complete) bits.push(`INCOMPLETE: ${s.received} of ${s.chunks} parts arrived`);
  if (s.truncated) bits.push(s.dropped_rows ? `${s.dropped_rows} row(s) were dropped to fit` : 'the host had more than it sent (its row cap)');
  return bits.join(' · ');
}

/** seconds left before a queued command expires (never negative) */
export const secondsLeft = (notAfter, nowMs) => Math.max(0, Math.floor(notAfter - nowMs / 1000));

/** the dispatch form -> { ok, problems, body }. The typed host id must equal the target EXACTLY; sections must be a non-empty subset. */
export function dispatchForm(action, typed, selected, all) {
  const problems = [];
  if (!action || action.action !== 'collect_triage') problems.push('Only host triage can be sent.');
  if (!action || action.status !== 'approved') problems.push('Only an approved action can be sent.');
  if (!action || typed !== action.target) problems.push('Type the host id exactly to confirm.');
  const sel = (all || []).filter((s) => (selected || []).includes(s));
  if (!sel.length) problems.push('Choose at least one section.');
  return { ok: problems.length === 0, problems, body: { confirm: typed, sections: sel } };
}

/** the line shown once, with the single-use token, for the person at the host */
export function installLine(token) {
  return `kavach_responder.py --config /etc/kavach-responder/config.json --enroll ${token}`;
}

/** channel status -> [tone, headline, details[]] */
export function channelSummary(c) {
  if (!c) return ['muted', 'Response channel status is not available.', []];
  const d = [];
  if (c.signer && !c.signer.configured) d.push('The API has no signer token configured.');
  else if (c.signer && !c.signer.reachable) d.push('The signer could not be reached.');
  if (c.responders === null || c.responders === undefined) d.push('The number of responders is unknown (the queue service could not be asked).');
  else d.push(`${c.responders} responder${c.responders === 1 ? '' : 's'} enrolled.`);
  if (!c.dispatch_enabled) return ['muted', 'Sending commands to hosts is switched off.', ['It is off by default (RESPONSE_DISPATCH_ENABLED). Requests, approvals and manual outcomes work as before.', ...d]];
  if (c.signer && (!c.signer.configured || !c.signer.reachable)) return ['warn', 'Sending is on, but the signer is not available.', d];
  if (c.signer && c.signer.reachable && c.signer.dispatch_enabled === false) return ['warn', 'Sending is on in the API but off in the signer.', ['Both must be on.', ...d]];
  return ['ok', 'Sending host triage is on.', d];
}
