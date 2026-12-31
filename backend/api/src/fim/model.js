'use strict';
// Integrity Monitoring (docs/integrity-monitoring.md): what can honestly be said about monitoring and about one file change. Pure.
//  * No state means "verified" or "intact". Missing data is a state of its own and never reads as "nothing changed".
//  * The platform has hashes and metadata only, and no source of change approvals: a change is "unknown" until a person records "approved" or "unexplained".
const M = require('../recommend/model');
const { clip, plural } = M;

const OFFLINE_MIN = 15;
const MIN_STALE_S = 900;
const STATES = {
  reporting: ['Scans reporting', 'The agent reported a recent, complete scan. It shows what that scan could see; it does not prove the files are unchanged between scans or outside the monitored paths.'],
  incomplete: ['Scan incomplete', 'The last scan could not check everything.'],
  stale: ['Check is stale', 'No scan has been reported for much longer than the scan interval.'],
  agent_offline: ['Agent not reporting', `No heartbeat for more than ${OFFLINE_MIN} minutes: changes made now would not be seen.`],
  disabled: ['Monitoring disabled', 'The agent reports that file integrity monitoring is not enabled.'],
  not_reported: ['Scan status not reported', 'The agent does not report its scans (older than 1.4, or no scan has finished). Stored changes are shown, but when the last check happened is not known.'],
  unavailable: ['Status unavailable', 'The agent status could not be read.'],
};
const ageS = (iso, now) => { const t = Date.parse(iso || ''); return Number.isFinite(t) ? (now - t) / 1000 : null; };

/** input: { heartbeat: iso, status: agent_status row or null, statusAvailable, now } -> { state, label, why, last_scan, interval_s, paths: [...], problems: [...] } */
function monitorState({ heartbeat, status, statusAvailable = true, now = Date.now() }) {
  let fim = null; try { fim = status && status.stats ? JSON.parse(status.stats).fim || null : null; } catch { fim = null; }
  const lastScan = fim && fim.last_scan_ts ? new Date(fim.last_scan_ts * 1000).toISOString() : '';
  const out = (state, extra = '') => ({ state, label: STATES[state][0], why: [STATES[state][1], extra].filter(Boolean).join(' '), last_scan: lastScan, interval_s: (fim && fim.interval_s) || null, files_checked: fim ? fim.files ?? null : null,
    paths: fim ? (fim.roots || []).map((r) => ({ path: r.path, state: r.state, files: r.files })) : [], problems: problems(fim), notes: notes(fim) });
  if (!statusAvailable) return out('unavailable');
  const hb = [heartbeat, status && status.reported_ts].filter(Boolean).sort().pop() || '';
  const quiet = ageS(hb, now);
  if (quiet === null) return out('agent_offline', 'No heartbeat is stored for this host.');
  if (quiet > OFFLINE_MIN * 60) return out('agent_offline');
  if (status && Number(status.has_collectors) && !(status.collectors || []).includes('fim')) return out('disabled');
  if (!fim || !lastScan) return out('not_reported');
  const limit = Math.max(3 * (fim.interval_s || 0), MIN_STALE_S);
  if (ageS(lastScan, now) > limit) return out('stale', `The last scan was reported more than ${Math.round(limit / 60)} minutes ago.`);
  return out(problems(fim).length ? 'incomplete' : 'reporting');
}
function problems(fim) {
  if (!fim) return [];
  const list = [];
  if (fim.truncated) list.push(`The file limit (${fim.max_files}) was reached: files beyond it were not checked.`);
  if (fim.unreadable) list.push(`${plural(fim.unreadable, 'folder')} could not be read${(fim.unreadable_examples || []).length ? ': ' + fim.unreadable_examples.slice(0, 3).map((x) => clip(x, 120)).join(', ') : ''}.`);
  for (const r of fim.roots || []) if (r.state === 'unreadable') list.push(`Monitored path ${clip(r.path, 160)} cannot be read.`);
  if (nothingThere(fim)) list.push('None of the monitored paths exists on the host, so nothing was checked. Check the paths in the agent configuration.');
  if (fim.unhashed) list.push(`${plural(fim.unhashed, 'file')} without a content hash (too large or unreadable): only metadata is compared.`);
  return list;
}
const nothingThere = (fim) => (fim.roots || []).length > 0 && fim.roots.every((r) => r.state === 'missing');
/** worth knowing, but not a gap in the scan: there is nothing at an absent path to check. The agent reports files removed from it as deleted, and files appearing there later as created. */
function notes(fim) {
  if (!fim || nothingThere(fim)) return [];
  return (fim.roots || []).filter((r) => r.state === 'missing').map((r) => `Not present on this host: ${clip(r.path, 160)}. It is looked for on every scan.`);
}

const FIELDS = [['content (SHA-256)', 'sha256'], ['size', 'size'], ['permissions', 'mode'], ['owner', 'owner']];
const val = (row, side, key) => { const v = row[`${side}_${key}`]; return v === undefined || v === null || v === '' || Number(v) === -1 ? '' : String(v); };
/** what this change record shows: previous observation -> new observation */
function observed(c) {
  if (c.change_type === 'created') return [`The file appeared${val(c, 'new', 'mode') ? ` with permissions ${val(c, 'new', 'mode')}` : ''}${val(c, 'new', 'owner') ? ` and owner ${val(c, 'new', 'owner')}` : ''}.`];
  if (c.change_type === 'deleted') return ['The file is no longer there.'];
  const out = FIELDS.filter(([, k]) => val(c, 'old', k) !== val(c, 'new', k)).map(([label, k]) => (k === 'sha256' ? 'The content changed (the SHA-256 differs).' : `${label}: ${val(c, 'old', k) || 'not recorded'} -> ${val(c, 'new', k) || 'not recorded'}`));
  return out.length ? out : [val(c, 'new', 'sha256') ? 'No difference in hash, size, permissions or owner is recorded (for example only the modification time).' : 'No content hash is stored for this file, so a content change cannot be shown.'];
}
/** compares the state after this change with the first baseline record of the path */
function againstBaseline(change, baseline) {
  if (!baseline) return { state: 'no_baseline', label: 'No baseline record', text: change.change_type === 'created' ? 'No baseline record is stored for this path. The file may have been created after the first scan, or the record may have aged out of retention.' : 'No baseline record is stored for this path (it may have aged out of retention), so there is no expected value to compare with. This is not a sign that the file is as it should be.', differences: [] };
  if (change.change_type === 'deleted') return { state: 'differs', label: 'Differs from baseline', text: 'The baseline records this file; it is now gone.', differences: ['file missing'] };
  const differences = []; let blind = false;
  for (const [label, k] of FIELDS) { const a = val(baseline, 'new', k), b = val(change, 'new', k); if (k === 'sha256' && (!a || !b)) { blind = true; continue; } if (a !== b) differences.push(k === 'sha256' ? 'content (SHA-256)' : `${label}: expected ${a || 'not recorded'}, observed ${b || 'not recorded'}`); }
  if (differences.length) return { state: 'differs', label: 'Differs from baseline', text: 'The observed values are not the ones in the first baseline record.', differences };
  if (blind) return { state: 'cannot_compare', label: 'Cannot compare content', text: 'A content hash is missing on one side, so only size, permissions and owner were compared (they match).', differences };
  return { state: 'matches', label: 'Matches baseline', text: 'Hash, size, permissions and owner equal the first baseline record. The baseline is what was there at first scan, which is not proof that it was good.', differences };
}

const REVIEW = { approved: ['Approved', 'A person recorded that this change was expected.'], unexplained: ['Unexplained', 'A person looked and found no explanation.'], unknown: ['Not reviewed (unknown)', 'Nobody has recorded whether this change was expected. The platform has no source of change approvals.'] };
const reviewOf = (status) => (REVIEW[status] ? status : 'unknown');

const SENSITIVE = [[/(^|\/)(passwd|shadow|group|gshadow)$|\/pam\.d\/|sudoers/i, 'It controls accounts, authentication or privileges: also check for new accounts, keys and sudo rules.'], [/\/ssh\/|authorized_keys/i, 'It affects remote access: also check SSH keys and recent sign-ins.'], [/cron|systemd|LaunchDaemons|LaunchAgents|\\Tasks\\|Startup/i, 'It can start programs automatically: also check what it launches.'], [/hosts$/i, 'It can redirect network names: check the new entries.']];
/** advisory steps; nothing is ever reverted or changed by the platform */
function guidance(c, baselineCmp, alerts) {
  const hint = (SENSITIVE.find(([re]) => re.test(c.path)) || [])[1];
  const investigate = [`Compare the change time with approved change tickets, package updates and deployments on this host.`, c.attribution === 'owner_only' || !c.process ? 'The modifying user and process are not recorded (the file owner is not proof of who changed it): check the host\'s own audit and authentication logs around this time.' : `Check what the recorded process ${clip(c.process, 80)} did around this time.`,
    c.change_type === 'deleted' ? 'Find out whether the file was removed on purpose and what depended on it.' : 'On the host, review the current file and compare it with a known-good copy. KAVACH stores no file contents, so it cannot show what changed inside.', ...(hint ? [hint] : []), ...(alerts.length ? ['Read the related alerts and any incident they belong to.'] : [])];
  const recover = ['Preserve a copy of the current file and its metadata before changing anything.', baselineCmp.state === 'no_baseline' ? 'No baseline is stored: take the expected version from your configuration management, the package, or a backup you trust.' : 'Restore from a source you trust (configuration management, the signed package, or a verified backup). The baseline here is only a hash: the platform cannot restore a file.',
    'After a restore, wait for the next scan and compare the new hash and metadata with the expected ones.', 'If the change cannot be explained, treat the host as possibly compromised and follow your incident process. Response requests are made from the related alert; nothing is carried out automatically.'];
  return { investigate, recover };
}

module.exports = { monitorState, observed, againstBaseline, reviewOf, guidance, STATES, REVIEW, OFFLINE_MIN };
