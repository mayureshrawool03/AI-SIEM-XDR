// Threat Intelligence: logic that needs no DOM (docs/threat-intel.md). URL filter state -> API query, what each state of the page means in words, the upload helpers, and the confirmation wording.
// Tested in frontend/test/ti.test.cjs. The server validates everything again: nothing here is a security boundary.
// Wording rule: the page never says "no threats" when it could only say "nothing was checked". The five states are different sentences: no feeds, no matches, no data to match against,
// a data source that could not be read, and matching that is not supported for a kind of data.

export const TYPE_OPTIONS = [['', 'All types'], ['ip', 'IP address'], ['domain', 'Domain'], ['hash', 'File hash']];
export const ALLOW_OPTIONS = [['', 'Hide allowlisted'], ['show', 'Show allowlisted'], ['only', 'Only allowlisted']];
export const PAGE_SIZES = [25, 50, 100];
export const SORTS = ['last_seen', 'first_seen', 'matches', 'confidence', 'assets'];
export const FORMAT_LABEL = { json: 'JSON', csv: 'CSV', text: 'Plain text' };
export const MAX_UPLOAD_CHARS = 2000000;
export const TYPE_LABEL = { ip: 'IP', domain: 'Domain', hash: 'Hash' };
export const SCOPE_NOTE = 'An allowlist entry applies to every asset. This application has no per-asset or per-tenant allowlist.';
export const NO_FETCH_NOTE = 'The console itself never downloads anything. An administrator either uploads indicators, or configures an automatic feed that the feeds-worker service downloads on a schedule (an address you approve, checked against internal and metadata addresses).';
export const COVERAGE_LIMIT = 'Matching covers data processed after an indicator is loaded, plus a look-back over the last day of stored events when new indicators arrive (matches only, no alerts): anything older is not re-scanned, and URLs, IPv6, SHA-1, DNS and proxy data are not matched. Zero matches is not proof that an asset is clean.';
// A value is hours (a number) or minutes ('5m'): below one hour the API takes interval_min (5-59), from one hour interval_h. The feeds-worker passes at most every 60 s, so 5 minutes is the shortest offered.
export const INTERVAL_OPTIONS = [['5m', 'Every 5 minutes'], [1, 'Every hour'], [6, 'Every 6 hours'], [12, 'Every 12 hours'], [24, 'Daily'], [48, 'Every 2 days'], [168, 'Weekly'], [720, 'Every 30 days']];
export const AUTH_HEADERS = ['Authorization', 'X-API-Key', 'Auth-Key', 'X-OTX-API-KEY', 'API-Key'];
export const TYPE_MODE_OPTIONS = [['auto', 'Detect from each line'], ['ip', 'IP addresses only'], ['domain', 'Domains only'], ['hash', 'File hashes only']];
export const SECRET_NOTE = 'A credential is never typed here and never shown. Put it in the Kubernetes secret siem-ti-feeds under the key you name below (for example TI_FEED_MYFEED); the console stores only that name.';
// What kind of thing each part of a match is. Never blurred: a feed claims something, the data shows something, and the match is the console\'s comparison of the two.
export const EVIDENCE_KINDS = {
  feed: { label: 'Feed indicator', note: 'What the feed claims. It comes from the feed, not from your systems.' },
  observed: { label: 'Observed evidence', note: 'A record your own systems produced (redacted). This is what was seen.' },
  match: { label: 'Derived match', note: 'The console found the feed\'s indicator inside that record. It is a lead to investigate, not a verdict.' },
};
export const FORMAT_HELP = {
  json: '{"feed": "name", "indicators": [{"type": "ip", "value": "203.0.113.7", "confidence": 80, "tags": ["c2"], "description": "…", "expires": "2027-01-01"}]}',
  csv: 'type,value,confidence,tags,description,expires\nip,203.0.113.7,80,c2;apt,"seen in …",2027-01-01\ndomain,evil.example,60,,,',
  text: '# one indicator per line; the type is detected\n203.0.113.7\nevil.example,70\n' + 'a'.repeat(64),
};
const FEED_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$/;
export const validFeedName = (n) => FEED_NAME.test(String(n || ''));

// URL filter state -> the one query the page uses. Anything not recognised is dropped here; the API validates again (and answers 400 for a bad value).
export function tiQuery(f, base = {}) {
  const q = { ...base };
  if (['ip', 'domain', 'hash'].includes(f.ioc_type)) q.ioc_type = f.ioc_type;
  if (validFeedName(f.feed)) q.feed = f.feed;
  if (f.allowlisted === 'show' || f.allowlisted === 'only') q.allowlisted = f.allowlisted;
  const s = String(f.q || '').trim().slice(0, 120); if (s) q.q = s;
  if (SORTS.includes(f.sort)) q.sort = f.sort; if (f.order === 'asc' || f.order === 'desc') q.order = f.order;
  q.limit = PAGE_SIZES.includes(Number(f.limit)) ? Number(f.limit) : 25;
  const off = parseInt(f.offset || '0', 10); q.offset = Number.isFinite(off) && off > 0 ? Math.min(off, 100000) : 0;
  return q;
}

// The filters that are applied right now, each one removable. `patch` is what setF() needs to drop it.
export function activeFilters(f, hostname = (x) => x) {
  const out = [];
  if (f.asset) out.push({ key: 'asset', label: 'Asset', value: hostname(f.asset), patch: { asset: '' } });
  if (f.ioc_type) out.push({ key: 'ioc_type', label: 'IOC type', value: TYPE_LABEL[f.ioc_type] || f.ioc_type, patch: { ioc_type: '' } });
  if (f.feed) out.push({ key: 'feed', label: 'Feed', value: f.feed, patch: { feed: '' } });
  if (f.allowlisted === 'show' || f.allowlisted === 'only') out.push({ key: 'allowlisted', label: 'Allowlisted', value: f.allowlisted === 'only' ? 'only allowlisted' : 'shown', patch: { allowlisted: '' } });
  if (f.q) out.push({ key: 'q', label: 'Search', value: String(f.q).slice(0, 40), patch: { q: '' } });
  return out;
}

const n = (v) => Number(v) || 0;
const plural = (c, w) => `${c} ${w}${c === 1 ? '' : 's'}`;
const list = (a, max = 3) => (a.length <= max ? a.join(', ') : a.slice(0, max).join(', ') + ` and ${a.length - max} more`);

// Every notice the page can show above its results, in the order a reader needs them. tone: info | warn | err. `action` names a button the page may attach ('feeds' opens the feed manager).
export function notices(d, { canManage = false } = {}) {
  const out = []; const s = d.state || {};
  if (s.migration) out.push({ id: 'migration', tone: 'warn', title: 'Feed management is not set up yet', text: 'The database is missing migration 015 (db/clickhouse/migrations/015_threat_intel.sql). Matches and feeds are shown as before, but feeds cannot be imported, expire or report import status until it is applied.' });
  if (s.partial && s.partial.length) out.push({ id: 'partial', tone: 'warn', title: 'Some data could not be loaded', text: `Could not read: ${list(s.partial)}. The numbers on this page may be incomplete; reload to try again.` });
  if (s.code === 'feeds_unavailable') out.push({ id: 'feeds_unavailable', tone: 'err', title: 'The feed list could not be read', text: 'Matches are shown, but whether feeds are loaded and fresh is unknown. Reload to try again.' });
  else if (s.code === 'no_feeds') out.push({ id: 'no_feeds', tone: 'info', title: (s.auto_feeds || []).length || (s.never_synced || []).length ? 'No indicators are loaded yet' : 'No indicator feeds are loaded', action: canManage && !(s.auto_feeds || []).length ? 'feeds' : null,
    text: (s.expired_only && s.expired_only.length ? `Every indicator in ${list(s.expired_only)} has expired. ` : '') + 'Nothing is being checked, so a count of zero below does not mean your assets are clean. ' + ((s.auto_feeds || []).length ? 'An automatic feed is configured: matching starts after its first successful sync.' : canManage ? 'Add a feed to start matching.' : 'Ask an administrator to load a feed.') });
  if (s.stale && s.stale.length) out.push({ id: 'stale', tone: 'warn', title: 'Stale feeds', text: `${list(s.stale)} ${s.stale.length === 1 ? 'has' : 'have'} not been refreshed successfully for longer than expected. New indicators published since then are not being checked.`, action: canManage ? 'feeds' : null });
  if (s.failed && s.failed.length) out.push({ id: 'failed', tone: 'warn', title: 'A feed sync failed', text: `The last ${(s.retrying || []).length ? 'sync' : 'import'} of ${list(s.failed)} failed, so that feed may be out of date.${(s.retrying || []).length ? ` ${list(s.retrying)} ${s.retrying.length === 1 ? 'is' : 'are'} retried automatically, with a growing delay.` : ''} See the Feed freshness panel for the reason.`, action: canManage ? 'feeds' : null });
  if (s.worker_down) out.push({ id: 'worker_down', tone: 'warn', title: 'Automatic sync is not running', text: `${list(s.auto_feeds || [])} ${(s.auto_feeds || []).length === 1 ? 'is' : 'are'} set to sync automatically, but the feeds-worker service is not reporting${s.worker && s.worker.message ? ' (' + s.worker.message + ')' : ''}. Nothing is refreshed until it runs (deploy k8s/kavach/11-feeds-worker.yaml, and see Administration > Pipeline).` });
  if (s.syncing && s.syncing.length) out.push({ id: 'syncing', tone: 'info', title: 'Sync in progress', text: `${list(s.syncing)} ${s.syncing.length === 1 ? 'is' : 'are'} being downloaded now. The page refreshes by itself; new indicators start matching within a minute of finishing.` });
  if (s.never_synced && s.never_synced.length) out.push({ id: 'never_synced', tone: 'info', title: 'Waiting for the first sync', text: `${list(s.never_synced)} ${s.never_synced.length === 1 ? 'is' : 'are'} configured but has not been downloaded yet. Until it is, nothing from it is being checked.` });
  if (s.disabled && s.disabled.length) out.push({ id: 'disabled_feeds', tone: 'info', title: 'Disabled feeds', text: `${list(s.disabled)} ${s.disabled.length === 1 ? 'is' : 'are'} disabled: no downloads. Indicators already loaded keep matching until the feed is removed.` });
  if (s.code === 'ok' && s.expired_only && s.expired_only.length) out.push({ id: 'expired', tone: 'warn', title: 'Expired feeds', text: `Every indicator in ${list(s.expired_only)} has expired and no longer matches.` });
  const srcs = d.sources || [];
  const quiet = srcs.filter((x) => x.state === 'no_data'); const down = srcs.filter((x) => x.state === 'unavailable');
  if (down.length) out.push({ id: 'sources_unavailable', tone: 'warn', title: 'Some data sources could not be read', text: `Could not count ${list(down.map((x) => x.label.toLowerCase()))}. Matches from those sources may be missing from this page.` });
  if (quiet.length && quiet.length < srcs.length) out.push({ id: 'sources_quiet', tone: 'info', title: 'Some data sources are empty in this range', text: `No records of ${list(quiet.map((x) => x.label.toLowerCase()))} were found in this time range, so nothing from them could match.` });
  if (quiet.length && quiet.length === srcs.length) out.push({ id: 'no_data', tone: 'warn', title: 'No data to match against in this range', text: 'No logs, connections, file hashes or process records were recorded in this time range. Widen the range, or check that agents are sending data (Administration > Pipeline).' });
  if (s.suppressed_hidden > 0 && d.mode === 'hide') out.push({ id: 'suppressed', tone: 'info', title: `${plural(s.suppressed_hidden, 'allowlisted indicator')} hidden`, text: 'Indicators on the allowlist are not alerted on and are hidden by default. They are still recorded.', action: 'show_allowlisted' });
  return out;
}

// What an empty table, chart or breakdown says, so "no matches" is never confused with "nothing was checked".
export function emptyState(d, f = {}) {
  const s = d.state || {}; const filters = activeFilters(f).length > 0;
  if (s.code === 'no_feeds') return (s.auto_feeds || []).length || (s.never_synced || []).length ? { title: 'Waiting for the first sync', text: 'A feed is configured, but no indicators are loaded yet.' } : { title: 'No feeds loaded', text: 'There are no active indicators to match against.' };
  if (s.code === 'feeds_unavailable') return { title: 'Feed status unknown', text: 'The feed list could not be read, so it is not known what was checked.' };
  if (s.partial && s.partial.length) return { title: 'No rows could be shown', text: 'Part of this page failed to load, so an empty result here does not mean there are no matches.' };
  const srcs = d.sources || [];
  if (srcs.length && srcs.every((x) => x.state === 'no_data')) return { title: 'No data to match against', text: 'No logs, connections, file hashes or process records were recorded in this time range.' };
  if (filters) return { title: 'No matches for these filters', text: 'Remove a filter or widen the time range. Matches exist only for indicators that were seen in your data.' };
  return { title: 'No matches in this range', text: `${plural(n(s.indicators), 'indicator')} from ${plural(n(s.feeds), 'feed')} ${n(s.indicators) === 1 ? 'was' : 'were'} checked against the data processed since ${n(s.indicators) === 1 ? 'it was' : 'they were'} loaded, and none appeared. This is not proof that assets are clean.` };
}

export function feedBadge(x) {
  if (x.status === 'running') return { tone: 'medium', label: 'syncing…' };
  if (x.status === 'pending') return { tone: 'muted', label: 'waiting for first sync' };
  if (x.status === 'disabled') return { tone: 'muted', label: 'disabled' };
  if (x.status === 'failed') return { tone: 'high', label: x.consecutive_failures > 1 ? `failed ×${x.consecutive_failures}` : 'sync failed' };
  if (x.indicators > 0 && x.active === 0) return { tone: 'high', label: 'expired' };
  if (x.stale) return { tone: 'high', label: `${x.age_days}d · stale` };
  if (x.status === 'partial') return { tone: 'medium', label: `${x.age_days}d · partial` };
  if (x.age_days === null || x.age_days === undefined) return { tone: 'muted', label: 'no indicators' };
  return { tone: 'ok', label: x.age_days + 'd' };
}
export const listingLabel = (v) => ({ active: 'in feed', expired: 'expired', withdrawn: 'withdrawn from feed' }[v] || '');

// A file -> the request format. The extension decides; anything unknown is plain text.
export function formatForFile(name) {
  const ext = String(name || '').toLowerCase().split('.').pop();
  return ext === 'json' ? 'json' : ext === 'csv' ? 'csv' : 'text';
}
export function importBody({ feed, format, text, source = '', replace = false, partial = false }) {
  const body = { feed: String(feed || '').trim() };
  if (source.trim()) body.source = source.trim().slice(0, 200);
  if (replace) body.replace = true; if (partial) body.allow_partial = true;
  if (format === 'json') {
    let j; try { j = JSON.parse(text); } catch { return { error: 'This is not valid JSON. Check the file, or choose CSV or plain text.' }; }
    const items = Array.isArray(j) ? j : (j && Array.isArray(j.indicators) ? j.indicators : null);
    if (!items) return { error: 'Expected a list of indicators, or an object with an "indicators" list.' };
    body.format = 'json'; body.indicators = items; if (!Array.isArray(j) && !body.feed && typeof j.feed === 'string') body.feed = j.feed;
  } else { body.format = format === 'csv' ? 'csv' : 'text'; body.data = text; }
  return { body };
}
export function checkUpload({ feed, text }) {
  if (!validFeedName(feed)) return 'Feed name: 1 to 60 letters, digits, dot, dash or underscore, starting with a letter or digit.';
  if (!String(text || '').trim()) return 'Choose a file or paste indicators.';
  if (String(text).length > MAX_UPLOAD_CHARS) return `This is larger than ${MAX_UPLOAD_CHARS.toLocaleString('en-US')} characters. Split it into several uploads (they can go to the same feed).`;
  return '';
}
export function importSummary(r) {
  const bits = [`${plural(n(r.accepted), 'indicator')} imported`];
  if (n(r.rejected)) bits.push(`${n(r.rejected)} rejected`); if (n(r.duplicates_merged)) bits.push(`${n(r.duplicates_merged)} duplicate${n(r.duplicates_merged) === 1 ? '' : 's'} merged`); if (n(r.withdrawn)) bits.push(`${n(r.withdrawn)} withdrawn`);
  return bits.join(', ') + '.';
}
export const removeLines = (feed, count) => [`Withdraws all ${count} indicators in “${feed}”. New matches against them stop within a minute.`, 'Matches already recorded are kept and stay visible.', 'The feed can be loaded again at any time.'];
export const allowlistLines = (type, value) => [`Hides this ${TYPE_LABEL[type] || type} (${value}) from matches by default, on every asset.`, 'Stops alerts for it within a minute.', 'The matches are still recorded and can be shown with “Show allowlisted”.', 'The change is recorded in the audit log with your name and the reason.'];
export const confirmMatches = (typed, expected) => String(typed || '').trim() === String(expected || '');
export const canManageFeeds = (perms) => Array.isArray(perms) && perms.includes('admin');
export const canAllowlist = (perms) => Array.isArray(perms) && perms.includes('allowlist');

// When a feed is next synced, in words. `now` is injectable so the text can be tested.
export function nextRunLabel(x, now = Date.now()) {
  if (!x.auto) return 'manual uploads only';
  if (!x.auto.enabled) return 'disabled';
  if (x.running) return 'running now';
  if (!x.next_run) return x.status === 'pending' ? 'at the next worker pass' : 'not scheduled yet';
  const ms = Date.parse(String(x.next_run).replace(' ', 'T') + 'Z') - now;
  if (!Number.isFinite(ms)) return 'not scheduled yet';
  if (ms <= 60000) return 'due now';
  const m = Math.round(ms / 60000); if (m < 90) return `in ${m} min`;
  const hh = Math.round(m / 60); if (hh < 48) return `in ${hh} h`;
  return `in ${Math.round(hh / 24)} days`;
}
// The saved interval of an automatic feed as the select's value ('5m' or hours) and in words. `min` is auto.interval_min (0 = hours).
export const intervalValue = (h, min = 0) => (Number(min) > 0 ? `${Number(min)}m` : String(Number(h) || 24));
export const intervalLabel = (h, min = 0) => { const v = intervalValue(h, min); return (INTERVAL_OPTIONS.find(([o]) => String(o) === v) || [0, Number(min) > 0 ? `Every ${Number(min)} min` : `Every ${h} h`])[1]; };
// The options for the select: the standard ones, plus the saved value when it is not one of them (an interval set through the API), so editing never silently changes it.
export const intervalChoices = (h, min = 0) => { const v = intervalValue(h, min); return INTERVAL_OPTIONS.some(([o]) => String(o) === v) ? INTERVAL_OPTIONS : [...INTERVAL_OPTIONS, [v, intervalLabel(h, min)]]; };

// The settings form -> the POST body. Blank optional fields are left out so the server applies its defaults; a blank address on an edit keeps the stored one.
export function sourceBody(f, editing = false) {
  const b = { feed: String(f.feed || '').trim(), format: f.format || 'text', ioc_type: f.ioc_type || 'auto', enabled: f.enabled !== false, replace_mode: !!f.replace_mode,
    default_confidence: f.default_confidence === '' || f.default_confidence === undefined ? 50 : Number(f.default_confidence), expire_days: f.expire_days === '' || f.expire_days === undefined ? 0 : Number(f.expire_days) };
  const iv = String(f.interval_h === undefined || f.interval_h === '' ? '24' : f.interval_h); const mm = /^(\d+)m$/.exec(iv);
  if (mm) b.interval_min = Number(mm[1]); else b.interval_h = Number(iv) || 24;
  const url = String(f.url || '').trim(); if (url || !editing) b.url = url;
  const tags = String(f.tags || '').split(/[,;]/).map((x) => x.trim()).filter(Boolean); b.tags = tags;
  if (String(f.description || '').trim()) b.description = String(f.description).trim();
  const env = String(f.auth_env || '').trim(); if (env) { b.auth_env = env; b.auth_header = f.auth_header || 'Authorization'; } else b.auth_env = '';
  return b;
}
// A quick check before sending; the server (and then the worker) check again, and are the ones that count.
export function checkSource(f, editing = false) {
  if (!validFeedName(f.feed)) return 'Feed name: 1 to 60 letters, digits, dot, dash or underscore, starting with a letter or digit.';
  const url = String(f.url || '').trim();
  if (!url && !editing) return 'Enter the address of the feed (https://…).';
  if (url && !/^https:\/\//i.test(url)) return 'The address must start with https://';
  if (/^https:\/\/[^/?#]*@/i.test(url)) return 'The address must not contain a user name or password: use a credential secret instead.';
  const env = String(f.auth_env || '').trim(); if (env && !/^TI_FEED_[A-Z0-9_]{1,40}$/.test(env)) return 'The credential name must look like TI_FEED_MYFEED (capital letters, digits, underscores).';
  return '';
}
