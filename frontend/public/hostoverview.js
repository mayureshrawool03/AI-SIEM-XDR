// Host Overview: wording and formatting that need no DOM. Tested in frontend/test/hostoverview.test.cjs.
// "Not reported" = the agent did not send it. "Not recorded" = the platform has nothing stored. Neither is ever shown as 0, "no" or "healthy".

export const NOT_REPORTED = 'Not reported';
export const present = (v) => !(v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length));

export function uptime(s) {
  if (!present(s) || !Number.isFinite(Number(s)) || Number(s) < 0) return null;
  const n = Math.floor(Number(s)); const d = Math.floor(n / 86400), hours = Math.floor((n % 86400) / 3600), m = Math.floor((n % 3600) / 60);
  return d ? `${d} d ${hours} h` : hours ? `${hours} h ${m} min` : m ? `${m} min` : `${n} s`;
}

// the platform's own label for how recently the host sent anything. It is not a connection state reported by the agent.
export const STATUS_RULE = { online: 'Data received in the last 15 minutes.', stale: 'Nothing received for 15 minutes to 24 hours.', offline: 'Nothing received for more than 24 hours.' };
export function checkIn(ageMin, staleMin = 15) {
  if (ageMin === null || ageMin === undefined) return { tone: 'b-muted', label: 'No heartbeat recorded' };
  return ageMin <= staleMin ? { tone: 'b-ok', label: 'Checking in' } : { tone: 'b-critical', label: 'Not checking in' };
}

export const DATA_STATUS = {
  received: ['b-ok', 'Records stored', 'The platform has stored records of this kind. This shows that data arrived, not that nothing is missing.'],
  enabled_no_records: ['b-medium', 'Enabled, no records', 'Turned on in the agent, but nothing is stored. A quiet source and a failing collector look the same here.'],
  not_enabled: ['b-muted', 'Not enabled', 'The agent does not list a collector for this as turned on.'],
  no_records: ['b-muted', 'No records', 'Nothing is stored, and it is not known whether the agent collects it.'],
  unavailable: ['b-high', 'Could not be read', 'The stored records could not be read just now.'],
};
export const dataStatus = (s) => (Object.prototype.hasOwnProperty.call(DATA_STATUS, s) ? DATA_STATUS[s] : ['b-muted', String(s), '']);
export function collectorText(row) {
  if (row.agent === 'enabled') return `Enabled in agent: ${row.agent_collectors.join(', ')}`;
  if (row.agent === 'not_enabled') return 'Not in the agent’s enabled list';
  if (row.agent === 'not_in_heartbeat') return 'Sent by a collector that this heartbeat does not describe';
  return 'Enabled collectors not reported';
}

export const SOURCE_TONE = { healthy: 'b-ok', collecting: 'b-ok', lagging: 'b-medium', limited: 'b-medium', stale: 'b-medium', not_found: 'b-medium', permission_denied: 'b-critical', error: 'b-critical', disabled: 'b-muted', unsupported: 'b-muted', unreported: 'b-muted', not_applicable: 'b-muted' };
export const words = (s) => String(s || '').replace(/_/g, ' ');

export const SEVERITY = { error: ['b-critical', 'Error'], warning: ['b-medium', 'Warning'], info: ['b-muted', 'Note'] };
// the one line at the top. "No issues" is only said when every check could be made, and never as "everything is collected".
export function issueSummary(issues) {
  if (!issues) return { tone: 'warn', text: 'Collection issues could not be checked.' };
  const n = (s) => issues.items.filter((i) => i.severity === s).length;
  const parts = [[n('error'), 'error'], [n('warning'), 'warning'], [n('info'), 'note']].filter(([k]) => k).map(([k, w]) => `${k} ${w}${k === 1 ? '' : 's'}`);
  const partial = issues.complete ? '' : ' Not everything could be checked.';
  if (n('error') || n('warning')) return { tone: n('error') ? 'err' : 'warn', text: `Collection: ${parts.join(', ')}.${partial}` };
  if (!issues.complete) return { tone: 'warn', text: `Cannot confirm that collection is free of problems.${partial}${parts.length ? ` ${parts.join(', ')}.` : ''}` };
  return { tone: 'ok', text: `No collection errors or warnings were found${parts.length ? ` (${parts.join(', ')})` : ''}. This does not prove that everything on the host is collected.` };
}

// ---- resource usage: the agent's latest readings (agent 1.3.0+). A figure that was not sent is "Not reported", never 0.
export function bytes(n) {
  if (!Number.isFinite(n) || n < 0) return null;
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']; let i = 0; let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${i === 0 || v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}
const rate = (n) => (bytes(n) === null ? null : `${bytes(n)}/s`);
const pct = (part, whole) => (Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? Math.min(100, Math.round((part / whole) * 1000) / 10) : null);
const windowText = (s) => (s ? (s < 90 ? `${s} s` : `${Math.round(s / 60)} min`) : '');
export const RESOURCE_NAMES = [['cpu', 'CPU usage'], ['memory', 'Memory usage'], ['disk', 'Disk usage'], ['network', 'Network usage']];

// why there is nothing to show at all, or '' when readings were reported
export function resourceNotice(report, reportState) {
  if (!report) return reportState === 'not_installed' ? 'Heartbeat details are not available on the platform (migration 022), so resource figures cannot be shown.' : 'No heartbeat details are stored for this host, so there are no resource figures.';
  const state = report.metrics && report.metrics.state;
  if (state === 'column_missing') return 'The platform database cannot hold resource figures yet. Apply migration 023.';
  if (state === 'disabled') return 'Resource figures are turned off in this agent’s configuration (resource_metrics).';
  if (state !== 'reported') return `The latest heartbeat from this host carries no resource figures.${report.version ? ` It was sent by agent ${report.version}.` : ''} Agents send them from version 1.3.0; check that the processor is updated too.`;
  return '';
}

// -> [{ id, name, value (headline or null), percent (for the bar, or null), lines: [text], why (when value is null) }]
export function resourceCards(report, reportState) {
  const none = resourceNotice(report, reportState); const m = !none && report.metrics;
  return RESOURCE_NAMES.map(([id, name]) => {
    const card = { id, name, value: null, percent: null, lines: [], why: '' };
    if (!m) return card;
    const x = m[id];
    if (!x) { card.why = m.errors[id] ? `The agent could not read it: ${m.errors[id]}` : 'The heartbeat has no figure for this.'; return card; }
    if (id === 'cpu' && Number.isFinite(x.percent)) {
      card.percent = x.percent; card.value = `${x.percent}%`;
      card.lines.push(`Busy, all processors, over ${windowText(x.window_s) || 'the sample'}`);
      if (x.cores) card.lines.push(`${x.cores} logical processor${x.cores === 1 ? '' : 's'}`);
      if (Number.isFinite(x.load1)) card.lines.push(`Load average: ${x.load1} (1 min), ${x.load5} (5 min), ${x.load15} (15 min)`);
    } else if (id === 'memory' && pct(x.used_bytes, x.total_bytes) !== null) {
      card.percent = pct(x.used_bytes, x.total_bytes); card.value = `${card.percent}%`;
      card.lines.push(`${bytes(x.used_bytes)} used of ${bytes(x.total_bytes)}`);
    } else if (id === 'disk' && Number.isFinite(x.used_bytes) && Number.isFinite(x.free_bytes)) {
      card.percent = pct(x.used_bytes, x.used_bytes + x.free_bytes); card.value = card.percent === null ? null : `${card.percent}%`;
      card.lines.push(`${bytes(x.free_bytes)} free, ${bytes(x.used_bytes)} used, ${bytes(x.total_bytes)} capacity`, `System disk only${x.path ? ` (${x.path})` : ''}. “Used” includes anything else sharing its space.`);
    } else if (id === 'network') {
      const down = rate(x.rx_bytes_per_s), up = rate(x.tx_bytes_per_s);
      const parts = [down && `↓ ${down}`, up && `↑ ${up}`].filter(Boolean);
      const totals = [bytes(x.rx_bytes) && `${bytes(x.rx_bytes)} received`, bytes(x.tx_bytes) && `${bytes(x.tx_bytes)} sent`].filter(Boolean);
      card.value = parts.length ? parts.join('  ') : totals.length ? totals.join(', ') : null;
      if (parts.length) card.lines.push(`Average over ${windowText(x.window_s)}`);
      else if (totals.length) card.lines.push('Totals only: a rate needs two readings.');
      if (parts.length && totals.length) card.lines.push(`${totals.join(', ')} since the counters started`);
      if (x.rx_unavailable) card.lines.push(`Received: not reported. ${x.rx_unavailable}`);
      if (x.interfaces && x.interfaces.length) card.lines.push(`Interfaces: ${x.interfaces.join(', ')}`);
    }
    if (card.value === null) card.why = 'The heartbeat has no usable figure for this.';
    return card;
  });
}
