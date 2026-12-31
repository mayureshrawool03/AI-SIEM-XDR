// Security reports: the logic that needs no DOM (the form, the request, progress, and what the preview shows). Tested in frontend/test/reports.test.cjs.
// The figures themselves are computed and signed by the API; nothing here calculates, rounds or hides a metric.
export const RANGES = [['1h', '1 hour'], ['6h', '6 hours'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days'], ['90d', '90 days'], ['custom', 'Custom']];
export const emptyForm = () => ({ title: '', range: '7d', from: '', to: '', hosts: [], severity: [], families: [], incident_status: [] });

/** what is wrong with the form, as { field: message }; the server checks everything again */
export function formProblems(f, { maxDays = 92, maxHosts = 50, now = Date.now() } = {}) {
  const out = {};
  if (f.range === 'custom') {
    const ist = (v) => (v ? Date.parse(v + '+05:30') : NaN);        // the date-time fields are read as IST, the zone the console shows
    const from = ist(f.from), to = ist(f.to);
    if (!Number.isFinite(from)) out.from = 'Enter the start date and time.';
    if (!Number.isFinite(to)) out.to = 'Enter the end date and time.';
    if (Number.isFinite(from) && Number.isFinite(to)) {
      if (from >= to) out.to = 'The end must be after the start.';
      else if (from >= now) out.from = 'The start is in the future.';
      else if (Math.min(to, now) - from > maxDays * 86400000) out.to = `A report can cover at most ${maxDays} days.`;
    }
  }
  if (f.hosts.length > maxHosts) out.hosts = `Choose at most ${maxHosts} hosts, or none for all hosts.`;
  return out;
}
/** the form -> the request body; from/to only for a custom range */
export function requestBody(f) {
  const b = { range: f.range, hosts: [...f.hosts], severity: [...f.severity], families: [...f.families], incident_status: [...f.incident_status] };
  if (f.title.trim()) b.title = f.title.trim();
  if (f.range === 'custom') { b.from = f.from; b.to = f.to; }
  return b;
}
export const toggle = (list, value, on) => (on ? [...new Set([...list, value])] : list.filter((x) => x !== value));
export const hostMatches = (hosts, q) => { const s = String(q || '').trim().toLowerCase(); return s ? hosts.filter((h) => `${h.name} ${h.id}`.toLowerCase().includes(s)) : hosts; };
/** two different hosts with one name get the id added, so a tick box is never ambiguous */
export function hostLabels(hosts) {
  const n = {}; for (const h of hosts) n[h.name || h.id] = (n[h.name || h.id] || 0) + 1;
  return hosts.map((h) => ({ ...h, label: n[h.name || h.id] > 1 && h.name !== h.id ? `${h.name} (${h.id})` : h.name || h.id }));
}

// ------------------------------------------------------------------ progress
export const STEP_TEXT = { waiting: 'Waiting', running: 'Reading data…', ok: 'Done', partial: 'Done, with parts not available', unavailable: 'Not available', failed: 'Stopped' };
export const newSteps = (sections) => sections.map((s) => ({ id: s.id, title: s.title, state: 'waiting' }));
export const progressOf = (steps) => { const done = steps.filter((s) => ['ok', 'partial', 'unavailable'].includes(s.state)).length; return { done, total: steps.length }; };
/** what to do after a failed request: 'wait' (server busy), 'restart' (the report is too old or no longer valid) or 'stop' (show the error and offer Retry) */
export const onError = (e, tries) => (e && e.status === 429 && tries < 4 ? 'wait' : e && (e.status === 410 || e.code === 'invalid_report') ? 'restart' : 'stop');

// ------------------------------------------------------------------ preview
/** the same rule the PDF uses (backend report/model.js executiveSummary; a test holds the two together) */
export function executiveSummary(sections) {
  const bullets = sections.flatMap((s) => s.summary);
  const headline = sections.flatMap((s) => s.headline);
  const incomplete = sections.filter((s) => s.status !== 'ok').map((s) => s.title);
  const readable = sections.filter((s) => s.status !== 'unavailable');
  const empty = !incomplete.length && readable.every((s) => !s.matched);
  return { bullets, headline, incomplete, empty };
}
export const allUnavailable = (sections) => sections.length > 0 && sections.every((s) => s.status === 'unavailable');
/** a missing figure and a zero never look alike */
export const showValue = (v) => (v === null || v === undefined ? 'Not available' : typeof v === 'number' ? v.toLocaleString('en-GB') : String(v));

/** geometry of a stacked column chart in a width x height box; a null value is "no stored data" and is never drawn as a zero bar */
export function chartLayout(block, { width = 1040, height = 240, left = 44, bottom = 24, top = 14 } = {}) {
  const n = block.categories.length; const plotW = width - left; const plotH = height - bottom - top;
  const totals = block.categories.map((_, i) => block.series.reduce((a, s) => a + (s.values[i] || 0), 0)); const max = Math.max(0, ...totals);
  const raw = Math.max(1, max) / 4; const mag = 10 ** Math.floor(Math.log10(raw)); const step = Math.max(1, [1, 2, 5, 10].map((x) => x * mag).find((x) => x >= raw));
  const ceil = Math.max(step, Math.ceil(max / step) * step); const slot = plotW / Math.max(1, n); const barW = Math.max(2, Math.min(28, slot * 0.72));
  const y = (v) => top + plotH - (v / ceil) * plotH;
  const ticks = []; for (let v = 0; v <= ceil; v += step) ticks.push({ v, y: y(v) });
  const columns = block.categories.map((c, i) => {
    const noData = block.series.length > 0 && block.series[0].values[i] === null; let base = 0;
    const parts = noData ? [] : block.series.filter((s) => s.values[i] > 0).map((s) => { const h = Math.max(1, (s.values[i] / ceil) * plotH); const part = { key: s.key, label: s.label, value: s.values[i], x: left + i * slot + (slot - barW) / 2, y: top + plotH - base - h, w: barW, h }; base += h; return part; });
    return { label: c.label, total: noData ? null : totals[i], noData, x: left + i * slot, w: slot, parts };
  });
  const longest = Math.max(1, ...block.categories.map((c) => c.label.length));
  const labelEvery = Math.max(1, Math.ceil((longest * 6.2 + 10) / slot));
  const known = columns.some((c) => !c.noData);
  return { width, height, left, plotH, top, ticks, columns, labelEvery, xLabels: placeLabels(columns.map((c) => c.label), (i) => left + i * slot + slot / 2, (t) => t.length * 6.2, labelEvery, left - 10, width), max, message: max ? '' : known ? `No matching ${block.unit} in this period (0)` : 'No stored data for this period' };
}
/** x-axis labels that never overlap and never leave the chart: [{ i, x (centre), text }] */
export function placeLabels(labels, centre, measure, every, min, max, space = 8) {
  const out = []; let right = -Infinity;
  for (let i = 0; i < labels.length; i += every) {
    const half = measure(labels[i]) / 2; const x = Math.min(Math.max(centre(i), min + half), max - half);
    if (x - half < right + space) continue;
    out.push({ i, x, text: labels[i] }); right = x + half;
  }
  return out;
}
export const columnTitle = (block, c, i) => (c.noData ? `${c.label}: no stored data` : `${c.label}: ${showValue(c.total)} ${block.unit}` + (c.total ? ' (' + [...block.series].reverse().filter((s) => s.values[i]).map((s) => `${s.label} ${showValue(s.values[i])}`).join(', ') + ')' : ''));
export const legend = (block) => [...block.series].reverse().map((s) => ({ key: s.key, text: `${s.label}: ${s.values.every((v) => v === null) ? 'no data' : showValue(s.total)}` }));
export const fileNameFrom = (disposition) => (/filename="([A-Za-z0-9._-]+\.pdf)"/.exec(disposition || '') || [])[1] || 'security-report.pdf';
