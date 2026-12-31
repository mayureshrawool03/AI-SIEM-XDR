'use strict';
// Security reports: drawing the PDF from the finished sections (A4). Layout rules:
//  * a heading never ends a page on its own; a chart and its title stay together; a table row is never split; a table that continues repeats its title and column headings;
//  * every page has "Page X of Y"; nothing is truncated here (text is wrapped), and the pdf module writes characters its font lacks as [U+XXXX], which the last page reports.
const { PdfDoc, wrap, textWidth, encodable } = require('./pdf');
const M = require('./model');

const C = { text: '#343741', muted: '#566272', line: '#d3dae6', soft: '#f5f7fa', head: '#e9edf3', accent: '#006bb4', warnBg: '#fdf3e1', warnBar: '#9a4a10', errBg: '#fbe9e7', errBar: '#bd271e', noData: '#eef0f4', noDataLine: '#c3cad6' };
// the console's light theme; severities keep the same colour in every chart, and every chart also names them in words
const SERIES = { critical: '#bd271e', high: '#d9731f', medium: '#c2a01a', low: '#4f9d8b' };
const colorOf = (key) => SERIES[key] || '#6092c0';
const MARGIN = 40; const FOOT = 46;

function niceStep(max, ticks = 4) { const raw = Math.max(1, max) / ticks; const mag = 10 ** Math.floor(Math.log10(raw)); return Math.max(1, [1, 2, 5, 10].map((x) => x * mag).find((x) => x >= raw)); }
const short = (v) => (v >= 1e6 ? +(v / 1e6).toFixed(1) + 'M' : v >= 1e4 ? +(v / 1e3).toFixed(1) + 'k' : String(v));

const unsupported = (v) => (typeof v === 'string' ? encodable(v).replaced : v && typeof v === 'object' ? Object.values(v).reduce((a, x) => a + unsupported(x), 0) : 0);

function renderReport(manifest, sections) {
  const doc = new PdfDoc(); const width = doc.width - MARGIN * 2; const bottom = doc.height - FOOT;
  let y = 0; const outline = [];                       // [section title, page number] as laid out (used by tests)
  const newPage = () => { doc.addPage(); y = MARGIN; };
  const room = (h) => { if (y + h > bottom) { newPage(); return true; } return false; };
  const gap = (h) => { y += h; };
  function paragraph(text, { size = 9, bold = false, color = C.text, x = MARGIN, w = width, lead = size * 1.4 } = {}) {
    for (const line of wrap(text, w, size, bold)) { room(lead); doc.text(x, y + size, line, { size, bold, color }); y += lead; }
  }
  function heading(text, level, keep) {
    const size = level === 1 ? 14 : 10.5; const lines = wrap(text, width, size, true); const h = lines.length * size * 1.35 + (level === 1 ? 10 : 5);
    room(h + keep); if (y > MARGIN + 1) gap(level === 1 ? 10 : 6);
    for (const l of lines) { doc.text(MARGIN, y + size, l, { size, bold: true }); y += size * 1.35; }
    if (level === 1) { doc.line(MARGIN, y + 3, MARGIN + width, y + 3, { color: C.accent, width: 1.2 }); y += 10; } else y += 3;
  }
  function callout(text, tone) {
    const [bg, bar] = tone === 'error' ? [C.errBg, C.errBar] : tone === 'warn' ? [C.warnBg, C.warnBar] : [C.soft, C.accent];
    const lines = wrap(text, width - 18, 8.5); const h = lines.length * 11.5 + 10; room(h + 4);
    doc.rect(MARGIN, y, width, h, { fill: bg }); doc.rect(MARGIN, y, 3, h, { fill: bar });
    lines.forEach((l, i) => doc.text(MARGIN + 11, y + 13.5 + i * 11.5, l, { size: 8.5 }));
    y += h + 6;
  }
  function tiles(items) {
    const per = items.length <= 3 ? Math.max(items.length, 1) : items.length === 5 ? 5 : Math.min(4, items.length); const gapW = 8; const w = (width - gapW * (per - 1)) / per;
    for (let i = 0; i < items.length; i += per) {
      const row = items.slice(i, i + per);
      const cells = row.map((it) => ({ it, label: wrap(it.label, w - 14, 8), note: it.note ? wrap(it.note, w - 14, 7) : [] }));
      const h = 30 + Math.max(...cells.map((c) => c.label.length * 10 + c.note.length * 9)) + 6; room(h + 6);
      cells.forEach((c, j) => {
        const x = MARGIN + j * (w + gapW); doc.rect(x, y, w, h, { stroke: C.line });
        const missing = c.it.value === null; doc.text(x + 7, y + 20, missing ? 'Not available' : typeof c.it.value === 'number' ? M.num(c.it.value) : String(c.it.value), { size: missing ? 10 : 15, bold: true, color: missing ? C.muted : C.text });
        c.label.forEach((l, k) => doc.text(x + 7, y + 34 + k * 10, l, { size: 8, color: C.muted }));
        c.note.forEach((l, k) => doc.text(x + 7, y + 34 + c.label.length * 10 + k * 9, l, { size: 7, color: C.muted }));
      });
      y += h + 8;
    }
  }
  function timeChart(b) {
    const plotH = 128; const left = 38; const n = b.categories.length;
    const legend = b.series.map((s) => ({ s, text: `${s.label}: ${s.values.every((v) => v === null) ? 'no data' : M.num(s.total)}` })).reverse();
    const noteLines = wrap(b.note || '', width, 7.5);
    const block = 16 + 14 + plotH + 26 + noteLines.length * 10 + 8;
    heading(b.title, 2, block - 16);
    let lx = MARGIN;
    for (const { s, text } of legend) { doc.rect(lx, y + 2, 8, 8, { fill: colorOf(s.key) }); lx += 11 + doc.text(lx + 11, y + 9, text, { size: 8 }) + 14; }
    if (b.categories.length && b.series.some((s) => s.values.includes(null))) { doc.rect(lx, y + 2, 8, 8, { fill: C.noData, stroke: C.noDataLine }); doc.text(lx + 11, y + 9, 'No stored data', { size: 8 }); }
    y += 17; doc.text(MARGIN, y + 6, b.unit, { size: 7.5, color: C.muted }); y += 11;
    const x0 = MARGIN + left; const w = width - left; const totals = b.categories.map((_, i) => b.series.reduce((a, s) => a + (s.values[i] || 0), 0)); const max = Math.max(0, ...totals);
    const step = niceStep(max); const top = Math.max(step, Math.ceil(max / step) * step); const sy = (v) => y + plotH - (v / top) * plotH;
    const slot = w / n; const barW = Math.max(1.5, Math.min(26, slot * 0.72));
    b.categories.forEach((_, i) => { if (b.series.length && b.series[0].values[i] === null) { const x = x0 + i * slot; doc.rect(x, y, slot + 0.2, plotH, { fill: C.noData }); doc.line(x, y + plotH, Math.min(x + slot, x0 + w), y + plotH - Math.min(slot, plotH), { color: C.noDataLine, width: 0.4 }); } });
    for (let v = 0; v <= top; v += step) { doc.line(x0, sy(v), x0 + w, sy(v), { color: C.line, dash: v ? [2, 2] : undefined, width: v ? 0.4 : 0.8 }); doc.text(x0 - 5, sy(v) + 2.7, short(v), { size: 7.5, color: C.muted, align: 'right' }); }
    b.categories.forEach((_, i) => {
      let base = 0; const x = x0 + i * slot + (slot - barW) / 2;
      for (const s of b.series) { const v = s.values[i] || 0; if (!v) continue; const h = Math.max(0.8, (v / top) * plotH); doc.rect(x, y + plotH - base - h, barW, h, { fill: colorOf(s.key) }); base += h; }
      if (totals[i] && slot >= textWidth(short(totals[i]), 7, false) + 2) doc.text(x + barW / 2, y + plotH - base - 2.5, short(totals[i]), { size: 7, align: 'center', color: C.text });
    });
    const labelW = Math.max(...b.categories.map((c) => textWidth(c.label, 7.5, false))) + 10; const every = Math.max(1, Math.ceil(labelW / slot));
    let right = -Infinity;                                        // a label that would run into the one before it is left out
    b.categories.forEach((c, i) => {
      if (i % every) return;
      const cx = x0 + i * slot + slot / 2; const half = textWidth(c.label, 7.5, false) / 2; const at = Math.min(Math.max(cx, x0 + half - 6), MARGIN + width - half);
      if (at - half < right + 5) return;
      doc.line(cx, y + plotH, cx, y + plotH + 3, { color: C.muted }); doc.text(at, y + plotH + 12, c.label, { size: 7.5, color: C.muted, align: 'center' }); right = at + half;
    });
    const known = b.series.some((s) => s.values.some((v) => v !== null));
    if (!max) doc.text(x0 + w / 2, y + plotH / 2, known ? `No matching ${b.unit} in this period (0)` : 'No stored data for this period', { size: 9, color: C.muted, align: 'center' });
    y += plotH + 20;
    noteLines.forEach((l) => { if (l) { doc.text(MARGIN, y + 8, l, { size: 7.5, color: C.muted }); y += 10; } });
    gap(6);
  }
  function barChart(b) {
    const labelW = width * 0.38; const valueW = 52; const trackW = width - labelW - valueW - 12;
    const rows = b.items.map((it) => ({ it, lines: wrap(it.label, labelW, 8.5) }));
    const heights = rows.map((r) => Math.max(15, r.lines.length * 10.5 + 4)); const noteLines = b.note ? wrap(b.note, width, 7.5) : [];
    const all = heights.reduce((a, h) => a + h, 0) + noteLines.length * 10 + 8;
    const max = Math.max(1, ...b.items.map((i) => i.value));
    heading(b.title, 2, Math.min(all, 260));
    if (!b.items.length) paragraph(b.empty, { color: C.muted });
    rows.forEach((r, i) => {
      if (room(heights[i])) { doc.text(MARGIN, y + 8, `${b.title} (continued)`, { size: 8, bold: true, color: C.muted }); y += 14; }
      r.lines.forEach((l, k) => doc.text(MARGIN, y + 9 + k * 10.5, l, { size: 8.5 }));
      doc.rect(MARGIN + labelW + 6, y + 3, trackW, 8, { fill: C.soft });
      if (r.it.value) doc.rect(MARGIN + labelW + 6, y + 3, Math.max(1.5, (r.it.value / max) * trackW), 8, { fill: colorOf(r.it.key) });
      doc.text(MARGIN + width, y + 10, M.num(r.it.value), { size: 8.5, align: 'right' });
      y += heights[i];
    });
    noteLines.forEach((l) => { room(10); doc.text(MARGIN, y + 8, l, { size: 7.5, color: C.muted }); y += 10; });
    gap(8);
  }
  function dataTable(b) {
    const size = b.columns.length > 5 ? 7.5 : 8.5; const lead = size * 1.3; const pad = 4;
    const sum = b.columns.reduce((a, c) => a + (c.w || 1), 0); const widths = b.columns.map((c) => (width * (c.w || 1)) / sum);
    const heads = b.columns.map((c, i) => wrap(c.label, widths[i] - pad * 2, size, true)); const headH = Math.max(...heads.map((h) => h.length)) * lead + pad * 2;
    const rows = b.rows.map((r) => r.map((cell, i) => wrap(cell, widths[i] - pad * 2, size)));
    const rowH = (r) => Math.max(...r.map((c) => c.length)) * lead + pad * 2 - 1;
    const drawCells = (cells, h, bold) => { let x = MARGIN; cells.forEach((lines, i) => { const right = b.columns[i].align === 'right'; lines.forEach((l, k) => doc.text(right ? x + widths[i] - pad : x + pad, y + pad + size - 0.5 + k * lead, l, { size, bold, align: right ? 'right' : 'left' })); x += widths[i]; }); y += h; };
    const header = () => { doc.rect(MARGIN, y, width, headH, { fill: C.head }); drawCells(heads, headH, true); };
    heading(b.title, 2, rows.length ? headH + Math.min(rowH(rows[0]), 120) : 24);
    if (!rows.length) { paragraph(b.empty, { color: C.muted }); }
    else {
      header();
      const turn = () => { newPage(); doc.text(MARGIN, y + 9, `${b.title} (continued)`, { size: 9, bold: true }); y += 16; header(); };
      const draw1 = (r, i) => { const h = rowH(r); if (i % 2) doc.rect(MARGIN, y, width, h, { fill: C.soft }); drawCells(r, h, false); doc.line(MARGIN, y, MARGIN + width, y, { color: C.line, width: 0.4 }); };
      const fullPage = bottom - MARGIN - 16 - headH;
      rows.forEach((row, i) => {
        let r = row;
        if (rowH(r) <= fullPage) { if (y + rowH(r) > bottom) turn(); draw1(r, i); return; }
        // only a row taller than a whole page (for example a filter naming 50 hosts) is split, between lines; nothing of it is lost
        for (;;) {
          let fit = Math.floor((bottom - y - pad * 2 + 1) / lead); if (fit < 3) { turn(); fit = Math.floor((bottom - y - pad * 2 + 1) / lead); }
          draw1(r.map((cell) => cell.slice(0, fit)), i);
          r = r.map((cell) => cell.slice(fit)); if (!r.some((cell) => cell.length)) break;
          turn();
        }
      });
    }
    if (b.note) { gap(3); paragraph(b.note, { size: 7.5, color: C.muted, lead: 10 }); }
    gap(8);
  }
  const draw = { kpis: (b) => tiles(b.items), timeseries: timeChart, bars: barChart, table: dataTable, note: (b) => callout(b.text, b.tone), unavailable: (b) => callout(`${b.title}: NOT AVAILABLE. This could not be included because ${b.reason}. It is not a count of zero.`, 'error') };

  // ---------------------------------------------------------------- first page(s): title, scope, executive summary
  const summary = M.executiveSummary(sections);
  newPage();
  doc.rect(0, 0, doc.width, 6, { fill: C.accent });
  doc.text(MARGIN, y + 8, 'KAVACH', { size: 9, bold: true, color: C.accent }); y += 20;
  paragraph(manifest.title, { size: 21, bold: true, lead: 27 }); gap(4);
  const pairs = [['Period', `${M.fmtTime(manifest.window.from_ms)}  to  ${M.fmtTime(manifest.window.to_ms)}`], ['Generated', M.fmtTime(manifest.generated_ms)], ['Generated by', manifest.requested_by], ['Report ID', manifest.report_id], ['Time zone', `All times are in ${M.TZ.long}`]];
  for (const [k, v] of pairs) { const lines = wrap(v, width - 90, 9); room(lines.length * 12.5); doc.text(MARGIN, y + 9, k, { size: 9, color: C.muted }); lines.forEach((l, i) => doc.text(MARGIN + 90, y + 9 + i * 12.5, l, { size: 9 })); y += lines.length * 12.5 + 1; }
  gap(4);
  dataTable({ title: 'Applied filters', columns: [{ label: 'Filter', w: 1.5 }, { label: 'Value', w: 3.4 }, { label: 'Applies to', w: 3 }], rows: M.filterRows(manifest), note: '', empty: '' });
  for (const note of manifest.notes || []) callout(note, 'warn');
  heading('Executive summary', 1, 60);
  if (summary.incomplete.length) callout(`This report is incomplete. Some or all of these could not be read: ${summary.incomplete.join(', ')}. The affected parts are marked "not available".`, 'error');
  if (summary.empty) callout('No matching records were found for these filters in this period. See each section for whether stored data covers the whole period.', 'warn');
  tiles(summary.headline);
  for (const b of summary.bullets) {
    const lines = wrap(b, width - 14, 9.5); room(lines.length * 13.5 + 3);
    doc.rect(MARGIN + 2, y + 5, 3, 3, { fill: C.accent }); lines.forEach((l, i) => doc.text(MARGIN + 13, y + 9.5 + i * 13.5, l, { size: 9.5 })); y += lines.length * 13.5 + 3;
  }
  paragraph('These sentences are filled in from the figures in this report by fixed rules. No part of this report is written by an AI model.', { size: 7.5, color: C.muted });

  // ---------------------------------------------------------------- sections
  for (const s of sections) {
    gap(4); const first = s.blocks[0] || {};
    heading(s.title, 1, first.type === 'timeseries' ? 220 : 110);
    outline.push([s.title, doc.pages.length]);
    for (const b of s.blocks) if (draw[b.type]) draw[b.type](b); else callout(`A part of this section ("${b.type}") cannot be drawn.`, 'error');
  }
  heading('About this report', 1, 70);
  paragraph('Figures are read from the data stored by the platform when the report was generated. Data that was never collected, or that has been removed by retention, cannot appear. A count of 0 means the stored data was searched and nothing matched. "Not available" means the figure could not be read. "No stored data" means nothing is stored for that time. "Not recorded" means the record has no value for that field.');
  paragraph('Severity bands for events and alerts use the 0-15 rule level: low 0-6, medium 7-9, high 10-12, critical 13-15. Event counts count stored rows: a re-delivered event can be counted twice until the database merges the copies. Free text is checked for common credential patterns and masked; this cannot find every secret.');
  const replaced = unsupported([manifest.title, manifest.requested_by, manifest.filters, sections]);      // counted in the data itself: text is converted while it is wrapped
  if (replaced) callout('Some characters in the data of this report are not supported by the PDF font. Wherever they would be drawn, a code such as [U+0915] is written instead; none are left out. The original text is unchanged in the console.', 'warn');

  const pages = doc.pages.length;
  for (let i = 0; i < pages; i++) {
    doc.usePage(i);
    doc.line(MARGIN, doc.height - 32, MARGIN + width, doc.height - 32, { color: C.line });
    const left = `${manifest.report_id}  |  Generated ${M.fmtTime(manifest.generated_ms)}`;
    doc.text(MARGIN, doc.height - 20, left, { size: 7.5, color: C.muted });
    doc.text(MARGIN + width, doc.height - 20, `Page ${i + 1} of ${pages}`, { size: 7.5, color: C.muted, align: 'right' });
    if (i) doc.text(MARGIN, 24, wrap(manifest.title, width, 7.5)[0], { size: 7.5, color: C.muted });
  }
  const buffer = doc.render({ title: manifest.title, subject: `KAVACH security report ${manifest.report_id}`, created: new Date(manifest.generated_ms) });
  return { buffer, pages, outline, replaced };
}

module.exports = { renderReport, niceStep };
