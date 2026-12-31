'use strict';
// A small PDF writer for the security reports (docs: README "Reports"). No dependencies: only the standard fonts every PDF reader has (Helvetica, Helvetica-Bold), vector shapes and text.
//  * Text is written as hexadecimal strings, so nothing that comes from stored data (rule names, user names, notes) can change the structure of the file.
//  * The standard fonts cover the Windows-1252 characters only. Anything else is written as [U+XXXX], never dropped (render.js says so in the report).
//  * Coordinates here are measured from the TOP left of the page, in points.
const zlib = require('zlib');
const WIDTHS = require('./fontwidths');

const A4 = { width: 595.28, height: 841.89 };
const CP1252_HIGH = { 0x20ac: 0x80, 0x201a: 0x82, 0x0192: 0x83, 0x201e: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87, 0x02c6: 0x88, 0x2030: 0x89, 0x0160: 0x8a, 0x2039: 0x8b, 0x0152: 0x8c, 0x017d: 0x8e,
  0x2018: 0x91, 0x2019: 0x92, 0x201c: 0x93, 0x201d: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97, 0x02dc: 0x98, 0x2122: 0x99, 0x0161: 0x9a, 0x203a: 0x9b, 0x0153: 0x9c, 0x017e: 0x9e, 0x0178: 0x9f };
const ASCII_FOR = { 0x2192: '->', 0x2190: '<-', 0x2265: '>=', 0x2264: '<=', 0x2212: '-', 0x2010: '-', 0x2011: '-', 0x00a0: ' ', 0x202f: ' ', 0x2009: ' ' };
const byteOf = (cp) => ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0xa0 && cp <= 0xff) ? cp : CP1252_HIGH[cp]);

/** text -> { text: only characters the font can draw, replaced: how many had to be written as [U+XXXX] } */
function encodable(value) {
  let out = ''; let replaced = 0;
  for (const ch of String(value === null || value === undefined ? '' : value)) {
    const cp = ch.codePointAt(0);
    if (cp === 9 || cp === 10 || cp === 13) out += ' ';
    else if (ASCII_FOR[cp] !== undefined) out += ASCII_FOR[cp];
    else if (byteOf(cp) !== undefined) out += ch;
    else { out += `[U+${cp.toString(16).toUpperCase().padStart(4, '0')}]`; replaced++; }
  }
  return { text: out, replaced };
}
const bytesOf = (s) => { const b = []; for (const ch of s) b.push(byteOf(ch.codePointAt(0)) ?? 0x3f); return b; };
/** width in points of text that is already encodable */
function textWidth(s, size, bold) {
  const w = bold ? WIDTHS.bold : WIDTHS.regular; let t = 0;
  for (const b of bytesOf(s)) t += w[b - 32] || 556;
  return (t * size) / 1000;
}
/** word wrap to a width; a word longer than the line is cut between characters (nothing is lost) */
function wrap(value, width, size, bold = false) {
  const s = encodable(value).text.replace(/ +/g, ' ').trim();
  if (!s) return [''];
  const lines = []; let line = '';
  for (let word of s.split(' ')) {
    const next = line ? line + ' ' + word : word;
    if (textWidth(next, size, bold) <= width) { line = next; continue; }
    if (line) { lines.push(line); line = ''; }
    while (textWidth(word, size, bold) > width && word.length > 1) {
      let n = word.length - 1; while (n > 1 && textWidth(word.slice(0, n), size, bold) > width) n--;
      // prefer to cut after a separator (host names, paths, rule ids)
      const sep = Math.max(...['-', '.', '/', '_', ':', ',', '@', '\\'].map((c) => word.lastIndexOf(c, n - 1)));
      if (sep > n * 0.5) n = sep + 1;
      lines.push(word.slice(0, n)); word = word.slice(n);
    }
    line = word;
  }
  if (line) lines.push(line);
  return lines;
}

const rgb = (hex) => [1, 3, 5].map((i) => (parseInt(hex.slice(i, i + 2), 16) / 255).toFixed(3)).join(' ');
const n2 = (v) => (Math.round(v * 100) / 100).toString();

class PdfDoc {
  constructor(size = A4) { this.width = size.width; this.height = size.height; this.pages = []; this.cur = null; }
  addPage() { this.pages.push([]); this.cur = this.pages.length - 1; return this.cur; }
  usePage(i) { this.cur = i; }
  op(s) { this.pages[this.cur].push(s); }
  // y is the baseline, from the top
  text(x, y, value, { size = 9, bold = false, color = '#343741', align = 'left' } = {}) {
    const e = encodable(value);
    if (!e.text) return 0;
    const w = textWidth(e.text, size, bold);
    const left = align === 'right' ? x - w : align === 'center' ? x - w / 2 : x;
    const hex = bytesOf(e.text).map((b) => b.toString(16).padStart(2, '0')).join('');
    this.op(`BT /${bold ? 'F2' : 'F1'} ${n2(size)} Tf ${rgb(color)} rg 1 0 0 1 ${n2(left)} ${n2(this.height - y)} Tm <${hex}> Tj ET`);
    return w;
  }
  rect(x, y, w, h, { fill, stroke, lineWidth = 0.75 } = {}) {
    if (w <= 0 || h <= 0) return;
    const r = `${n2(x)} ${n2(this.height - y - h)} ${n2(w)} ${n2(h)} re`;
    if (fill) this.op(`${rgb(fill)} rg ${r} f`);
    if (stroke) this.op(`${rgb(stroke)} RG ${n2(lineWidth)} w ${r} S`);
  }
  line(x1, y1, x2, y2, { color = '#d3dae6', width = 0.5, dash } = {}) {
    this.op(`${rgb(color)} RG ${n2(width)} w ${dash ? `[${dash.join(' ')}] 0 d` : '[] 0 d'} ${n2(x1)} ${n2(this.height - y1)} m ${n2(x2)} ${n2(this.height - y2)} l S [] 0 d`);
  }
  /** -> Buffer with the finished file */
  render({ title = 'Report', subject = '', created = new Date() } = {}) {
    const objects = []; const add = (body) => { objects.push(body); return objects.length; };
    const catalog = add(null), tree = add(null);
    const f1 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
    const f2 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
    const kids = [];
    for (const ops of this.pages) {
      const data = zlib.deflateSync(Buffer.from(ops.join('\n'), 'latin1'));
      const content = add({ dict: `<< /Length ${data.length} /Filter /FlateDecode >>`, data });
      kids.push(add(`<< /Type /Page /Parent ${tree} 0 R /MediaBox [0 0 ${this.width} ${this.height}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R >> >> /Contents ${content} 0 R >>`));
    }
    objects[catalog - 1] = `<< /Type /Catalog /Pages ${tree} 0 R >>`;
    objects[tree - 1] = `<< /Type /Pages /Kids [${kids.map((k) => k + ' 0 R').join(' ')}] /Count ${kids.length} >>`;
    const u16 = (s) => '<FEFF' + [...Buffer.from(String(s), 'utf16le').swap16()].map((b) => b.toString(16).padStart(2, '0')).join('') + '>';
    const stamp = 'D:' + created.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
    const info = add(`<< /Title ${u16(title)} /Subject ${u16(subject)} /Producer ${u16('KAVACH report generator')} /CreationDate (${stamp}) >>`);

    const parts = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')]; let length = parts[0].length; const offsets = [];
    const push = (b) => { parts.push(b); length += b.length; };
    objects.forEach((o, i) => {
      offsets.push(length);
      if (typeof o === 'string') push(Buffer.from(`${i + 1} 0 obj\n${o}\nendobj\n`, 'latin1'));
      else { push(Buffer.from(`${i + 1} 0 obj\n${o.dict}\nstream\n`, 'latin1')); push(o.data); push(Buffer.from('\nendstream\nendobj\n', 'latin1')); }
    });
    const xref = length;
    push(Buffer.from(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('')}trailer\n<< /Size ${objects.length + 1} /Root ${catalog} 0 R /Info ${info} 0 R >>\nstartxref\n${xref}\n%%EOF\n`, 'latin1'));
    return Buffer.concat(parts);
  }
}

module.exports = { PdfDoc, encodable, textWidth, wrap, A4 };
