'use strict';
// DQL-style query language -> parameterised ClickHouse SQL. Only whitelisted fields and fixed operators are ever emitted;
// every value is a bound parameter, so a query can never inject SQL.
//   field:value   field:"a phrase"   field:val*   field:(a or b)   field > 5   field = value   field != value   not X   X and Y   X or Y   ( … )   bare text = free-text search
//
// compile() returns { sql, params, normalized, terms, fields, warnings }:
//   normalized  the canonical text of the query (whitespace collapsed, keywords lower-case) - what the UI shows and saves
//   terms       every condition the query contains: { kind:'field'|'text', field, op, value, negated } - used to highlight what matched
//   fields      the fields that POSITIVELY filter the result (a `not` condition does not "match" anything, so it is not highlighted)
//   warnings    things that are valid but probably not what the analyst meant (e.g. `user root` is a text search, not a user filter)
// Errors are DqlError with { pos, len, token, field, hint, example } so the UI can point at the exact place and say how to fix it.
class DqlError extends Error {
  constructor(msg, pos, extra) { super(msg); this.pos = pos; this.name = 'DqlError'; Object.assign(this, extra || {}); }
}
const MAX_LEN = 1000, MAX_TERMS = 30;

function tokenize(src) {
  const t = []; let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '(' || c === ')') { t.push({ k: c, pos: i, len: 1 }); i++; continue; }
    if (c === ':') { t.push({ k: ':', pos: i, len: 1 }); i++; continue; }
    if (c === '>' || c === '<') { const two = src[i + 1] === '='; t.push({ k: 'op', v: c + (two ? '=' : ''), pos: i, len: two ? 2 : 1 }); i += two ? 2 : 1; continue; }
    if (c === '"') {
      let j = i + 1, s = '';
      while (j < src.length && src[j] !== '"') { if (src[j] === '\\' && j + 1 < src.length) j++; s += src[j++]; }
      if (j >= src.length) throw new DqlError('The quote that starts here is never closed', i, { token: src.slice(i, i + 20), len: Math.min(20, src.length - i), hint: 'Add a closing " at the end of the text value.', code: 'unterminated_quote' });
      t.push({ k: 'str', v: s, pos: i, len: j + 1 - i }); i = j + 1; continue;
    }
    let j = i; while (j < src.length && !/[\s():"<>]/.test(src[j])) j++;
    t.push({ k: 'word', v: src.slice(i, j), pos: i, len: j - i }); i = j;
  }
  return t;
}
const isKw = (tok, w) => tok && tok.k === 'word' && tok.v.toLowerCase() === w;

const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// field names are case-insensitive for the analyst (USER:root works); the canonical lower-case name is what gets used and shown
const fieldOf = (spec, name) => (has(spec, name) ? name : (has(spec, String(name).toLowerCase()) ? String(name).toLowerCase() : null));

// `user=root` and `user!=root` are written without spaces, so they arrive as one word. Split them only when the part before '=' is a real field
// (otherwise `password=hunter2` stays a free-text search for that text, as before).
function splitEquals(toks, spec) {
  const out = [];
  for (const t of toks) {
    if (t.k === 'word' && (t.v === '=' || t.v === '!=')) { out.push({ k: t.v === '=' ? 'eq' : 'ne', pos: t.pos, len: t.len }); continue; }
    if (t.k === 'word') {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)(!?=)(.*)$/.exec(t.v);
      if (m && fieldOf(spec, m[1])) {
        out.push({ k: 'word', v: fieldOf(spec, m[1]), pos: t.pos, len: m[1].length }, { k: m[2] === '=' ? 'eq' : 'ne', pos: t.pos + m[1].length, len: m[2].length });
        if (m[3]) out.push({ k: 'word', v: m[3], pos: t.pos + m[1].length + m[2].length, len: m[3].length });
        continue;
      }
    }
    out.push(t);
  }
  return out;
}

// edit distance, only used to suggest a field name for a typo
function dist(a, b) {
  const m = a.length, n = b.length; if (Math.abs(m - n) > 3) return 9;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) { const cur = [i]; for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = cur; }
  return prev[n];
}
function suggestField(name, spec, aliases) {
  const low = String(name).toLowerCase();
  if (aliases && Object.prototype.hasOwnProperty.call(aliases, low)) return aliases[low];
  const names = Object.keys(spec);
  const pre = names.filter((n) => n.startsWith(low) || low.startsWith(n)); if (pre.length === 1) return pre[0];
  let best = null, bd = 3; for (const n of names) { const d = dist(low, n); if (d < bd) { bd = d; best = n; } }
  return best;
}

// spec: { field: { col, type: 'str'|'num'|'arr'|'bool' } }, text: [columns for free-text]
// opts: { aliases: { wrongName: 'rightName' } } - cross-source mistakes (events use `severity`, alerts use `level`)
function compile(src, spec, text, opts = {}) {
  src = String(src == null ? '' : src);
  if (src.length > MAX_LEN) throw new DqlError(`The query is too long (${src.length} characters; the limit is ${MAX_LEN})`, MAX_LEN, { len: src.length - MAX_LEN, hint: 'Shorten it, or split it into two searches.', code: 'too_long' });
  const toks = splitEquals(tokenize(src), spec); let p = 0; const params = {}; let n = 0; const terms = []; const warnings = [];
  const bind = (v, type = 'String') => { const k = `q${n++}`; params[k] = v; return `{${k}:${type}}`; };
  const peek = () => toks[p]; const next = () => toks[p++];
  const like = (v) => v.replace(/[\\%_]/g, (m) => '\\' + m).replace(/\*/g, '%');
  const addTerm = (t) => { if (terms.length >= MAX_TERMS) throw new DqlError(`Too many conditions (the limit is ${MAX_TERMS})`, 0, { hint: 'Remove some conditions or search a more specific field.', code: 'too_many' }); terms.push(t); };
  const valueSql = (f, def, tok, op, neg) => {
    const v = tok.v;
    if (def.type === 'num') {
      const x = Number(v);
      if (!Number.isFinite(x) || v === '') throw new DqlError(`'${f}' is a number field, but '${v}' is not a number`, tok.pos, { field: f, token: v, len: tok.len, hint: `Use a number, for example ${f}:10 or ${f} >= 10.`, code: 'not_a_number' });
      addTerm({ kind: 'field', field: f, op: op || '=', value: x, negated: neg }); return `${def.col} ${op || '='} ${bind(x, 'Float64')}`;
    }
    if (op && op !== '=') throw new DqlError(`'${f}' is a text field, so '${op}' cannot be used with it`, tok.pos, { field: f, token: op, len: op.length, hint: `Comparisons (> >= < <=) only work on number fields such as severity or level. For text use ${f}:value.`, code: 'op_on_text' });
    if (v === '*' && tok.k === 'word') { addTerm({ kind: 'field', field: f, op: 'exists', value: '*', negated: neg }); return def.type === 'arr' ? `notEmpty(${def.col})` : `${def.col} != ''`; }
    const wild = tok.k === 'word' && v.includes('*');
    addTerm({ kind: 'field', field: f, op: wild ? 'wild' : 'eq', value: v, negated: neg });
    if (def.type === 'bool') return `${def.col} = ${bind(['1', 'true', 'yes'].includes(v.toLowerCase()) ? 1 : 0, 'UInt8')}`;
    if (def.type === 'arr') return wild ? `arrayExists(x -> x ILIKE ${bind(like(v))}, ${def.col})` : `has(${def.col}, ${bind(v)})`;
    return wild ? `${def.col} ILIKE ${bind(like(v))}` : `${def.col} = ${bind(v)}`;
  };
  function primary(neg) {
    const t = peek();
    if (!t) throw new DqlError('The query ends too early: a condition is missing', src.length, { hint: 'Finish the last condition, or remove the trailing "and" / "or" / "not".', code: 'unexpected_end' });
    if (t.k === '(') { next(); const e = or(neg); if (!peek() || peek().k !== ')') throw new DqlError("A '(' is never closed", t.pos, { token: '(', len: 1, hint: "Add a matching ')'.", code: 'missing_paren' }); next(); return `(${e})`; }
    if (isKw(t, 'not')) { next(); if (!peek()) throw new DqlError("'not' needs a condition after it", t.pos, { token: 'not', len: 3, hint: 'For example: not user:root', code: 'unexpected_end' }); return `NOT (${primary(!neg)})`; }
    const after = toks[p + 1];
    if (t.k === 'word' && after && (after.k === ':' || after.k === 'op' || after.k === 'eq' || after.k === 'ne')) {
      const f = fieldOf(spec, t.v) || t.v; const def = fieldOf(spec, t.v) ? spec[fieldOf(spec, t.v)] : null;
      if (!def) {
        const sug = suggestField(t.v, spec, opts.aliases);
        throw new DqlError(`'${t.v}' is not a field you can search${sug ? `. Did you mean '${sug}'?` : ''}`, t.pos, { field: t.v, token: t.v, len: t.len, suggestion: sug || undefined, hint: sug ? `Use ${sug}:… instead. Open "Fields and operators" to see every field.` : 'Open "Fields and operators" to see every field you can use.', code: 'unknown_field' });
      }
      next(); const opTok = next();
      if (opTok.k === 'ne') { const vt = next(); if (!vt || !['word', 'str'].includes(vt.k)) throw new DqlError(`A value is missing after '${f}!='`, opTok.pos, { field: f, token: '!=', len: 2, hint: `For example: ${f}!=root`, code: 'value_expected' }); return `NOT (${valueSql(f, def, vt, null, !neg)})`; }
      if (opTok.k === 'op' || opTok.k === 'eq') { const vt = next(); if (!vt || !['word', 'str'].includes(vt.k)) throw new DqlError(`A value is missing after '${f} ${opTok.v || '='}'`, opTok.pos, { field: f, token: opTok.v || '=', len: opTok.len, hint: `For example: ${f} ${opTok.v || '='} 10`, code: 'value_expected' }); return valueSql(f, def, vt, opTok.k === 'eq' ? '=' : opTok.v, neg); }
      const v = peek();
      if (!v) throw new DqlError(`A value is missing after '${f}:'`, opTok.pos, { field: f, token: ':', len: 1, hint: `Type the value you are looking for, for example ${f}:${def.type === 'num' ? '10' : 'admin'}.`, example: `${f}:${def.type === 'num' ? '10' : 'admin'}`, code: 'value_expected' });
      if (v.k === '(') {
        next(); const parts = []; let joiner = 'OR';
        while (true) {
          const vt = next(); if (!vt) throw new DqlError("A '(' is never closed", v.pos, { token: '(', len: 1, hint: "Add a matching ')'.", code: 'missing_paren' });
          if (vt.k === ')') break; if (isKw(vt, 'or')) { joiner = 'OR'; continue; } if (isKw(vt, 'and')) { joiner = 'AND'; continue; }
          if (!['word', 'str'].includes(vt.k)) throw new DqlError(`Unexpected '${vt.v || vt.k}' in the list of values for '${f}'`, vt.pos, { field: f, token: vt.v || vt.k, len: vt.len, hint: `Write the list as ${f}:(value1 or value2).`, code: 'bad_list' });
          parts.push(valueSql(f, def, vt, null, neg));
        }
        if (!parts.length) throw new DqlError(`The list after '${f}:' is empty`, v.pos, { field: f, token: '()', len: 2, hint: `Put at least one value inside, for example ${f}:(a or b).`, code: 'empty_list' });
        return `(${parts.join(` ${joiner} `)})`;
      }
      if (!['word', 'str'].includes(v.k)) throw new DqlError(`A value is missing after '${f}:'`, v.pos, { field: f, token: v.v || v.k, len: v.len, hint: `Type the value after the colon, for example ${f}:admin.`, code: 'value_expected' });
      next(); return valueSql(f, def, v, null, neg);
    }
    if (t.k === 'word' || t.k === 'str') {
      next();
      if (t.k === 'word' && ['and', 'or'].includes(t.v.toLowerCase())) throw new DqlError(`'${t.v}' needs a condition on both sides`, t.pos, { token: t.v, len: t.len, hint: `Put a condition before and after '${t.v}', for example: user:root ${t.v.toLowerCase()} src_ip:10.0.0.5`, code: 'dangling_operator' });
      if (t.k === 'word') {
        // `user root` (no colon) searches the TEXT of events for both words: valid, but rarely intended
        if (fieldOf(spec, t.v)) warnings.push({ pos: t.pos, len: t.len, message: `'${t.v}' is a field name but has no ':' after it, so it is searched as plain text. Did you mean ${t.v}:value ?` });
        if (/^[A-Za-z_]+=/.test(t.v)) warnings.push({ pos: t.pos, len: t.len, message: `'${t.v.split('=')[0]}' is not a field you can filter on, so '${t.v}' is searched as plain text.` });
      }
      addTerm({ kind: 'text', field: '', op: 'text', value: t.v.replace(/\*/g, ''), negated: neg });
      const k = bind(t.v.replace(/\*/g, '')); return '(' + text.map((c) => `positionCaseInsensitive(${c}, ${k}) > 0`).join(' OR ') + ')';
    }
    if (t.k === ')') throw new DqlError("There is a ')' with no '(' before it", t.pos, { token: ')', len: 1, hint: "Remove the ')' or add a '(' before it.", code: 'extra_paren' });
    const shown = t.k === 'op' ? t.v : (t.k === 'eq' ? '=' : t.k === 'ne' ? '!=' : t.k);
    throw new DqlError(`'${shown}' is in the wrong place`, t.pos, { token: shown, len: t.len, hint: 'A field name must come first, for example severity >= 10 or user:root.', code: 'unexpected_token' });
  }
  function and(neg) { let e = primary(neg); while (peek() && peek().k !== ')' && !isKw(peek(), 'or')) { if (isKw(peek(), 'and')) next(); e = `${e} AND ${primary(neg)}`; } return e; }
  function or(neg) { let e = and(neg); while (isKw(peek(), 'or')) { next(); e = `(${e}) OR (${and(neg)})`; } return e; }
  toks.forEach((t, i) => { const nx = toks[i + 1]; if (t.k === 'word' && nx && [':', 'op', 'eq', 'ne'].includes(nx.k) && fieldOf(spec, t.v)) t.v = fieldOf(spec, t.v); });      // canonical field names
  const normalized = normalize(toks);
  if (!toks.length) return { sql: '1', params: {}, normalized: '', terms: [], fields: [], warnings: [] };
  const sql = or(false);
  if (p < toks.length) { const x = toks[p]; const shown = x.v || (x.k === 'eq' ? '=' : x.k === 'ne' ? '!=' : x.k); throw new DqlError(`'${shown}' is in the wrong place`, x.pos, { token: shown, len: x.len, hint: x.k === ')' ? "Remove the ')' or add a '(' before it." : 'Join conditions with and / or.', code: 'unexpected_token' }); }
  const fields = [...new Set(terms.filter((t) => t.kind === 'field' && !t.negated).map((t) => t.field))];
  return { sql: `(${sql})`, params, normalized, terms, fields, warnings };
}

// canonical text: single spaces, lower-case and/or/not, no space around ':' / '=' / '!=' or inside parentheses, phrases quoted. `field = value` becomes `field:value`.
function normalize(toks) {
  const parts = toks.map((t) => {
    if (t.k === 'word') return { k: 'w', s: ['and', 'or', 'not'].includes(t.v.toLowerCase()) ? t.v.toLowerCase() : t.v };
    if (t.k === 'str') return { k: 'w', s: `"${t.v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` };
    if (t.k === 'op') return { k: 'op', s: t.v };
    if (t.k === 'eq') return { k: ':', s: ':' };
    if (t.k === 'ne') return { k: 'ne', s: '!=' };
    return { k: t.k, s: t.k };
  });
  let out = '';
  parts.forEach((x, i) => {
    const pk = i ? parts[i - 1].k : null;
    const glued = i === 0 || x.k === ':' || x.k === 'ne' || pk === ':' || pk === 'ne' || pk === '(' || x.k === ')';
    out += (glued ? '' : ' ') + x.s;
  });
  return out;
}

module.exports = { compile, DqlError, tokenize, normalize, suggestField, MAX_LEN, MAX_TERMS };
