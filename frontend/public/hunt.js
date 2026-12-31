// Threat Hunting logic that needs no DOM: the guided search builder (conditions <-> query text), a client-side check of the query text that mirrors the server's
// parser (same errors, same positions), starter searches, plain-language descriptions, chart ticks and saved-search handling.
// The server (backend/api/src/dql.js) stays the authority: it re-validates everything and only ever emits whitelisted fields and bound parameters.
// Tested in frontend/test/hunt.test.cjs against the shared vectors in backend/tests/hunt_vectors.json.

const ZONE = 'Asia/Kolkata';                       // the console shows times in IST; the API and database use UTC
const fmt = (opts) => new Intl.DateTimeFormat('en-GB', { timeZone: ZONE, hour12: false, ...opts });
const F_TIME = fmt({ hour: '2-digit', minute: '2-digit' }), F_DAY = fmt({ day: '2-digit', month: 'short' }), F_FULL = fmt({ day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });

// ------------------------------------------------------------------ query text: tokenizer + checker (a port of backend/api/src/dql.js, without SQL)
const MAX_LEN = 1000, MAX_TERMS = 30;
export class QueryError extends Error { constructor(msg, pos, extra) { super(msg); this.pos = pos; Object.assign(this, extra || {}); } }
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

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
      if (j >= src.length) throw new QueryError('The quote that starts here is never closed', i, { token: src.slice(i, i + 20), len: Math.min(20, src.length - i), hint: 'Add a closing " at the end of the text value.', code: 'unterminated_quote' });
      t.push({ k: 'str', v: s, pos: i, len: j + 1 - i }); i = j + 1; continue;
    }
    let j = i; while (j < src.length && !/[\s():"<>]/.test(src[j])) j++;
    t.push({ k: 'word', v: src.slice(i, j), pos: i, len: j - i }); i = j;
  }
  return t;
}
const isKw = (tok, w) => tok && tok.k === 'word' && tok.v.toLowerCase() === w;
const fieldOf = (spec, name) => (has(spec, name) ? name : (has(spec, String(name).toLowerCase()) ? String(name).toLowerCase() : null));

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
function dist(a, b) {
  const m = a.length, n = b.length; if (Math.abs(m - n) > 3) return 9;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) { const cur = [i]; for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = cur; }
  return prev[n];
}
export function suggestField(name, spec, aliases) {
  const low = String(name).toLowerCase();
  if (aliases && has(aliases, low)) return aliases[low];
  const names = Object.keys(spec);
  const pre = names.filter((n) => n.startsWith(low) || low.startsWith(n)); if (pre.length === 1) return pre[0];
  let best = null, bd = 3; for (const n of names) { const d = dist(low, n); if (d < bd) { bd = d; best = n; } }
  return best;
}
function normalizeTokens(toks) {
  const parts = toks.map((t) => {
    if (t.k === 'word') return { k: 'w', s: ['and', 'or', 'not'].includes(t.v.toLowerCase()) ? t.v.toLowerCase() : t.v };
    if (t.k === 'str') return { k: 'w', s: `"${t.v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` };
    if (t.k === 'op') return { k: 'op', s: t.v };
    if (t.k === 'eq') return { k: ':', s: ':' };
    if (t.k === 'ne') return { k: 'ne', s: '!=' };
    return { k: t.k, s: t.k };
  });
  let out = '';
  parts.forEach((x, i) => { const pk = i ? parts[i - 1].k : null; const glued = i === 0 || x.k === ':' || x.k === 'ne' || pk === ':' || pk === 'ne' || pk === '(' || x.k === ')'; out += (glued ? '' : ' ') + x.s; });
  return out;
}

// fields: { name: { type } } of the chosen data source. Returns { ok:true, normalized, ast, terms, fields, warnings } or { ok:false, error } (error: message, code, pos, len, token, field, hint, suggestion).
export function checkQuery(src, fields, aliases) {
  try { return Object.assign({ ok: true }, parse(String(src == null ? '' : src), fields, aliases || {})); }
  catch (e) { if (e instanceof QueryError) return { ok: false, error: { message: e.message, code: e.code, pos: e.pos, len: e.len, token: e.token, field: e.field, hint: e.hint, suggestion: e.suggestion } }; throw e; }
}
function parse(src, spec, aliases) {
  if (src.length > MAX_LEN) throw new QueryError(`The query is too long (${src.length} characters; the limit is ${MAX_LEN})`, MAX_LEN, { len: src.length - MAX_LEN, hint: 'Shorten it, or split it into two searches.', code: 'too_long' });
  const toks = splitEquals(tokenize(src), spec); let p = 0; const terms = []; const warnings = [];
  const peek = () => toks[p]; const next = () => toks[p++];
  const addTerm = (t) => { if (terms.length >= MAX_TERMS) throw new QueryError(`Too many conditions (the limit is ${MAX_TERMS})`, 0, { hint: 'Remove some conditions or search a more specific field.', code: 'too_many' }); terms.push(t); };
  const value = (f, def, tok, op, neg) => {
    const v = tok.v;
    if (def.type === 'num') {
      const x = Number(v);
      if (!Number.isFinite(x) || v === '') throw new QueryError(`'${f}' is a number field, but '${v}' is not a number`, tok.pos, { field: f, token: v, len: tok.len, hint: `Use a number, for example ${f}:10 or ${f} >= 10.`, code: 'not_a_number' });
      addTerm({ kind: 'field', field: f, op: op || '=', value: x, negated: neg }); return { type: 'term', field: f, ftype: 'num', op: op || '=', value: x };
    }
    if (op && op !== '=') throw new QueryError(`'${f}' is a text field, so '${op}' cannot be used with it`, tok.pos, { field: f, token: op, len: op.length, hint: `Comparisons (> >= < <=) only work on number fields such as severity or level. For text use ${f}:value.`, code: 'op_on_text' });
    if (v === '*' && tok.k === 'word') { addTerm({ kind: 'field', field: f, op: 'exists', value: '*', negated: neg }); return { type: 'term', field: f, ftype: def.type, op: 'exists', value: '*' }; }
    const wild = tok.k === 'word' && v.includes('*');
    addTerm({ kind: 'field', field: f, op: wild ? 'wild' : 'eq', value: v, negated: neg });
    return { type: 'term', field: f, ftype: def.type, op: wild ? 'wild' : 'eq', value: v };
  };
  function primary(neg) {
    const t = peek();
    if (!t) throw new QueryError('The query ends too early: a condition is missing', src.length, { hint: 'Finish the last condition, or remove the trailing "and" / "or" / "not".', code: 'unexpected_end' });
    if (t.k === '(') { next(); const e = or(neg); if (!peek() || peek().k !== ')') throw new QueryError("A '(' is never closed", t.pos, { token: '(', len: 1, hint: "Add a matching ')'.", code: 'missing_paren' }); next(); return { type: 'group', x: e }; }
    if (isKw(t, 'not')) { next(); if (!peek()) throw new QueryError("'not' needs a condition after it", t.pos, { token: 'not', len: 3, hint: 'For example: not user:root', code: 'unexpected_end' }); return { type: 'not', x: primary(!neg) }; }
    const after = toks[p + 1];
    if (t.k === 'word' && after && (after.k === ':' || after.k === 'op' || after.k === 'eq' || after.k === 'ne')) {
      const real = fieldOf(spec, t.v); const f = real || t.v; const def = real ? spec[real] : null;
      if (!def) {
        const sug = suggestField(t.v, spec, aliases);
        throw new QueryError(`'${t.v}' is not a field you can search${sug ? `. Did you mean '${sug}'?` : ''}`, t.pos, { field: t.v, token: t.v, len: t.len, suggestion: sug || undefined, hint: sug ? `Use ${sug}:… instead. Open "Fields and operators" to see every field.` : 'Open "Fields and operators" to see every field you can use.', code: 'unknown_field' });
      }
      next(); const opTok = next();
      if (opTok.k === 'ne') { const vt = next(); if (!vt || !['word', 'str'].includes(vt.k)) throw new QueryError(`A value is missing after '${f}!='`, opTok.pos, { field: f, token: '!=', len: 2, hint: `For example: ${f}!=root`, code: 'value_expected' }); return { type: 'not', x: value(f, def, vt, null, !neg) }; }
      if (opTok.k === 'op' || opTok.k === 'eq') { const vt = next(); if (!vt || !['word', 'str'].includes(vt.k)) throw new QueryError(`A value is missing after '${f} ${opTok.v || '='}'`, opTok.pos, { field: f, token: opTok.v || '=', len: opTok.len, hint: `For example: ${f} ${opTok.v || '='} 10`, code: 'value_expected' }); return value(f, def, vt, opTok.k === 'eq' ? '=' : opTok.v, neg); }
      const v = peek();
      if (!v) throw new QueryError(`A value is missing after '${f}:'`, opTok.pos, { field: f, token: ':', len: 1, hint: `Type the value you are looking for, for example ${f}:${def.type === 'num' ? '10' : 'admin'}.`, example: `${f}:${def.type === 'num' ? '10' : 'admin'}`, code: 'value_expected' });
      if (v.k === '(') {
        next(); const parts = []; let joiner = 'or';
        while (true) {
          const vt = next(); if (!vt) throw new QueryError("A '(' is never closed", v.pos, { token: '(', len: 1, hint: "Add a matching ')'.", code: 'missing_paren' });
          if (vt.k === ')') break; if (isKw(vt, 'or')) { joiner = 'or'; continue; } if (isKw(vt, 'and')) { joiner = 'and'; continue; }
          if (!['word', 'str'].includes(vt.k)) throw new QueryError(`Unexpected '${vt.v || vt.k}' in the list of values for '${f}'`, vt.pos, { field: f, token: vt.v || vt.k, len: vt.len, hint: `Write the list as ${f}:(value1 or value2).`, code: 'bad_list' });
          parts.push(value(f, def, vt, null, neg));
        }
        if (!parts.length) throw new QueryError(`The list after '${f}:' is empty`, v.pos, { field: f, token: '()', len: 2, hint: `Put at least one value inside, for example ${f}:(a or b).`, code: 'empty_list' });
        return { type: 'list', field: f, ftype: def.type, joiner, items: parts };
      }
      if (!['word', 'str'].includes(v.k)) throw new QueryError(`A value is missing after '${f}:'`, v.pos, { field: f, token: v.v || v.k, len: v.len, hint: `Type the value after the colon, for example ${f}:admin.`, code: 'value_expected' });
      next(); return value(f, def, v, null, neg);
    }
    if (t.k === 'word' || t.k === 'str') {
      next();
      if (t.k === 'word' && ['and', 'or'].includes(t.v.toLowerCase())) throw new QueryError(`'${t.v}' needs a condition on both sides`, t.pos, { token: t.v, len: t.len, hint: `Put a condition before and after '${t.v}', for example: user:root ${t.v.toLowerCase()} src_ip:10.0.0.5`, code: 'dangling_operator' });
      if (t.k === 'word') {
        if (fieldOf(spec, t.v)) warnings.push({ pos: t.pos, len: t.len, message: `'${t.v}' is a field name but has no ':' after it, so it is searched as plain text. Did you mean ${t.v}:value ?` });
        if (/^[A-Za-z_]+=/.test(t.v)) warnings.push({ pos: t.pos, len: t.len, message: `'${t.v.split('=')[0]}' is not a field you can filter on, so '${t.v}' is searched as plain text.` });
      }
      addTerm({ kind: 'text', field: '', op: 'text', value: t.v.replace(/\*/g, ''), negated: neg });
      return { type: 'text', value: t.v };
    }
    if (t.k === ')') throw new QueryError("There is a ')' with no '(' before it", t.pos, { token: ')', len: 1, hint: "Remove the ')' or add a '(' before it.", code: 'extra_paren' });
    const shown = t.k === 'op' ? t.v : (t.k === 'eq' ? '=' : t.k === 'ne' ? '!=' : t.k);
    throw new QueryError(`'${shown}' is in the wrong place`, t.pos, { token: shown, len: t.len, hint: 'A field name must come first, for example severity >= 10 or user:root.', code: 'unexpected_token' });
  }
  function and(neg) { const xs = [primary(neg)]; while (peek() && peek().k !== ')' && !isKw(peek(), 'or')) { if (isKw(peek(), 'and')) next(); xs.push(primary(neg)); } return xs.length === 1 ? xs[0] : { type: 'and', xs }; }
  function or(neg) { const xs = [and(neg)]; while (isKw(peek(), 'or')) { next(); xs.push(and(neg)); } return xs.length === 1 ? xs[0] : { type: 'or', xs }; }
  toks.forEach((t, i) => { const nx = toks[i + 1]; if (t.k === 'word' && nx && [':', 'op', 'eq', 'ne'].includes(nx.k) && fieldOf(spec, t.v)) t.v = fieldOf(spec, t.v); });
  const normalized = normalizeTokens(toks);
  if (!toks.length) return { normalized: '', ast: null, terms: [], fields: [], warnings: [] };
  const ast = or(false);
  if (p < toks.length) { const x = toks[p]; const shown = x.v || (x.k === 'eq' ? '=' : x.k === 'ne' ? '!=' : x.k); throw new QueryError(`'${shown}' is in the wrong place`, x.pos, { token: shown, len: x.len, hint: x.k === ')' ? "Remove the ')' or add a '(' before it." : 'Join conditions with and / or.', code: 'unexpected_token' }); }
  const fieldsUsed = [...new Set(terms.filter((t) => t.kind === 'field' && !t.negated).map((t) => t.field))];
  return { normalized, ast, terms, fields: fieldsUsed, warnings };
}

// ------------------------------------------------------------------ the guided builder: conditions <-> query text
export const OPERATORS = {
  str: [['is', 'is', true], ['is_not', 'is not', true], ['any', 'is any of (comma separated)', true], ['contains', 'contains', true], ['starts', 'starts with', true], ['exists', 'has any value', false], ['missing', 'is empty', false]],
  num: [['eq', 'is', true], ['ne', 'is not', true], ['gte', 'is at least (≥)', true], ['gt', 'is more than (>)', true], ['lte', 'is at most (≤)', true], ['lt', 'is less than (<)', true]],
  arr: [['has', 'includes', true], ['not_has', 'does not include', true], ['any', 'includes any of (comma separated)', true], ['like', 'includes something like', true], ['exists', 'has any value', false], ['missing', 'is empty', false]],
  bool: [['true', 'is true', false], ['false', 'is false', false]],
};
export const operatorsFor = (type) => (OPERATORS[type] || OPERATORS.str).map(([id, label, needsValue]) => ({ id, label, needsValue }));
export const defaultOperator = (type) => operatorsFor(type)[0].id;

// a value is written bare only when that is unambiguous; anything else is quoted (a quoted value is always an exact match, never a wildcard)
const BARE = /^[A-Za-z0-9_.\-/@]+$/;
export const quoteValue = (v) => (BARE.test(v) && !/^(and|or|not)$/i.test(v) ? v : `"${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
const SYMBOL = { gte: '>=', gt: '>', lte: '<=', lt: '<' };

// returns the DQL text for one condition, or null when it is incomplete; { error } when the value cannot be used with that operator
export function conditionToQuery(c, fieldType) {
  const type = fieldType || 'str'; const f = c.field; const op = c.op || defaultOperator(type); const v = String(c.value == null ? '' : c.value).trim();
  const def = operatorsFor(type).find((o) => o.id === op); if (!f || !def) return null;
  if (def.needsValue && v === '') return null;
  if (type === 'num') {
    if (!Number.isFinite(Number(v))) return { error: `'${v}' is not a number` };
    if (SYMBOL[op]) return `${f} ${SYMBOL[op]} ${Number(v)}`;
    return `${op === 'ne' ? 'not ' : ''}${f}:${Number(v)}`;
  }
  if (type === 'bool') return `${f}:${op === 'true' ? 'true' : 'false'}`;
  if (op === 'exists') return `${f}:*`;
  if (op === 'missing') return `not ${f}:*`;
  if (op === 'any') { const vals = v.split(',').map((x) => x.trim()).filter(Boolean); if (!vals.length) return null; return vals.length === 1 ? `${f}:${quoteValue(vals[0])}` : `${f}:(${vals.map(quoteValue).join(' or ')})`; }
  if (op === 'contains' || op === 'starts' || op === 'like') {
    if (!/^[A-Za-z0-9_.\-/@]+$/.test(v)) return { error: `'contains', 'starts with' and 'something like' work on a single word without spaces or symbols. Use 'is' for an exact phrase, or search the text in Advanced query.` };
    return `${f}:${op === 'starts' ? v + '*' : '*' + v + '*'}`;
  }
  const clause = `${f}:${quoteValue(v)}`;
  return op === 'is_not' || op === 'not_has' ? `not ${clause}` : clause;
}
// conds: [{field, op, value}], joiner 'and'|'or' ("all of these" / "any of these"). Incomplete rows are skipped; the first unusable one is reported.
export function buildQuery(conds, joiner, fields) {
  const parts = []; const errors = [];
  conds.forEach((c, i) => { const r = conditionToQuery(c, fields && fields[c.field] ? fields[c.field].type : 'str'); if (r && r.error) errors.push({ index: i, message: r.error }); else if (r) parts.push(r); });
  const j = joiner === 'or' ? ' or ' : ' and ';
  const text = parts.length > 1 && joiner === 'or' ? parts.map((p) => (/ (and|or) |^not /.test(p) ? `(${p})` : p)).join(j) : parts.join(j);
  return { text, errors, complete: errors.length === 0 && parts.length === conds.filter((c) => c.field).length };
}

// Turn query text back into builder rows when it is simple enough ("c1 and c2 and ..." or "c1 or c2 or ..." of plain conditions); null otherwise.
// This is what lets a saved search, a link or a browser reload reopen in the builder instead of only in Advanced.
export function queryToConditions(src, fields, aliases) {
  const r = checkQuery(src, fields, aliases); if (!r.ok) return null; if (!r.ast) return { joiner: 'and', conds: [] };
  const top = r.ast; const kind = top.type === 'or' ? 'or' : 'and'; const items = top.type === 'and' || top.type === 'or' ? top.xs : [top]; const conds = [];
  for (const it of items) {
    let neg = false, n = it; if (n.type === 'not') { neg = true; n = n.x; }
    if (n.type === 'group') return null;
    if (n.type === 'text') return null;
    if (n.type === 'list') { if (neg || n.joiner !== 'or' || n.items.some((x) => x.op !== 'eq')) return null; conds.push({ field: n.field, op: 'any', value: n.items.map((x) => x.value).join(', ') }); continue; }
    if (n.type !== 'term') return null;
    const t = n.ftype; let op;
    if (t === 'num') { op = { '>=': 'gte', '>': 'gt', '<=': 'lte', '<': 'lt', '=': neg ? 'ne' : 'eq' }[n.op]; if (!op || (neg && n.op !== '=')) return null; conds.push({ field: n.field, op, value: String(n.value) }); continue; }
    if (t === 'bool') { if (neg) return null; conds.push({ field: n.field, op: String(n.value).toLowerCase().match(/^(1|true|yes)$/) ? 'true' : 'false', value: '' }); continue; }
    if (n.op === 'exists') { conds.push({ field: n.field, op: neg ? 'missing' : 'exists', value: '' }); continue; }
    if (n.op === 'wild') {
      const v = String(n.value); if (neg) return null;
      if (/^\*[^*]+\*$/.test(v)) { conds.push({ field: n.field, op: t === 'arr' ? 'like' : 'contains', value: v.slice(1, -1) }); continue; }
      if (/^[^*]+\*$/.test(v)) { conds.push({ field: n.field, op: 'starts', value: v.slice(0, -1) }); continue; }
      return null;
    }
    conds.push({ field: n.field, op: t === 'arr' ? (neg ? 'not_has' : 'has') : (neg ? 'is_not' : 'is'), value: String(n.value) });
  }
  // an "or" of conditions that contain a negation reads differently in the builder than in the text: keep it in Advanced
  if (kind === 'or' && items.some((x) => x.type === 'not')) return null;
  return { joiner: kind, conds };
}

// ------------------------------------------------------------------ starter searches: plain-language examples an L1 analyst can click
// ask: the one value the analyst must fill in (the builder opens with that box focused)
export const STARTERS = {
  events: [
    { id: 'failed-logins', title: 'Failed logins', text: 'Every failed sign-in attempt (ssh, PAM, Windows ...).', conds: [{ field: 'rule_groups', op: 'has', value: 'authentication_failed' }], joiner: 'and' },
    { id: 'success-logins', title: 'Successful logins', text: 'Every successful sign-in.', conds: [{ field: 'rule_groups', op: 'has', value: 'authentication_success' }], joiner: 'and' },
    { id: 'high-sev', title: 'High and critical events', text: 'Events that matched a rule of severity 10 or more.', conds: [{ field: 'severity', op: 'gte', value: '10' }], joiner: 'and' },
    { id: 'host', title: 'Activity from a host', text: 'Everything one machine reported.', conds: [{ field: 'hostname', op: 'is', value: '' }], joiner: 'and', ask: 'hostname' },
    { id: 'ip', title: 'Activity from an IP address', text: 'Events where this address is the source.', conds: [{ field: 'src_ip', op: 'is', value: '' }], joiner: 'and', ask: 'src_ip' },
    { id: 'user', title: 'Activity by a user', text: 'Events about one account.', conds: [{ field: 'user', op: 'is', value: '' }], joiner: 'and', ask: 'user' },
    { id: 'rule', title: 'Events for a rule', text: 'Every event one detection rule fired on, e.g. wazuh-5760 (sshd: authentication failed).', conds: [{ field: 'rule_id', op: 'is', value: 'wazuh-5760' }], joiner: 'and', ask: 'rule_id' },
  ],
  alerts: [
    { id: 'crit', title: 'Critical alerts', text: 'Alerts of level 13 to 15.', conds: [{ field: 'level', op: 'gte', value: '13' }], joiner: 'and' },
    { id: 'high', title: 'High and critical alerts', text: 'Alerts of level 10 or more.', conds: [{ field: 'level', op: 'gte', value: '10' }], joiner: 'and' },
    { id: 'medium', title: 'Medium alerts', text: 'Alerts of level 7 to 9.', conds: [{ field: 'level', op: 'gte', value: '7' }, { field: 'level', op: 'lt', value: '10' }], joiner: 'and' },
    { id: 'a-failed-logins', title: 'Failed-login alerts', text: 'Alerts raised for failed sign-ins.', conds: [{ field: 'groups', op: 'has', value: 'authentication_failed' }], joiner: 'and' },
    { id: 'a-host', title: 'Alerts on a host', text: 'Everything detected on one machine.', conds: [{ field: 'hostname', op: 'is', value: '' }], joiner: 'and', ask: 'hostname' },
    { id: 'a-ip', title: 'Alerts from an IP address', text: 'Alerts where this address is the source.', conds: [{ field: 'src_ip', op: 'is', value: '' }], joiner: 'and', ask: 'src_ip' },
    { id: 'a-rule', title: 'Alerts for a rule', text: 'Every alert one rule raised, e.g. wazuh-5760.', conds: [{ field: 'rule_id', op: 'is', value: 'wazuh-5760' }], joiner: 'and', ask: 'rule_id' },
  ],
};

// ------------------------------------------------------------------ explaining things
export const RANGE_NAMES = { '15m': 'the last 15 minutes', '1h': 'the last hour', '6h': 'the last 6 hours', '24h': 'the last 24 hours', '7d': 'the last 7 days', '30d': 'the last 30 days', '90d': 'the last 90 days' };
// scope (from the API) -> the sentence shown next to the results
export function describeScope(scope, hostnameOf) {
  if (!scope) return '';
  const what = scope.index === 'alerts' ? 'alerts' : 'events';
  const inst = (t) => { const ms = Date.parse(String(t).replace(' ', 'T') + 'Z'); return Number.isFinite(ms) ? F_FULL.format(ms) : String(t); };
  const range = scope.range === 'custom' ? `${inst(scope.from)} to ${inst(scope.to)} IST` : (RANGE_NAMES[scope.range] || 'the last 24 hours');
  const where = scope.asset ? ` on ${hostnameOf ? hostnameOf(scope.asset) : scope.asset}` : ' on all assets';
  const demo = scope.demo === 'hide' ? ', without demo data' : scope.demo === 'only' ? ', demo data only' : '';
  return `${scope.query ? 'Matching ' : 'All '}${what}${where}, ${range}${demo}`;
}
// API / client error -> { title, body, hint, mark: {pos, len} | null }
export function explainError(e) {
  if (!e) return null;
  const code = e.code || '';
  const known = { unknown_field: 'Unknown field', value_expected: 'A value is missing', not_a_number: 'Not a number', op_on_text: 'Operator does not fit this field', unterminated_quote: 'Unclosed quote', missing_paren: 'Unclosed bracket', extra_paren: 'Extra bracket',
    dangling_operator: 'and / or is missing a side', unexpected_end: 'The query stops too early', unexpected_token: 'Something is in the wrong place', too_long: 'Query too long', too_many: 'Too many conditions', bad_list: 'Problem in a list of values', empty_list: 'Empty list',
    bad_index: 'Unknown data source', bad_time: 'Problem with the time range', bad_demo: 'Problem with the demo-data setting' };
  return { title: known[code] || 'The search could not be run', body: e.message || e.error || '', hint: e.hint || '', mark: Number.isFinite(e.pos) && code && !['bad_index', 'bad_time', 'bad_demo'].includes(code) ? { pos: e.pos, len: Math.max(1, e.len || (e.token ? e.token.length : 1)) } : null, suggestion: e.suggestion || '' };
}
// how a result column should read: which columns to show, hiding the ones that are empty in every row (but never one the query filters on)
export function visibleColumns(columns, rows, matched = [], pinned = ['ts']) {
  const empty = (c) => rows.length > 0 && rows.every((r) => { const v = r[c]; return v === '' || v === null || v === undefined || (Array.isArray(v) && !v.length); });
  return { shown: columns.filter((c) => pinned.includes(c) || matched.includes(c) || !empty(c)), hidden: columns.filter((c) => !pinned.includes(c) && !matched.includes(c) && empty(c)) };
}

// ------------------------------------------------------------------ chart: nice ticks on a continuous time axis, in IST
const dayKey = (ms) => F_DAY.format(ms);
export const bucketRange = (startMs, bucketSec) => { const a = F_FULL.format(startMs), b = F_TIME.format(startMs + bucketSec * 1000); return bucketSec >= 86400 ? F_DAY.format(startMs) : `${a} – ${b} IST`; };
// ticks: [{ i, label, sub }] for the bars that should carry a label. The label step is the smallest "round" interval (a multiple of the bucket: 5 min, 1 h, 6 h, 1 day ...) that
// keeps the labels at least `minPx` apart; labels sit on IST wall-clock boundaries (bars are IST-aligned by the server), so they read 00:00, 06:00 ... never 23:30.
const STEPS = [60, 300, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 1209600, 2592000];
const IST_OFFSET_S = 19800;
export function timeTicks(starts, bucketSec, plotPx, minPx = 84) {
  if (!starts.length) return [];
  const maxLabels = Math.max(2, Math.floor(plotPx / minPx)); const span = (starts[starts.length - 1] - starts[0]) / 1000 + bucketSec;
  const step = STEPS.find((s) => s >= bucketSec && s % bucketSec === 0 && span / s <= maxLabels) || STEPS[STEPS.length - 1];
  let out = []; starts.forEach((ms, i) => { if ((Math.floor(ms / 1000) + IST_OFFSET_S) % step === 0) out.push({ i, ms }); });
  if (out.length < 2) out = [{ i: 0, ms: starts[0] }, ...(starts.length > 1 ? [{ i: starts.length - 1, ms: starts[starts.length - 1] }] : [])].filter((x, k, a) => k === 0 || (x.i - a[0].i) * (plotPx / starts.length) >= minPx * 0.9);
  let prevDay = '';
  return out.map(({ i, ms }) => { const dk = dayKey(ms); const first = dk !== prevDay; prevDay = dk; return { i, label: bucketSec >= 86400 ? F_DAY.format(ms) : F_TIME.format(ms), sub: first && bucketSec < 86400 ? dk : '' }; });
}
export const bucketName = (sec) => (sec >= 86400 ? `${sec / 86400} day${sec >= 172800 ? 's' : ''}` : sec >= 3600 ? `${sec / 3600} hour${sec >= 7200 ? 's' : ''}` : `${sec / 60} minute${sec >= 120 ? 's' : ''}`);
export function niceMax(n) { if (n <= 4) return Math.max(n, 1); const p = Math.pow(10, Math.floor(Math.log10(n))); const m = n / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; }

// ------------------------------------------------------------------ saved searches: everything that defines the search, restorable from a link or a saved entry
const SAVED_KEYS = ['index', 'q', 'range', 'from', 'to', 'asset', 'demo', 'cols', 'order'];
export function serializeSearch(f) {
  const o = { v: 1 }; for (const k of SAVED_KEYS) if (f && f[k] !== undefined && f[k] !== null && f[k] !== '') o[k] = String(f[k]).slice(0, 1000);
  return JSON.stringify(o);
}
// accepts the new JSON form, the older "index=events&q=..." hash-query form, or a bare query; returns a filter object (only known keys, strings)
export function restoreSearch(text) {
  const s = String(text || '').trim(); if (!s) return {};
  if (s[0] === '{') { try { const o = JSON.parse(s); if (o && typeof o === 'object' && !Array.isArray(o)) return Object.fromEntries(SAVED_KEYS.filter((k) => typeof o[k] === 'string' && o[k] !== '').map((k) => [k, o[k]])); } catch { /* fall through */ } return {}; }
  if (/^[a-z_]+=/.test(s) && /(^|&)(q|index|range)=/.test(s)) { const p = new URLSearchParams(s); return Object.fromEntries(SAVED_KEYS.filter((k) => p.get(k)).map((k) => [k, p.get(k)])); }
  return { q: s.slice(0, 1000) };
}
export const searchLabel = (f) => { const idx = f && f.index === 'alerts' ? 'Alerts' : 'Events'; const q = f && f.q ? f.q : 'everything'; return `${idx}: ${q.length > 40 ? q.slice(0, 40) + '…' : q}`; };
