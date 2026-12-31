'use strict';
// ClickHouse HTTP client with server-side parameter binding ({name:Type}) - user input is NEVER concatenated into SQL.
const URL_ = process.env.CLICKHOUSE_URL || 'http://clickhouse:8123';
const USER = process.env.CH_API_USER || 'siem_api';
const PASS = process.env.CH_API_PASSWORD || '';

const LIMITS = {
  max_execution_time: 20, max_result_rows: 50000, result_overflow_mode: 'break',
  max_memory_usage: 1500000000, max_rows_to_read: 400000000, read_overflow_mode: 'break',
};

// A typed time parameter ({a:DateTime64(3)}) is parsed by ClickHouse in the SERVER's time zone. If that is not UTC (a VM set to IST, say) every time
// range shifts and the newest rows fall outside it. Parse them as UTC explicitly: this works on every ClickHouse version and on any server zone.
const utcParams = (sql) => sql.replace(/\{(\w+):DateTime64\((\d)\)\}/g, "toDateTime64({$1:String}, $2, 'UTC')");

// ClickHouse echoes the query inside its error text and puts the error name, "(UNKNOWN_TABLE)" or "(ACCESS_DENIED)", at the END. The message is cut short, so keep the name:
// callers use it to tell a missing migration from any other failure.
function errorText(text) {
  const head = text.slice(0, 300);
  const name = (text.match(/\(([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\)/g) || []).pop();
  return name && !head.includes(name) ? `${head} ... ${name}` : head;
}

async function raw(sql, params = {}, { write = false, timeoutMs = 25000, settings = {} } = {}) {
  sql = utcParams(sql);
  const q = new URLSearchParams({ database: 'siem', default_format: 'JSONEachRow', output_format_json_quote_64bit_integers: '0', ...LIMITS, ...settings });      // `settings` lets one query ask for a tighter limit (the exposure view bounds every source)
  for (const [k, v] of Object.entries(params)) q.set('param_' + k, Array.isArray(v) ? '[' + v.map((x) => `'${String(x).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`).join(',') + ']' : String(v));
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(`${URL_}/?${q}`, {
      method: 'POST', body: sql, signal: ctl.signal,
      headers: { 'X-ClickHouse-User': USER, 'X-ClickHouse-Key': PASS },
    });
    const text = await r.text();
    if (!r.ok) { const e = new Error('clickhouse: ' + errorText(text)); e.status = 502; throw e; }
    return text;
  } finally { clearTimeout(t); }
}

async function query(sql, params, opts) {
  const text = await raw(sql, params, opts);
  return text.split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

async function insert(table, rows) {
  if (!rows.length) return;
  const q = new URLSearchParams({ database: 'siem', query: `INSERT INTO ${table} FORMAT JSONEachRow`, date_time_input_format: 'best_effort' });
  const r = await fetch(`${URL_}/?${q}`, { method: 'POST', body: rows.map((x) => JSON.stringify(x)).join('\n'),
    headers: { 'X-ClickHouse-User': USER, 'X-ClickHouse-Key': PASS } });
  if (!r.ok) { const e = new Error('clickhouse insert: ' + errorText(await r.text())); e.status = 502; throw e; }
}

async function ping() {
  try { const r = await fetch(URL_ + '/ping', { signal: AbortSignal.timeout(2500) }); return r.ok; } catch { return false; }
}

const ts = (d) => d.toISOString().replace('T', ' ').replace('Z', '');
module.exports = { errorText, query, insert, ping, ts, utcParams };
