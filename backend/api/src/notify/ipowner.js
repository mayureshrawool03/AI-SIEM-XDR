'use strict';
// Optional address-ownership lookup (RDAP) for the addresses a finding names. OFF unless NOTIFY_RDAP_URL is set, because it sends an IP address to an outside service.
//   * only a PUBLIC address is ever sent (never a private, loopback, link-local, documentation or reserved one), and nothing else from an event: no host, user or message;
//   * a hard timeout, a small cap on lookups per run, an in-memory cache (answers 24 h, failures 5 min, so an outage is retried soon but not on every message);
//   * every request to the outside service is written to the audit log (address, service, outcome);
//   * a failed lookup is reported as FAILED, never as "no owner" and never as "no threat": the caller shows the reason;
//   * the answer is attributed: source service, the registry's own name/handle/country as returned, and the time of the lookup. Nothing is inferred from it.
const net = require('net');
const audit = require('../audit');

const cfg = (env = process.env) => ({
  base: String(env.NOTIFY_RDAP_URL || '').trim().replace(/\/+$/, ''),                                  // for example https://rdap.org/ip  (a RDAP bootstrap/redirector)
  timeoutMs: Math.min(Math.max(parseInt(env.NOTIFY_RDAP_TIMEOUT_MS || '3000', 10) || 3000, 500), 10000),
  maxPerRun: Math.min(Math.max(parseInt(env.NOTIFY_RDAP_MAX_PER_RUN || '5', 10) || 5, 1), 20),
});
const OK_TTL = 24 * 3600e3; const FAIL_TTL = 5 * 60e3;
const cache = new Map();

const NON_PUBLIC = [/^10\./, /^127\./, /^169\.254\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, /^0\./, /^22[4-9]\.|^2[3-5]\d\./, /^192\.0\.0\./, /^192\.0\.2\./, /^198\.51\.100\./, /^203\.0\.113\./, /^198\.1[89]\./,
  /^(::1?|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|ff[0-9a-f]{2}:|2001:db8:|::ffff:)/i];
/** true only for an address that may be sent to an outside registry service */
const isPublic = (ip) => net.isIP(ip) > 0 && !NON_PUBLIC.some((re) => re.test(ip));

const AUDIT_REQ = { id: 'slack-findings-ownership', user: { name: 'system:slack-findings', role: 'system' }, ip: '' };

async function lookupOne(ip, c, fetchFn, now) {
  const hit = cache.get(ip);
  if (hit && hit.until > now) return hit.value;
  let value;
  try {
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), c.timeoutMs);
    let res;
    try { res = await fetchFn(`${c.base}/${encodeURIComponent(ip)}`, { signal: ctl.signal, headers: { accept: 'application/rdap+json, application/json' }, redirect: 'follow' }); } finally { clearTimeout(timer); }
    if (!res.ok) throw new Error(`the service answered HTTP ${res.status}`);
    const d = await res.json();
    const name = String(d.name || '').slice(0, 80); const handle = String(d.handle || '').slice(0, 60); const country = String(d.country || '').slice(0, 8); const range = d.startAddress && d.endAddress ? `${d.startAddress} - ${d.endAddress}` : '';
    if (!name && !handle) throw new Error('the answer names no network');
    value = { ok: true, ip, name, handle, country, range, source: new URL(c.base).host, at: new Date(now).toISOString().slice(0, 19).replace('T', ' ') };
    audit.log(AUDIT_REQ, 'notify.ownership.lookup', ip, `sent the address to ${value.source}; answered`, 'ok');
    cache.set(ip, { value, until: now + OK_TTL });
  } catch (e) {
    const why = e && e.name === 'AbortError' ? `no answer within ${c.timeoutMs} ms` : String((e && e.message) || e).slice(0, 120);
    value = { ok: false, ip, why, source: (() => { try { return new URL(c.base).host; } catch { return c.base; } })(), at: new Date(now).toISOString().slice(0, 19).replace('T', ' ') };
    audit.log(AUDIT_REQ, 'notify.ownership.lookup', ip, `sent the address to ${value.source}; failed: ${why}`, 'failed');
    cache.set(ip, { value, until: now + FAIL_TTL });
  }
  return value;
}

/** ips -> { configured, results: Map(ip -> {ok, ...}), skipped: [ip] }  (skipped: public addresses beyond the per-run cap, not looked up) */
async function lookup(ips, { env = process.env, fetchFn = globalThis.fetch, now = Date.now() } = {}) {
  const c = cfg(env);
  const out = { configured: !!c.base, results: new Map(), skipped: [] };
  if (!c.base || typeof fetchFn !== 'function') return out;
  try { new URL(c.base); } catch { out.configured = false; out.bad_url = true; return out; }
  const pub = [...new Set(ips)].filter(isPublic);
  for (const ip of pub.slice(0, c.maxPerRun)) out.results.set(ip, await lookupOne(ip, c, fetchFn, now));
  out.skipped = pub.slice(c.maxPerRun);
  return out;
}

/** one line for an address, from a lookup result */
function describe(ip, r) {
  if (!r) return '';
  if (!r.ok) return `${ip}: ownership lookup via ${r.source} FAILED (${r.why}) at ${r.at} UTC. This is not a finding that the address has no owner; it will be retried.`;
  const parts = [r.name, r.handle && r.handle !== r.name ? `handle ${r.handle}` : '', r.country ? `country ${r.country}` : '', r.range ? `range ${r.range}` : ''].filter(Boolean).join(', ');
  return `${ip}: registered to ${parts} (registry data from ${r.source}, looked up ${r.at} UTC). A registration does not show whether traffic is malicious.`;
}

module.exports = { lookup, describe, isPublic, cfg, _cache: cache };
