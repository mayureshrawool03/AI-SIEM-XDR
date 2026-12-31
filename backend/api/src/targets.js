'use strict';
// Deployment targets by address (docs/agent-deployment.md, "Deploying to a server by address"). Pure functions with injected resolver / probe / inventory, so they are tested without a network.
//
// Three separate questions, never merged:
//   1. Is the text a well-formed IP address or hostname? (validation)
//   2. Is this server an AUTHORIZED deployment target? Only an operator-configured allowlist (AGENT_DEPLOY_TARGETS) can say yes. Nothing else counts: not a ping, not an open port, not DNS.
//   3. Is it reachable? Only by a method the operator explicitly configured (AGENT_DEPLOY_PROBE=tcp), only for an authorized target, and the answer is informational.
// Loopback, link-local (including the cloud metadata address), multicast, unspecified and reserved addresses are refused even if someone lists them, so the console server cannot be used to
// reach itself or its cloud's metadata service. This repository has no remote-execution mechanism: authorizing a target never installs anything on it.
const net = require('net');

const HOST_RX = /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const v4 = (s) => { const p = s.split('.').map(Number); return p.length === 4 && p.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? ((p[0] * 2 ** 24) + (p[1] * 2 ** 16) + (p[2] * 256) + p[3]) : null; };
function v6(s) {                      // -> BigInt or null (handles :: and a trailing dotted IPv4)
  if (net.isIPv6(s) === false) return null; s = s.replace(/%.*$/, '');
  const m = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/); if (m) { const n = v4(m[2]); if (n == null) return null; s = m[1] + (Math.floor(n / 65536)).toString(16) + ':' + (n % 65536).toString(16); }
  const halves = s.split('::'); if (halves.length > 2) return null;
  const a = halves[0] ? halves[0].split(':') : []; const b = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - a.length - b.length : 0; if (fill < 0 || (halves.length === 1 && a.length !== 8)) return null;
  const parts = a.concat(Array(fill).fill('0'), b); if (parts.length !== 8 || parts.some((x) => !/^[0-9a-fA-F]{1,4}$/.test(x))) return null;
  return parts.reduce((acc, x) => (acc << 16n) | BigInt(parseInt(x, 16)), 0n);
}
const toBig = (ip) => (net.isIPv4(ip) ? BigInt(v4(ip)) : v6(ip));
// an IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the IPv4 address: unwrap it so a deny rule cannot be bypassed
function unwrap(ip) { if (net.isIPv6(ip)) { const n = v6(ip); if (n != null && (n >> 32n) === 0xffffn) { const x = Number(n & 0xffffffffn); return [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255].join('.'); } } return ip; }

function parseCidr(text) {            // '10.0.0.0/8', '10.1.2.3', 'fd00::/8' -> {fam, base, bits} or null
  const [ip, len] = String(text).trim().split('/'); const fam = net.isIPv4(ip) ? 4 : net.isIPv6(ip) ? 6 : 0; if (!fam) return null;
  const max = fam === 4 ? 32 : 128; const bits = len === undefined ? max : /^\d{1,3}$/.test(len) ? parseInt(len, 10) : -1; if (bits < 0 || bits > max) return null;
  return { fam, base: toBig(ip), bits, max };
}
const inCidr = (ip, c) => { const fam = net.isIPv4(ip) ? 4 : 6; if (fam !== c.fam) return false; const shift = BigInt(c.max - c.bits); return (toBig(ip) >> shift) === (c.base >> shift); };

const DENY = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4', '::/128', '::1/128', 'fe80::/10', 'ff00::/8'].map(parseCidr);
const denyReason = (ipIn) => { const ip = unwrap(ipIn); const hit = DENY.find((c) => inCidr(ip, c)); if (!hit) return ''; return ip.startsWith('169.254.') ? 'link-local addresses (including cloud metadata services) are never valid deployment targets' : 'loopback, unspecified, multicast and reserved addresses are never valid deployment targets'; };

// What the administrator typed -> a normalised host or a reason it is refused. Ports, schemes, paths, credentials, spaces and wildcards are refused, not "cleaned up".
function parseAddress(input) {
  const raw = typeof input === 'string' ? input : '';
  if (!raw.trim()) return { ok: false, error: 'Enter an IP address or hostname.' };
  if (raw !== raw.trim() || /\s/.test(raw)) return { ok: false, error: 'The address must not contain spaces.' };
  if (raw.length > 253) return { ok: false, error: 'The address is too long.' };
  if (/[/@?#\\*,;'"`$(){}<>|&!]/.test(raw) || /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return { ok: false, error: 'Enter only an address: no scheme, path, credentials, wildcard or port (for example 10.20.30.40 or web-02.corp.example).' };
  let t = raw; if (t.startsWith('[') && t.endsWith(']')) t = t.slice(1, -1);
  if (net.isIPv4(t)) { /* defence in depth: current Node rejects leading zeros in net.isIPv4, but some runtimes accept them and read them as octal */ if (t.split('.').some((p) => p.length > 1 && p.startsWith('0'))) return { ok: false, error: 'Write the address without leading zeros (octal-looking forms are ambiguous).' }; return { ok: true, kind: 'ipv4', host: t }; }
  if (net.isIPv6(t)) { if (t.includes('%')) return { ok: false, error: 'IPv6 zone identifiers are not accepted.' }; return { ok: true, kind: 'ipv6', host: t.toLowerCase() }; }
  if (/^\d+$/.test(t) || /^0x[0-9a-f]+$/i.test(t) || /^[\d.]+$/.test(t)) return { ok: false, error: 'That is not a valid IP address (decimal, hex and short forms are not accepted).' };
  if (t.includes(':')) return { ok: false, error: 'Enter the address without a port.' };
  const hn = t.replace(/\.$/, '');                                   // one trailing dot (a fully-qualified name) is normalised away
  if (!HOST_RX.test(hn)) return { ok: false, error: 'That is not a valid hostname.' };
  return { ok: true, kind: 'hostname', host: hn.toLowerCase() };
}

// the allowlist: comma separated CIDRs / single IPs / exact hostnames / hostname suffixes beginning with a dot
function parseAllowlist(text) {
  const rules = []; const problems = [];
  for (const e of String(text || '').split(',').map((x) => x.trim()).filter(Boolean)) {
    const c = parseCidr(e);
    if (c) { if (c.bits === 0) problems.push(`"${e}" would allow every address and is ignored`); else rules.push({ type: 'cidr', cidr: c, text: e }); }
    else if (/^\.[A-Za-z0-9.-]+$/.test(e) && HOST_RX.test(e.slice(1)) && e.slice(1).includes('.')) rules.push({ type: 'suffix', suffix: e.toLowerCase(), text: e });
    else if (HOST_RX.test(e) && !/^[\d.]+$/.test(e)) rules.push({ type: 'host', host: e.toLowerCase(), text: e });
    else problems.push(`"${e}" is not a valid allowlist entry`);
  }
  return { rules, problems };
}

function config(env = process.env) {
  const al = parseAllowlist(env.AGENT_DEPLOY_TARGETS);
  const ports = String(env.AGENT_DEPLOY_PROBE_PORTS || '22').split(',').map((x) => parseInt(x, 10)).filter((n) => Number.isInteger(n) && n > 0 && n < 65536).slice(0, 5);
  const probe = String(env.AGENT_DEPLOY_PROBE || 'none').toLowerCase() === 'tcp' ? 'tcp' : 'none';
  return { allowlist: al.rules, problems: al.problems, configured: al.rules.length > 0, probe, ports: ports.length ? ports : [22], probeTimeoutMs: Math.min(Math.max(parseInt(env.AGENT_DEPLOY_PROBE_TIMEOUT_MS || '3000', 10) || 3000, 500), 10000) };
}

// authorization: the ONLY thing that can authorize a target. -> {authorized, reason, matched}
function authorize(parsed, ips, cfg) {
  if (!cfg.configured) return { authorized: false, reason: 'No deployment targets are authorized: AGENT_DEPLOY_TARGETS is empty, so deployment by address is switched off.', matched: '' };
  const addrs = parsed.kind === 'hostname' ? ips : [parsed.host];
  for (const a of addrs) { const d = denyReason(a); if (d) return { authorized: false, reason: `${a}: ${d}.`, matched: '' }; }
  if (parsed.kind === 'hostname') {
    const rule = cfg.allowlist.find((r) => (r.type === 'host' && r.host === parsed.host) || (r.type === 'suffix' && parsed.host.endsWith(r.suffix)));
    if (rule) return { authorized: true, reason: '', matched: rule.text };
    if (!ips.length) return { authorized: false, reason: 'The hostname did not resolve, and it is not on the allowlist by name.', matched: '' };
  } else if (!addrs.length) return { authorized: false, reason: 'No address.', matched: '' };
  const cidrs = cfg.allowlist.filter((r) => r.type === 'cidr');
  const ok = addrs.length > 0 && addrs.every((a) => cidrs.some((r) => inCidr(unwrap(a), r.cidr)));
  if (ok) return { authorized: true, reason: '', matched: cidrs.find((r) => inCidr(unwrap(addrs[0]), r.cidr)).text };
  return { authorized: false, reason: 'This server is not in the authorized deployment targets (AGENT_DEPLOY_TARGETS). Being reachable does not authorize it.', matched: '' };
}

const tcpProbe = (host, port, timeoutMs) => new Promise((resolve) => {
  const s = net.connect({ host, port, timeout: timeoutMs }); let done = false; const end = (r) => { if (!done) { done = true; s.destroy(); resolve(r); } };
  s.once('connect', () => end({ port, open: true })); s.once('timeout', () => end({ port, open: false, why: 'timed out' })); s.once('error', (e) => end({ port, open: false, why: e.code || 'error' }));
});
const dnsResolve = async (host) => { const r = await require('dns').promises.lookup(host, { all: true }); return r.map((x) => x.address); };

// the whole check. io = {resolve(host)->[ip], probe(host,port,ms)->{port,open,why}, inventory(parsed, ips)->host|null}
async function checkTarget(input, cfg, io, opts = {}) {
  const p = parseAddress(input); const out = { input: typeof input === 'string' ? input.slice(0, 80) : '', valid: p.ok, error: p.ok ? '' : p.error, kind: p.kind || null, host: p.host || null, resolved: [], authorized: false, authorization: '', matched_rule: '', reachability: null, inventory: null, detected: { os: null, arch: null, source: null } };
  if (!p.ok) return out;
  try { out.resolved = p.kind === 'hostname' ? await io.resolve(p.host) : [p.host]; } catch { out.resolved = []; out.resolve_error = 'The name did not resolve from the console server.'; }
  const a = authorize(p, out.resolved, cfg); out.authorized = a.authorized; out.authorization = a.reason; out.matched_rule = a.matched;
  if (!a.authorized) { out.reachability = { checked: false, method: cfg.probe, note: 'Not checked: only authorized targets are contacted.' }; return out; }
  // what the project already knows about this server from ITS OWN AGENT: the only reliable source of OS and agent facts here
  const inv = await io.inventory(p, out.resolved).catch(() => null);
  if (inv) { out.inventory = { asset_id: inv.asset_id, hostname: inv.hostname, os: `${inv.os_name || ''} ${inv.os_version || ''}`.trim(), agent_version: inv.agent_version || '', agent_runtime: inv.agent_runtime || '', last_heartbeat: inv.last_heartbeat || null }; out.detected = { os: out.inventory.os || null, arch: null, source: 'the host\'s own agent inventory (not detected by this check)' }; }
  if (cfg.probe === 'tcp' && opts.probe !== false) {
    const target = out.resolved[0]; const res = []; for (const port of cfg.ports) res.push(await io.probe(target, port, cfg.probeTimeoutMs));
    out.reachability = { checked: true, method: 'tcp', results: res, note: res.some((x) => x.open) ? 'A TCP connection was accepted. That only shows a service is listening: it does not authorize or enable any installation, and it says nothing about the operating system.' : 'No TCP connection was accepted on the configured ports. The server may be off, firewalled or listening elsewhere.' };
  } else out.reachability = { checked: false, method: cfg.probe, note: cfg.probe === 'tcp' ? 'Not checked.' : 'No reachability method is configured (AGENT_DEPLOY_PROBE=none). Reachability was not tested, and that is fine: the deployment is a command run on the host.' };
  if (!out.detected.source) out.detected = { os: null, arch: null, source: null, note: 'The operating system and architecture are not known. This server has no agent inventory, and a reachability check cannot determine them. Choose them yourself; the script verifies them on the host.' };
  return out;
}
module.exports = { parseAddress, parseAllowlist, config, authorize, denyReason, checkTarget, tcpProbe, dnsResolve, parseCidr, inCidr };
