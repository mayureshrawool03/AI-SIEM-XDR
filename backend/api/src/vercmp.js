'use strict';
// Version comparison, source-package aliases and host distro key: the JavaScript twin of backend/services/processor/vuln.py.
// Both run the same vectors (backend/tests/vcmp_vectors.json, match_vectors.json) so the console and the processor agree on what "affected" means.
//   dpkg  : epoch:upstream-revision, '~' sorts first (dpkg's own algorithm)      rpm : epoch:version-release (rpmvercmp)
//   other : loose upstream comparison. Distro advisories (feed rows with an ecosystem) carry the distro's fixed version including its revision,
//           so backports are respected; upstream ranges ignore revisions and cannot know about backports.
const fs = require('fs');
const path = require('path');

const PRE = '(?:alpha|beta|rc|pre|preview|dev|snapshot|cr)';
const PRE_SET = new Set(['alpha', 'beta', 'rc', 'pre', 'preview', 'dev', 'snapshot', 'cr']);
const isDigit = (c) => c >= '0' && c <= '9';
const isAlpha = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');

function vkey(v) {
  let s = String(v == null ? '' : v).replace(/^\d+:/, '');
  const m = /^([\s\S]*?)[-+~]([\s\S]*)$/.exec(s);
  if (m && !new RegExp('^' + PRE + '[\\d.]*', 'i').test(m[2])) s = m[1];
  return (s.match(/\d+|[A-Za-z]+/g) || []).map((x) => (/^\d+$/.test(x) ? parseInt(x, 10) : x.toLowerCase()));
}
function vcmp(a, b) {
  const ka = vkey(a), kb = vkey(b); const n = Math.min(ka.length, kb.length);
  for (let i = 0; i < n; i++) {
    const x = ka[i], y = kb[i];
    if (x === y) continue;
    const xi = typeof x === 'number', yi = typeof y === 'number';
    if (xi && yi) return x < y ? -1 : 1;
    if (!xi && !yi) return x < y ? -1 : 1;
    return xi ? 1 : -1;
  }
  if (ka.length === kb.length) return 0;
  const [longer, sign] = ka.length > kb.length ? [ka, 1] : [kb, -1];
  const tail = longer.slice(n);
  if (typeof tail[0] === 'string' && PRE_SET.has(tail[0])) return -sign;
  if (typeof tail[0] === 'number' && tail[0] === 0 && tail.every((e) => typeof e !== 'number' || e === 0)) return 0;
  return sign;
}

// ---- dpkg
const dorder = (c) => (c === '~' ? -1 : isDigit(c) ? 0 : isAlpha(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256);
function dverrev(a, b) {
  let i = 0, j = 0; const la = a.length, lb = b.length;
  while (i < la || j < lb) {
    let first = 0;
    while ((i < la && !isDigit(a[i])) || (j < lb && !isDigit(b[j]))) {
      const ac = i < la ? dorder(a[i]) : 0, bc = j < lb ? dorder(b[j]) : 0;
      if (ac !== bc) return ac < bc ? -1 : 1;
      i++; j++;
    }
    while (i < la && a[i] === '0') i++;
    while (j < lb && b[j] === '0') j++;
    while (i < la && isDigit(a[i]) && j < lb && isDigit(b[j])) { if (!first) first = a.charCodeAt(i) - b.charCodeAt(j); i++; j++; }
    if (i < la && isDigit(a[i])) return 1;
    if (j < lb && isDigit(b[j])) return -1;
    if (first) return first < 0 ? -1 : 1;
  }
  return 0;
}
function dsplit(v) {
  v = String(v == null ? '' : v); let epoch = 0;
  const m = /^(\d+):([\s\S]*)$/.exec(v); if (m) { epoch = parseInt(m[1], 10); v = m[2]; }
  const k = v.lastIndexOf('-');
  return k >= 0 ? [epoch, v.slice(0, k), v.slice(k + 1)] : [epoch, v, ''];
}
function dpkgCmp(a, b) {
  const [ea, ua, ra] = dsplit(a), [eb, ub, rb] = dsplit(b);
  if (ea !== eb) return ea < eb ? -1 : 1;
  return dverrev(ua, ub) || dverrev(ra, rb);
}

// ---- rpm
const alnum = (c) => isDigit(c) || isAlpha(c);
function rpmvercmp(a, b) {
  if (a === b) return 0;
  let i = 0, j = 0; const la = a.length, lb = b.length;
  while (i < la || j < lb) {
    while (i < la && !alnum(a[i]) && a[i] !== '~' && a[i] !== '^') i++;
    while (j < lb && !alnum(b[j]) && b[j] !== '~' && b[j] !== '^') j++;
    const ta = i < la && a[i] === '~', tb = j < lb && b[j] === '~';
    if (ta || tb) { if (!ta) return 1; if (!tb) return -1; i++; j++; continue; }
    const ca = i < la && a[i] === '^', cb = j < lb && b[j] === '^';
    if (ca || cb) { if (i >= la) return -1; if (j >= lb) return 1; if (!ca) return 1; if (!cb) return -1; i++; j++; continue; }
    if (!(i < la && j < lb)) break;
    const si = i, sj = j; let isnum;
    if (isDigit(a[i])) { while (i < la && isDigit(a[i])) i++; while (j < lb && isDigit(b[j])) j++; isnum = true; }
    else { while (i < la && isAlpha(a[i])) i++; while (j < lb && isAlpha(b[j])) j++; isnum = false; }
    let sa = a.slice(si, i), sb = b.slice(sj, j);
    if (!sb) return isnum ? 1 : -1;
    if (isnum) { sa = sa.replace(/^0+/, ''); sb = sb.replace(/^0+/, ''); if (sa.length !== sb.length) return sa.length > sb.length ? 1 : -1; }
    if (sa !== sb) return sa < sb ? -1 : 1;
  }
  if (i >= la && j >= lb) return 0;
  return i < la ? 1 : -1;
}
function rsplit(v) {
  v = String(v == null ? '' : v); let epoch = null;
  const m = /^(\d+):([\s\S]*)$/.exec(v); if (m) { epoch = parseInt(m[1], 10); v = m[2]; }
  const k = v.lastIndexOf('-');
  return k >= 0 ? [epoch, v.slice(0, k), v.slice(k + 1)] : [epoch, v, ''];
}
function rpmCmp(a, b) {
  const [ea, va, ra] = rsplit(a), [eb, vb, rb] = rsplit(b);
  if (ea !== null && eb !== null && ea !== eb) return ea < eb ? -1 : 1;     // the agent omits the epoch: compare epochs only when both sides state one
  return rpmvercmp(va, vb) || rpmvercmp(ra, rb);
}

const COMPARE = { dpkg: dpkgCmp, rpm: rpmCmp };
const compare = (eco, a, b) => (COMPARE[eco || ''] || vcmp)(a, b);
const parsable = (v) => vkey(v).some((x) => typeof x === 'number');
function inRange(eco, version, start, end) {          // start inclusive, end exclusive, empty bound open
  if (start && compare(eco, version, start) < 0) return false;
  if (end && compare(eco, version, end) >= 0) return false;
  return true;
}

function distroKey(osName, osVersion) {
  const n = String(osName || '').trim().toLowerCase(), v = String(osVersion || '').trim().toLowerCase();
  if (!n || !v) return '';
  if (!/^\d+(\.\d+){0,2}$/.test(v)) return '';      // kernel strings (6.1.0-13-amd64), 'testing', 'sid' are not release numbers
  if (n.startsWith('debian')) return 'debian:' + v.split('.')[0];
  if (n.startsWith('ubuntu')) return 'ubuntu:' + v.split('.').slice(0, 2).join('.');
  if (n.startsWith('alpine')) return 'alpine:' + v.split('.').slice(0, 2).join('.');
  for (const [name, key] of [['almalinux', 'almalinux'], ['rocky', 'rocky'], ['red hat', 'rhel'], ['centos', 'centos'], ['oracle', 'oracle'], ['fedora', 'fedora'], ['amazon', 'amzn'], ['suse', 'suse'], ['opensuse', 'opensuse']]) if (n.startsWith(name)) return key + ':' + v.split('.')[0];
  return '';
}

// binary package name -> feed package names (the same explicit file the processor reads: backend/data/package_aliases.json)
let ALIASES = null;
function loadAliases(file) {
  const cands = [file, process.env.PACKAGE_ALIASES, path.join(__dirname, '..', 'data', 'package_aliases.json'), path.join(__dirname, '..', '..', 'data', 'package_aliases.json')].filter(Boolean);
  for (const p of cands) { try { const d = JSON.parse(fs.readFileSync(p, 'utf8')); const rev = {}; for (const [src, bins] of Object.entries(d.aliases || {})) for (const b of bins) (rev[b.toLowerCase()] ||= []).push(src.toLowerCase()); return rev; } catch { /* next */ } }
  return {};
}
const aliasesOf = (name) => { ALIASES ||= loadAliases(); const n = String(name || '').toLowerCase(); return [n, ...(Object.prototype.hasOwnProperty.call(ALIASES, n) ? ALIASES[n] : []).filter((a) => a !== n)]; };

// Inventory source -> advisory ecosystem (twin of vuln.py HOST_ECOSYSTEM): language packages and the OS itself have their own advisory sets; everything else is identity.
const HOST_ECOSYSTEM = { pip: 'pypi', npm: 'npm', 'windows-os': 'windows-os', 'macos-os': 'macos-os' };
const LANGUAGE_ECOSYSTEMS = new Set(['pypi', 'npm']);
const hostEcosystem = (source) => HOST_ECOSYSTEM[String(source || '')] || String(source || '');
const normName = (eco, name) => { const n = String(name || '').toLowerCase(); return eco === 'pypi' ? n.replace(/[-_.]+/g, '-') : n; };
const windowsFamily = (version) => String(version || '').split('.').slice(0, 3).join('.');
// A CentOS host is served by Red Hat (rhel:N) advisories of the same major release, flagged approximate (see vuln.py distro_applies)
function distroApplies(rowDistro, hostDistro) {
  if (!rowDistro || hostDistro === rowDistro) return [true, false];
  if (rowDistro.startsWith('rhel:') && hostDistro.startsWith('centos:') && rowDistro.split(':')[1] === hostDistro.split(':')[1]) return [true, true];
  return [false, false];
}

// same rule as VulnIndex.match: distro advisories apply only to hosts of that ecosystem (and distro, when named); others are upstream ranges
function matchRows(rows, name, version, source, distro, aliasFn = aliasesOf) {
  const hostEco = hostEcosystem(source);
  if (hostEco === 'windows-os') distro = windowsFamily(version);
  const names = LANGUAGE_ECOSYSTEMS.has(hostEco) ? [normName(hostEco, name)] : aliasFn(name); const out = [];
  for (const r of rows) {
    const pk = String(r.package || '').toLowerCase(); if (!names.includes(pk)) continue;
    const eco = r.ecosystem || '', rd = r.distro || '';
    let approx = false;
    if (eco) { if (hostEco !== eco) continue; const [ok, ap] = distroApplies(rd, distro); if (!ok) continue; approx = ap; }
    if (!inRange(eco, version, r.version_start || '', r.version_end || '')) continue;
    out.push({ ...r, match_mode: eco ? 'distro' : 'upstream', matched_name: pk, ...(approx ? { approximate: 'centos-as-rhel' } : {}) });
  }
  return out;
}
module.exports = { vkey, vcmp, dpkgCmp, rpmCmp, compare, parsable, inRange, distroKey, aliasesOf, loadAliases, matchRows, hostEcosystem, normName, windowsFamily, distroApplies };
