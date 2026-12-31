'use strict';
// Console accounts created in Administration > Users, stored in siem.app_users (migration 008).
// The built-in logins (admin / analyst / viewer from the deployment secrets) live in auth.js, never here, and always work.
const crypto = require('crypto');
const ch = require('./ch');

const ROLES = ['viewer', 'analyst', 'admin', 'super_admin'];
// Deleting an account writes a tombstone row (role 'deleted', disabled, no password hash): ReplacingMergeTree keeps the newest row, so the account is gone from every list, login and session, no migration or
// ALTER DELETE grant is needed, and the audit log keeps pointing at the username. The name stays reserved (see admin.js) so a new person can never inherit an old audit history.
const DELETED = 'deleted';
const RESERVED = new Set(['admin', 'analyst', 'viewer', 'root', 'system', 'administrator', 'superadmin', 'super-admin', 'super_admin']);
// a plain name (priya.sharma) or an email address (analyst@example.com); lower case only, 3-64 characters
const NAME_RE = /^[a-z0-9][a-z0-9._-]*(@[a-z0-9][a-z0-9.-]*\.[a-z]{2,})?$/;
const WEAK = /^(changeme|password|letmein|secret|example|placeholder|qwerty|welcome)/i;

const normName = (n) => String(n || '').trim().toLowerCase();
function nameError(n) {
  if (n.length < 3 || n.length > 64 || !NAME_RE.test(n)) return 'username must be 3-64 characters: a name (letters, digits, dot, dash, underscore) or an email address like analyst@example.com';
  if (RESERVED.has(n)) return `'${n}' is reserved`;
  return null;
}
function passwordError(pw, name) {
  const p = String(pw || '');
  if (p.length < 12) return 'password must be at least 12 characters';
  if (p.length > 128) return 'password must be at most 128 characters';
  if (WEAK.test(p)) return 'password is too easy to guess';
  const local = String(name || '').split('@')[0];
  if (name && (p.toLowerCase().includes(name) || (local.length >= 4 && p.toLowerCase().includes(local)))) return 'password must not contain the username';
  if ([/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length < 3) return 'password needs at least 3 of: lowercase, uppercase, digit, symbol';
  return null;
}
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  return { salt: salt.toString('hex'), pw_hash: crypto.scryptSync(String(pw), salt, 64).toString('hex') };
}
function verifyPassword(pw, saltHex, hashHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : Buffer.alloc(16);
  const h = crypto.scryptSync(String(pw || ''), salt, 64);                 // same work whether or not the account exists
  const want = hashHex ? Buffer.from(hashHex, 'hex') : null;
  return !!want && want.length === h.length && crypto.timingSafeEqual(h, want);
}

const BASE_COLS = 'username, role, salt, pw_hash, disabled, toUnixTimestamp64Milli(pw_changed_ts) AS pw_ms, created_by, created_ts, updated_by, updated_ts';
// must_change (migration 017) says the person still has to replace a password an administrator set. Until the migration is applied the column does not exist: reads fall back to the old columns
// (every account then counts as "no change required") and `mustChangeSupported()` says false, so the API refuses to hand out a temporary password it could not force the person to replace.
let mcColumn = true;
const cols = () => (mcColumn ? BASE_COLS + ', must_change' : BASE_COLS);
const noColumn = (e) => /must_change/i.test(String((e && e.message) || e));
async function q(sqlOf, params) {
  try { return await ch.query(sqlOf(cols()), params); }
  catch (e) { if (mcColumn && noColumn(e)) { mcColumn = false; return ch.query(sqlOf(cols()), params); } throw e; }
}
const mustChangeSupported = () => mcColumn;
let cache = new Map();
let loaded = false;
async function refresh() {
  const rows = await q((c) => `SELECT ${c} FROM siem.app_users FINAL`);
  cache = new Map(rows.filter((r) => r.role !== DELETED).map((r) => [r.username, r]));
  loaded = true;
}
const cached = (name) => cache.get(name);
const cachedAll = () => [...cache.values()];
const isLoaded = () => loaded;
async function lookup(name, opts) {      // fresh single-account read, used for login and before every change; a deleted account reads as absent unless opts.raw
  const rows = await q((c) => `SELECT ${c} FROM siem.app_users FINAL WHERE username = {u:String}`, { u: name });
  const r = rows[0] || null;
  return r && r.role === DELETED && !(opts && opts.raw) ? null : r;
}
async function list() {
  const rows = await q((c) => `SELECT ${c} FROM siem.app_users FINAL ORDER BY username`);
  return rows.filter((r) => r.role !== DELETED).map(({ salt, pw_hash, ...safe }) => ({ ...safe, must_change: Number(safe.must_change) ? 1 : 0 }));      // hashes never leave this module
}
// Writes the whole row again (the newest updated_ts wins). `patch` overrides fields of `base`.
// Tombstones an account (see DELETED). Never touches built-in logins: the route refuses those first.
async function remove(base, actor) {
  await save(base, { role: DELETED, disabled: 1, salt: '', pw_hash: '', must_change: 0, pw_changed_ts: ch.ts(new Date()) }, actor);
}
async function save(base, patch, actor) {
  const now = ch.ts(new Date());
  const r = { ...base, ...patch };
  const row = {
    username: r.username, role: r.role, salt: r.salt, pw_hash: r.pw_hash, disabled: r.disabled ? 1 : 0,
    pw_changed_ts: patch.pw_changed_ts || (r.pw_ms ? ch.ts(new Date(Number(r.pw_ms))) : now),
    created_by: r.created_by || actor, created_ts: r.created_ts || now, updated_by: actor, updated_ts: now,
  };
  if (mcColumn) row.must_change = Number(r.must_change) ? 1 : 0;       // every rewrite of the row (a role or status change) keeps the pending state; only a password change clears it
  await ch.insert('app_users', [row]);
  await refresh().catch(() => {});
}
function missingTable(e) { return /UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String((e && e.message) || e)); }

module.exports = { mustChangeSupported, ROLES, normName, nameError, passwordError, hashPassword, verifyPassword, refresh, cached, cachedAll, isLoaded, lookup, list, save, remove, DELETED, missingTable };
