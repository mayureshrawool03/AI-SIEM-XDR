'use strict';
const crypto = require('crypto');
const store = require('./users');

const SECRET = process.env.JWT_SECRET || '';
const TTL_S = parseInt(process.env.SESSION_TTL_S || '28800', 10);
const ROLES = { viewer: 1, analyst: 2, admin: 3, super_admin: 4 };
const PERMS = {
  viewer: ['read'],
  analyst: ['read', 'triage', 'ai', 'feedback', 'allowlist', 'finding_status', 'investigate', 'respond', 'raw_logs', 'alert_track', 'alert_close', 'alert_dispatch'],
  // alert tracker (docs/alert-tracker.md): alert_track = acknowledge / review / record an action / note / take an alert for yourself; alert_close = close an alert or REQUEST the closure of a critical one;
  // alert_dispatch = send an alert to Jira by hand; alert_assign = assign to others, set a due date, reopen (admin and above); alert_close_approve = the SECOND person for a critical closure (never the requester); jira_admin = re-queue failed Jira operations.
  // view_users: read-only list, details and activity of console accounts (Administration > Users). create_users: create a NEW account (admin and super admin; the API still refuses a role above the
  // actor's own and asks for the typed username for admin-level roles). reset_passwords: reset the password of an account BELOW the actor's own role (admin: viewer and analyst; super admin: any non-built-in account). Changing an EXISTING account (role, deactivate) needs manage_users.
  admin: ['read', 'triage', 'ai', 'feedback', 'allowlist', 'finding_status', 'investigate', 'respond', 'approve_response', 'admin', 'raw_logs', 'deploy', 'view_users', 'create_users', 'reset_passwords', 'delete_users', 'alert_track', 'alert_close', 'alert_dispatch', 'alert_assign', 'alert_close_approve', 'jira_admin'],
  // dispatch_response: send an APPROVED host-triage command to a host's responder (docs/response-channel-design.md). Deliberately separate from approve_response and held by super_admin ONLY: nobody gets it through a role they already have.
  // super_admin = admin plus account management (Administration > Users). The built-in 'admin' login is a super_admin so it can never be locked out of that.
  super_admin: ['read', 'triage', 'ai', 'feedback', 'allowlist', 'finding_status', 'investigate', 'respond', 'approve_response', 'dispatch_response', 'admin', 'raw_logs', 'deploy', 'view_users', 'create_users', 'reset_passwords', 'delete_users', 'manage_users', 'alert_track', 'alert_close', 'alert_dispatch', 'alert_assign', 'alert_close_approve', 'jira_admin'],
};
const BAD = /^(changeme|password|admin|letmein|secret|example|placeholder)/i;

function b64u(b) { return Buffer.from(b).toString('base64url'); }
function sign(payload) {
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify(payload));
  const s = crypto.createHmac('sha256', SECRET).update(h + '.' + p).digest('base64url');
  return `${h}.${p}.${s}`;
}
function verify(tok) {
  const parts = String(tok || '').split('.');
  if (parts.length !== 3) return null;
  const s = crypto.createHmac('sha256', SECRET).update(parts[0] + '.' + parts[1]).digest();
  const given = Buffer.from(parts[2], 'base64url');
  if (given.length !== s.length || !crypto.timingSafeEqual(given, s)) return null;
  try {
    const p = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    if (!p.exp || p.exp < Date.now() / 1000) return null;
    return p;
  } catch { return null; }
}

// Users come from environment secrets (local-development identity provider). Replace with OIDC/SSO outside dev.
const users = Object.create(null);      // no inherited keys: a login named '__proto__' or 'constructor' must not resolve to a built-in object
function initUsers() {
  if (SECRET.length < 32) throw new Error('JWT_SECRET must be at least 32 characters (run scripts/init-env.sh)');
  for (const [name, role] of [['admin', 'super_admin'], ['analyst', 'analyst'], ['viewer', 'viewer']]) {
    const pw = process.env[name.toUpperCase() + '_PASSWORD'];
    if (!pw) continue;
    if (pw.length < 12 || BAD.test(pw)) throw new Error(`${name.toUpperCase()}_PASSWORD is too weak/placeholder; run scripts/init-env.sh`);
    const salt = crypto.randomBytes(16);
    users[name] = { role, salt, hash: crypto.scryptSync(pw, salt, 64) };
  }
  if (!Object.keys(users).length) throw new Error('no users configured');
}
// Returns { name, role } or null. Built-in logins first; otherwise an account created in the UI (siem.app_users).
async function check(rawName, pw) {
  const name = String(rawName || '');
  const u = isBuiltin(name) ? users[name] : null;
  if (u) {
    const h = crypto.scryptSync(String(pw || ''), u.salt, 64);
    return crypto.timingSafeEqual(h, u.hash) ? { name, role: u.role } : null;
  }
  const uname = store.normName(name);
  let d = null;
  try { d = await store.lookup(uname); } catch { d = null; }       // database down or table missing: only the built-in logins work
  const ok = store.verifyPassword(pw, d && d.salt, d && d.pw_hash);   // constant work even for unknown users
  return d && ok && !d.disabled ? { name: d.username, role: d.role, mustChange: Number(d.must_change) === 1 } : null;
}
function isBuiltin(name) { return typeof name === 'string' && Object.prototype.hasOwnProperty.call(users, name); }
const builtinList = () => Object.entries(users).map(([name, u]) => ({ username: name, role: u.role }));

const attempts = new Map();
const WINDOW_MS = 300000, MAX_TRACKED = 10000;
function prune(now) {
  for (const [k, a] of attempts) if (now - a.t >= WINDOW_MS) attempts.delete(k);
  while (attempts.size > MAX_TRACKED) attempts.delete(attempts.keys().next().value);      // oldest first (Map keeps insertion order)
}
const pending = new Map();      // attempts that have started but not finished: without counting them, a burst sent all at once passes the limit before any failure is recorded
function throttled(key, limit = 5) {
  const a = attempts.get(key);
  const failed = a && Date.now() - a.t < WINDOW_MS ? a.n : 0;
  return failed + (pending.get(key) || 0) >= limit;
}
// Reserve a slot for an attempt on every key, synchronously with the throttled() check. Returns release(); call it when the attempt is over (after fail(), if it failed).
function hold(...keys) {
  for (const k of keys) pending.set(k, (pending.get(k) || 0) + 1);
  let done = false;
  return () => { if (done) return; done = true; for (const k of keys) { const n = (pending.get(k) || 0) - 1; if (n > 0) pending.set(k, n); else pending.delete(k); } };
}
function fail(key) {
  const now = Date.now();
  const a = attempts.get(key) || { n: 0, t: 0 };
  a.n = now - a.t > WINDOW_MS ? 1 : a.n + 1; a.t = now;
  attempts.delete(key); attempts.set(key, a);          // re-insert so the map stays ordered by last failure
  if (attempts.size > MAX_TRACKED) prune(now);         // an attacker rotating usernames cannot grow memory without bound
}

function can(role, perm) { return (PERMS[role] || []).includes(perm); }

function middleware(req, res, next) {
  const c = (req.headers.cookie || '').split(';').map((x) => x.trim()).find((x) => x.startsWith('sid='));
  const p = c ? verify(c.slice(4)) : null;
  req.user = p ? { name: p.sub, role: isBuiltin(p.sub) ? users[p.sub].role : p.role, mustChange: !isBuiltin(p.sub) && p.mc === 1 } : null;     // built-in logins always get their CURRENT role, not the one in an older token; `mc` is part of the SIGNED token
  if (p && !isBuiltin(p.sub) && !store.isLoaded()) req.user = null;      // fail closed: until the account list has been read, a disabled, demoted or deleted account cannot be told apart from a valid one
  else if (p && !isBuiltin(p.sub)) {
    // An account made in the UI: its CURRENT state wins over the signed token, so disabling, demoting or a password reset applies to open sessions
    const d = store.cached(p.sub);
    if (!d || d.disabled || Number(p.iatms || p.iat * 1000) < Number(d.pw_ms)) req.user = null;
    else req.user = { name: p.sub, role: d.role, mustChange: Number(d.must_change) === 1 || p.mc === 1 };      // either source can force it; neither can clear it: only a successful password change does (it also ends this session)
  }
  next();
}
// A person whose password an administrator set must choose their own before anything else works. Every /api request passes through here (server.js mounts it before the routes), so a direct URL,
// a script, a second tab or a refresh meets the same refusal: the only things they may call are changing the password, signing out, and asking who they are.
const PW_CHANGE_ALLOWED = new Set(['POST /auth/password', 'POST /auth/logout', 'GET /auth/me', 'GET /health']);
function passwordGate(req, res, next) {
  if (!req.user || !req.user.mustChange) return next();
  if (PW_CHANGE_ALLOWED.has(`${req.method} ${req.path.replace(/\/+$/, '') || '/'}`)) return next();
  return res.status(403).json({ error: 'you must set a new password before you can use the console', code: 'password_change_required' });
}
function require_(perm) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'authentication required' });
    if (req.user.mustChange) return res.status(403).json({ error: 'you must set a new password before you can use the console', code: 'password_change_required' });
    if (!can(req.user.role, perm)) return res.status(403).json({ error: `requires permission '${perm}'` });
    next();
  };
}
function csrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.headers['x-requested-with'] !== 'siem-ui') return res.status(403).json({ error: 'missing CSRF header' });
  next();
}
function issue(name, role, mustChange = false) {
  const now = Math.floor(Date.now() / 1000);
  return sign({ sub: name, role, iat: now, iatms: Date.now(), exp: now + TTL_S, ...(mustChange ? { mc: 1 } : {}) });      // iatms: exact issue time, compared with the account's last password change
}
module.exports = { ROLE_RANK: ROLES, _reset: () => { for (const k of Object.keys(users)) delete users[k]; attempts.clear(); pending.clear(); }, hold, initUsers, check, isBuiltin, builtinList, issue, middleware, passwordGate, require_, csrf, throttled, fail, can, PERMS, TTL_S };
