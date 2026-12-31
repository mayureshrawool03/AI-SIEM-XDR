'use strict';
// Sign in, sign out, who am I, and change my own password. Moved out of server.js so it can be tested without a web server; behaviour is unchanged except for the first-sign-in rule:
// an account whose password an administrator set (users.must_change, migration 017) gets a session that can do nothing but change that password (auth.passwordGate), and the requirement
// is cleared in the same write that stores the new hash.
const auth = require('../auth');
const users = require('../users');
const ch = require('../ch');
const audit = require('../audit');

module.exports = (api) => {
  api.post('/auth/login', async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const username = typeof body.username === 'string' ? body.username.slice(0, 64) : '';
    const password = typeof body.password === 'string' ? body.password.slice(0, 256) : '';       // bounded: scrypt cost must not depend on attacker-chosen length
    const key = `${req.ip}|${username.slice(0, 40)}`;
    const ipKey = `${req.ip}|*`;                                                                   // one source cannot spray many usernames either
    if (auth.throttled(key) || auth.throttled(ipKey, 30)) { audit.log(req, 'auth.login', '-', 'throttled', 'denied'); return res.status(429).json({ error: 'too many attempts, try again later' }); }
    let who;
    const release = auth.hold(key, ipKey);                                                         // no await between the throttled() check and this line
    try { who = await auth.check(username, password); if (!who) { auth.fail(key); auth.fail(ipKey); } }
    catch (e) { console.error(`[${req.id}] login: ${e.message}`); return res.status(500).json({ error: 'internal error', request_id: req.id }); }
    finally { release(); }
    if (!who) { audit.log(req, 'auth.login', username.slice(0, 40), 'bad credentials', 'denied'); return res.status(401).json({ error: 'invalid credentials' }); }
    const { name, role } = who; const mustChange = who.mustChange === true;
    const tok = auth.issue(name, role, mustChange);
    const secure = process.env.COOKIE_SECURE === 'true' ? '; Secure' : '';
    res.setHeader('Set-Cookie', `sid=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${auth.TTL_S}${secure}`);
    req.user = { name, role, mustChange };
    audit.log(req, 'auth.login', name, mustChange ? 'ok; password change required' : 'ok');
    res.json({ user: name, role, permissions: auth.PERMS[role], builtin: auth.isBuiltin(name), must_change_password: mustChange });
  });
  api.post('/auth/logout', (req, res) => {
    audit.log(req, 'auth.logout', req.user ? req.user.name : '-');
    res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    res.json({ ok: true });
  });
  api.get('/auth/me', (req, res) => req.user ? res.json({ user: req.user.name, role: req.user.role, permissions: auth.PERMS[req.user.role], builtin: auth.isBuiltin(req.user.name), must_change_password: !!req.user.mustChange }) : res.status(401).json({ error: 'not authenticated' }));

  // Change your own password (accounts created in the UI only; the built-in logins are managed through the deployment secrets).
  api.post('/auth/password', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'authentication required' });
    if (auth.isBuiltin(req.user.name)) return res.status(409).json({ error: 'this login is managed by the deployment; ask an administrator to change its secret' });
    const key = `${req.ip}|pw|${req.user.name}`;
    if (auth.throttled(key)) return res.status(429).json({ error: 'too many attempts, try again later' });
    const { current, password } = req.body || {};
    const release = auth.hold(key);
    try {
      const d = await users.lookup(req.user.name);
      if (!d || d.disabled || !users.verifyPassword(current, d.salt, d.pw_hash)) { auth.fail(key); audit.log(req, 'auth.password', req.user.name, 'wrong current password', 'denied'); return res.status(403).json({ error: 'current password is wrong' }); }
      const bad = users.passwordError(password, d.username);
      if (bad) return res.status(400).json({ error: bad });
      if (users.verifyPassword(password, d.salt, d.pw_hash)) return res.status(400).json({ error: 'the new password must differ from the current one' });
      const first = Number(d.must_change) === 1 || !!req.user.mustChange;
      await users.save(d, { ...users.hashPassword(password), pw_changed_ts: ch.ts(new Date()), must_change: 0 }, d.username);       // the requirement is cleared in the SAME write as the new hash: no success, no clearing
      audit.log(req, 'auth.password', d.username, first ? 'changed (first sign-in)' : 'changed');
      res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');      // every session of this account ends; sign in again
      res.json({ ok: true, relogin: true });
    } catch (e) {
      console.error(`[${req.id}] password change: ${e.message}`);
      res.status(users.missingTable(e) ? 503 : 500).json({ error: users.missingTable(e) ? 'user accounts are not set up yet (migration 008)' : 'internal error' });
    } finally { release(); }
  });
};
