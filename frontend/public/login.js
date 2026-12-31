// Sign-in and first-sign-in logic that needs no DOM (docs/security.md, "First sign-in"). Tested in frontend/test/login.test.cjs.
// None of this is a security boundary: the server enforces the password policy and the first-sign-in rule on every request (backend/api/src/auth.js passwordGate); this only decides what to draw
// and catches an obvious mistake before a round trip. The messages mirror backend/api/src/users.js passwordError (shared vectors: backend/tests/password_vectors.json).

export const BRAND = 'KAVACH';
export const TAGLINE = 'Security analytics';
export const LINES = ['Collecting events and telemetry.', 'Detecting threats.', 'Tracking response.'];
export const FOOTER = 'KAVACH records authorisation and outcome only: it does not run response actions on your systems. All sign-ins and changes are audited.';
export const POLICY = 'At least 12 characters, with at least 3 of: lowercase, uppercase, digit, symbol. No common words, and it must not contain your username.';
export const CHANGE_TITLE = 'Set a new password';
export const CHANGE_LEAD = 'An administrator set your current password. Choose your own before you continue: it is the only thing you can do until you have.';
export const PASSWORD_CHANGED = 'Your password was changed. Sign in with your new password.';
const WEAK = /^(changeme|password|letmein|secret|example|placeholder|qwerty|welcome)/i;

// The server's rules, in the server's words. '' = acceptable.
export function passwordProblem(pw, username = '') {
  const p = String(pw || '');
  if (p.length < 12) return 'password must be at least 12 characters';
  if (p.length > 128) return 'password must be at most 128 characters';
  if (WEAK.test(p)) return 'password is too easy to guess';
  const name = String(username || '').trim().toLowerCase(); const local = name.split('@')[0];
  if (name && (p.toLowerCase().includes(name) || (local.length >= 4 && p.toLowerCase().includes(local)))) return 'password must not contain the username';
  if ([/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length < 3) return 'password needs at least 3 of: lowercase, uppercase, digit, symbol';
  return '';
}
// The form on the forced screen -> the first problem, or ''. Nothing is sent while there is one.
export function checkChange({ current, password, confirm }, username = '') {
  if (!String(current || '')) return 'Enter the password you were given.';
  if (!String(password || '')) return 'Enter a new password.';
  if (password !== confirm) return 'The two new passwords do not match.';
  if (password === current) return 'The new password must differ from the one you were given.';
  const p = passwordProblem(password, username); return p ? p.charAt(0).toUpperCase() + p.slice(1) + '.' : '';
}
// /auth/login and /auth/me say it; a refused request says it too (code password_change_required), which is how a second tab or a stale page finds out.
export const mustChange = (me) => !!(me && me.must_change_password);
export const isGate = (e) => !!e && e.status === 403 && e.code === 'password_change_required';
