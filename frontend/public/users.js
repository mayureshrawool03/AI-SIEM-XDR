// Administration > Users: logic that needs no DOM (docs/security.md). Filter state -> API query, what each role can do, who may assign what, the confirmation each sensitive action asks for, and the
// wording of every state. Tested in frontend/test/users.test.cjs. The server enforces all of it again: nothing here is a security boundary.
// Wording rule: this panel shows only what the identity store returns. A field the store does not keep (name, e-mail, a last-login column, a tenant) is not invented.

export const ROLES = ['viewer', 'analyst', 'admin', 'super_admin'];
export const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3, super_admin: 4 };
export const ROLE_LABEL = { viewer: 'Viewer', analyst: 'Analyst', admin: 'Admin', super_admin: 'Super admin' };
export const ROLE_INFO = {
  viewer: 'Reads every dashboard and record. Cannot triage, change anything or see raw logs.',
  analyst: 'Everything a viewer can, plus triage, investigations, AI analysis, response requests and raw logs.',
  admin: 'Everything an analyst can, plus Administration (agents, tokens, deployments, approvals) and a read-only view of console accounts.',
  super_admin: 'Everything an admin can, plus creating and changing console accounts.',
};
export const STATUS_OPTIONS = [['', 'Any status'], ['active', 'Active'], ['disabled', 'Deactivated']];
export const PAGE_SIZES = [25, 50, 100];
export const SORTS = ['username', 'role', 'created', 'last_login'];
export const CREATED_NOTE = 'Built-in logins have no creation date, so a date filter leaves them out.';
export const NO_DELETE = 'Deactivate keeps the account listed and can be undone. Delete (admins: viewer and analyst accounts; super admins: any) removes it from the list for good; its audit records stay and the username cannot be reused.';
export const NO_TENANT = 'This application has no tenants or organisations: every administrator sees every console account.';
export const PASSWORD_NOTE = 'The password is hashed on the server and is never shown again, stored in clear or sent back. Give it to the user through your own secure channel. It is temporary: at first sign-in the person must choose their own password before they can use anything else. This console has no invitation or e-mail flow.';

const day = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(String(v || '')) ? String(v) : '');
// URL filter state -> the one query the list uses. Anything not recognised is dropped here; the API validates again.
export function usersQuery(f) {
  const q = {}; const s = String(f.uq || '').trim().slice(0, 64); if (s) q.q = s;
  if (ROLES.includes(f.urole)) q.role = f.urole; if (f.ustatus === 'active' || f.ustatus === 'disabled') q.status = f.ustatus;
  const a = day(f.ufrom), b = day(f.uto); if (a) q.created_from = a; if (b) q.created_to = b;
  if (SORTS.includes(f.usort)) q.sort = f.usort; if (f.uorder === 'desc') q.order = 'desc';
  q.limit = PAGE_SIZES.includes(Number(f.ulimit)) ? Number(f.ulimit) : 25; const off = parseInt(f.uoffset || '0', 10); q.offset = Number.isFinite(off) ? Math.min(Math.max(off, 0), 10000) : 0;
  return q;
}
export const activeFilters = (f) => ['q', 'role', 'status', 'created_from', 'created_to'].filter((k) => usersQuery(f)[k] !== undefined);
export const FILTER_KEYS = { q: 'uq', role: 'urole', status: 'ustatus', created_from: 'ufrom', created_to: 'uto' };

// roles a signed-in administrator may hand out: never above their own
export const assignable = (myRole) => ROLES.filter((r) => (ROLE_RANK[r] || 0) <= (ROLE_RANK[myRole] || 0));
export const isElevated = (role) => (ROLE_RANK[role] || 0) >= ROLE_RANK.admin;

// what an action will do, said in before -> after terms, and what must be typed to confirm it. The typed text is always the username: the server requires the same.
export function describeChange(kind, user, change = {}) {
  if (kind === 'role') return { title: `Change the role of ${user.username}`, lines: [`Role: ${ROLE_LABEL[user.role] || user.role} → ${ROLE_LABEL[change.role] || change.role}`, ROLE_INFO[change.role] || '', 'Open sessions of this account get the new role at once.'], danger: (ROLE_RANK[change.role] || 0) < (ROLE_RANK[user.role] || 0) ? false : isElevated(change.role), action: 'Change role' };
  if (kind === 'deactivate') return { title: `Deactivate ${user.username}`, lines: ['Status: Active → Deactivated', 'The account can no longer sign in and its open sessions end at once. Nothing is deleted, and you can reactivate it.'], danger: true, action: 'Deactivate' };
  if (kind === 'delete') return { title: `Delete ${user.username}`, lines: [`${user.username} (${ROLE_LABEL[user.role] || user.role}) will be removed from the Users list.`, 'The password is erased and every open session ends at once. This cannot be undone here.', 'Audit records of this account are kept, and the username cannot be used again.', 'To block sign-in but keep the account, deactivate it instead.'], danger: true, action: 'Delete user' };
  if (kind === 'activate') return { title: `Reactivate ${user.username}`, lines: ['Status: Deactivated → Active', `The account can sign in again with its current password, as ${ROLE_LABEL[user.role] || user.role}.`], danger: false, action: 'Reactivate' };
  if (kind === 'password') return { title: `Set a new password for ${user.username}`, lines: ['The current password stops working and every open session of this account ends.', PASSWORD_NOTE], danger: false, action: 'Set password' };
  if (kind === 'create') return { title: `Create ${change.username}`, lines: [`Role: ${ROLE_LABEL[change.role] || change.role}`, ROLE_INFO[change.role] || ''], danger: isElevated(change.role), action: 'Create user' };
  return { title: 'Confirm', lines: [], danger: false, action: 'Confirm' };
}
export const confirmMatches = (typed, username) => String(typed || '').trim().toLowerCase() === String(username || '').toLowerCase() && !!username;

// last sign-in comes from the audit log, which can be unreadable
export function lastLoginText(u, available) {
  if (available === false) return 'unavailable (audit log not readable)';
  return u.last_login || 'no sign-in recorded';
}
export const statusOf = (u) => (Number(u.disabled) ? ['b-critical', 'Deactivated'] : ['b-ok', 'Active']);
export const pendingChange = (u) => Number(u.must_change) === 1 && !Number(u.disabled);      // an administrator set the password and the person has not replaced it yet
export const PENDING_LABEL = 'Password change pending';
export const PENDING_TIP = 'An administrator set this password. The person must choose their own at first sign-in, and can do nothing else until they have.';

// why the list is empty, and what to do about it
export function emptyInfo(d, filtered) {
  if (filtered) return { kind: 'filtered', msg: 'No user matches these filters.', hint: 'Remove a filter. Built-in logins have no creation date, so a date filter leaves them out.' };
  if (d && d.counts && d.counts.total === d.counts.by_role.viewer + d.counts.by_role.analyst + d.counts.by_role.admin + d.counts.by_role.super_admin && d.total === 0) return { kind: 'none', msg: 'No accounts are recorded.', hint: 'The three built-in logins always exist, so an empty list means the user store could not be read.' };
  return { kind: 'none', msg: 'No users to show.', hint: '' };
}
// activity rows: "by" = what the account did, "on" = what an administrator did to it
export const DIRECTION = { by: 'Done by this account', on: 'Done to this account' };
const ACTION_LABEL = { 'auth.login': 'Signed in', 'auth.logout': 'Signed out', 'admin.user.create': 'Account created', 'admin.user.role': 'Role changed', 'admin.user.disable': 'Deactivated', 'admin.user.enable': 'Reactivated',
  'admin.user.password': 'Password replaced', 'admin.user.activity': 'Activity viewed', 'admin.user.denied': 'Change refused', 'admin.users.denied': 'Access refused' };
export const actionLabel = (a) => ACTION_LABEL[a] || String(a || '').replace(/[._]/g, ' ');
