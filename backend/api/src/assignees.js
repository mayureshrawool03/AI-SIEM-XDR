'use strict';
// Who an incident can be assigned to: console accounts that can triage (analyst or higher) and are not disabled. The three built-in logins come from the deployment secrets; the others from siem.app_users.
// Only names and roles leave this module (never a hash or salt).
const auth = require('./auth');
const users = require('./users');

const RANK = { viewer: 1, analyst: 2, admin: 3, super_admin: 4 };
function assignable() {
  const out = new Map();
  for (const b of auth.builtinList()) if ((RANK[b.role] || 0) >= RANK.analyst) out.set(b.username, b.role);
  for (const u of users.cachedAll()) if (!Number(u.disabled) && (RANK[u.role] || 0) >= RANK.analyst) out.set(u.username, u.role);
  return out;
}
const list = () => [...assignable().entries()].map(([username, role]) => ({ username, role })).sort((a, b) => a.username.localeCompare(b.username));
module.exports = { assignable, list };
