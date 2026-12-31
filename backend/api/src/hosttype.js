'use strict';
// Host classification for the Hosts page: every host is either a 'server' or an 'endpoint'.
// Explicit assignments win; everything else is inferred from the OS the agent reports
// (macOS, Windows 10/11 and other desktop systems are endpoints; Linux and Windows Server are servers).
// The result is derived at read time and stored nowhere, so existing host data is untouched.
const TYPES = ['server', 'endpoint'];
const EXPLICIT = new Map([['sushil.local', 'endpoint'], ['karma-monit', 'server']]); // lower-cased hostname -> type

function classify(a) {
  const name = String((a && a.hostname) || (a && a.asset_id) || '');
  const set = EXPLICIT.get(name.toLowerCase());
  if (set) return { type: set, type_source: 'assigned', endpoint: name };
  const os = `${(a && a.os_name) || ''} ${(a && a.kind) || ''}`.toLowerCase();
  const type = /mac|darwin|ios/.test(os) || (/windows/.test(os) && !/server/.test(os)) ? 'endpoint' : 'server';
  return { type, type_source: 'inferred', endpoint: name };
}
module.exports = { TYPES, classify };
