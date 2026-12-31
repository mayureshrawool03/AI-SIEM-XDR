'use strict';
// Helper of proctree_live.py: runs ONE real route handler (routes/processes.js) against the ClickHouse in CLICKHOUSE_URL and prints its JSON. Scratch only (the Python script refuses anything but a local ClickHouse).
const path = require('path');
const routes = {}; const mk = (perm, fn) => [Object.assign(fn, { perm })];
require(path.join(__dirname, '..', 'api', 'src', 'routes', 'processes'))({ get: (p, f) => { routes['GET ' + p] = f; } }, mk);
const [route, query] = process.argv.slice(2);
Promise.resolve(routes['GET ' + route]({ query: JSON.parse(query || '{}'), user: { name: 'live', role: 'analyst' } }, {})).then((r) => { console.log(JSON.stringify(r)); }, (e) => { console.log(JSON.stringify({ __error: String(e.message) })); process.exit(1); });
