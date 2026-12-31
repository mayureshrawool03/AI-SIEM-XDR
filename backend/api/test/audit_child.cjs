'use strict';
// Helper for audit.test.cjs (not a test): runs the real audit.js in its own process with a stand-in for ClickHouse.
//   mode "down-then-kill": ClickHouse refuses every insert; log three entries; die with SIGKILL (no chance to flush or clean up)
//   mode "recover": ClickHouse accepts; the module starts, recovers the spool, flushes; the rows it sent are written to OUT as JSON
const path = require('path');
const fs = require('fs');
const mode = process.argv[2]; const out = process.argv[3];
const chPath = require.resolve(path.join(__dirname, '..', 'src', 'ch'));
const sent = [];
require.cache[chPath] = { id: chPath, filename: chPath, loaded: true, exports: { ts: (d) => d.toISOString().replace('T', ' ').replace('Z', ''), async insert(t, rows) { if (mode === 'down-then-kill') throw new Error('clickhouse unreachable'); sent.push(...rows); } } };
const audit = require(path.join(__dirname, '..', 'src', 'audit'));
(async () => {
  if (mode === 'down-then-kill') {
    for (const n of [1, 2, 3]) audit.log({ id: 'req-' + n, user: { name: 'analyst', role: 'analyst' }, ip: '10.0.0.1' }, 'alert.status', 'al-' + n, 'investigating');
    await audit.flush();                                        // fails: ClickHouse is down
    process.kill(process.pid, 'SIGKILL');
  } else {
    await audit.flush();
    fs.writeFileSync(out, JSON.stringify({ sent, stats: audit.stats() }));
    process.exit(0);
  }
})();
