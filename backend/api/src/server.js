'use strict';
const express = require('express');
const crypto = require('crypto');
const auth = require('./auth');
const ch = require('./ch');
const audit = require('./audit');
const PANELS = require('./panels');
const users = require('./users');

auth.initUsers();
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
const smallJson = express.json({ limit: '256kb' });
const LARGE_BODY = ['/api/ti/iocs', '/api/reports/pdf', '/api/rules/import'];
app.use((req, res, next) => (LARGE_BODY.includes(req.path) ? next() : smallJson(req, res, next)));     // these two get a larger body, but only AFTER authentication (below)
app.use((req, res, next) => {
  req.id = crypto.randomUUID();
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  next();
});
const metrics = require('./metrics');
app.use(metrics.middleware);
app.get('/metrics', metrics.handler(ch));       // off unless METRICS_TOKEN is set; bearer token; API port only (the console proxy forwards /api only). docs/metrics.md
app.use(auth.middleware);
app.use(auth.csrf);
app.use('/api', auth.passwordGate);         // a person who still has to replace an administrator-set password can reach nothing but the password change (auth.js)
app.use('/api/ti/iocs', auth.require_('admin'), express.json({ limit: '4mb' }));     // an administrator is required BEFORE the larger body is read
app.use('/api/rules/import', auth.require_('admin'), express.json({ limit: '1200kb' }));     // a rule file (512 KB, larger once JSON-escaped); administrator first
app.use('/api/reports/pdf', auth.require_('read'), express.json({ limit: '1mb' }));   // the signed report sections come back to be drawn (routes/reports.js)

const api = express.Router();
// h(perm, fn[, { csv }]): authz + error handling + optional CSV export (handler.js).
const { h } = require('./handler');

api.get('/health', async (req, res) => res.json({ status: 'ok', clickhouse: await ch.ping() }));

require('./routes/session')(api);

api.get('/meta/panels', ...h('read', async (req) => PANELS.filter((p) => auth.can(req.user.role, p.permission) || p.permission === 'read').map((p) => ({ ...p, allowed: auth.can(req.user.role, p.permission) }))));

for (const m of ['security', 'intel', 'infra', 'ports', 'hosts', 'home', 'discover', 'modules', 'response', 'ai', 'aidetect', 'ueba', 'soc', 'syslogs', 'k8s', 'deployments', 'incidents', 'blast', 'suppressions', 'reports', 'recommendations', 'notify', 'owasp', 'investigation', 'remediation', 'integrity', 'attack', 'rules', 'ecs', 'processes', 'configfindings', 'cfgrisk', 'exposure', 'tracker', 'admin']) require('./routes/' + m)(api, h);
app.use('/api', api);
app.use('/api', (req, res) => res.status(404).json({ error: 'not found' }));
app.use((err, req, res, next) => { res.status(err.status === 413 ? 413 : 400).json({ error: 'bad request' }); });

users.refresh().catch((e) => console.warn('app_users not loaded (apply migration 008 to enable UI-created accounts):', e.message.slice(0, 120)));
setInterval(() => users.refresh().catch(() => {}), 15000).unref();     // picks up changes made by another replica
const port = parseInt(process.env.API_PORT || '8481', 10);
app.listen(port, '0.0.0.0', () => console.log(`siem-api listening on :${port}`));
require('./routes/notify').start();        // hands new critical and high findings to the Slack sender, while that is switched on (routes/notify.js)
process.on('SIGTERM', async () => { await audit.flush(); process.exit(0); });
