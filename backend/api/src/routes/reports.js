'use strict';
// Security reports (README "Reports"). Read-only over stored data; the only thing written is the audit log.
//   GET  /reports/options              -> hosts and event types to filter by
//   POST /reports/plan     {filters}   -> the report's fixed scope (period, filters, generation time), signed
//   POST /reports/section  {manifest, signature, section} -> one finished section, signed. The console asks for them one at a time, which is its progress bar.
//   POST /reports/pdf      {manifest, signature, sections:[{payload, signature}]} -> the PDF, drawn only from parts this server signed for this user. All sections must be present.
// The API runs as several replicas and keeps nothing between these calls.
const audit = require('../audit');
const M = require('../report/model');
const collect = require('../report/collect');
const { renderReport } = require('../report/render');

const MAX_AGE_MS = 6 * 3600000;          // after this, generate again: the data has moved on
const MAX_SECTION_BYTES = 130000;        // six sections must fit in one request below the ingress limit of 1 MB
const MAX_ACTIVE_SECTIONS = 6;          // section queries running at once in this replica
const active = { section: 0 };

module.exports = (app, h) => {
  const secret = () => process.env.JWT_SECRET || '';
  const busy = (res) => { res.setHeader('Retry-After', '5'); return { __status: 429, error: 'too many reports are being generated; try again in a few seconds' }; };
  function manifestOf(req) {
    const b = req.body || {};
    const m = M.verify(secret(), 'manifest', req.user.name, b.manifest, b.signature);
    if (!m) return { error: { __status: 400, error: 'this report request is not valid any more; start the report again', code: 'invalid_report' } };
    if (Date.now() - m.generated_ms > MAX_AGE_MS) return { error: { __status: 410, error: 'this report was started more than 6 hours ago; generate it again to get current data', code: 'expired_report' } };
    return { m };
  }

  app.get('/reports/options', ...h('read', async () => ({ ...(await collect.filterOptions()), severities: M.SEVERITIES, incident_statuses: M.INCIDENT_STATUSES, max_days: M.MAX_DAYS, max_hosts: M.MAX_HOSTS, sections: M.SECTIONS.map(([id, title]) => ({ id, title })), timezone: M.TZ.long })));

  app.post('/reports/plan', ...h('read', async (req) => {
    try {
      const now = Date.now(); const r = M.parseRequest(req.body, now);
      const hosts = await collect.resolveHosts(r.filters.hosts);
      const manifest = { v: 1, report_id: M.reportId(now), title: r.title, notes: r.notes, generated_ms: now, requested_by: req.user.name, window: r.window, filters: { ...r.filters, hosts }, data_since: await collect.dataSince() };
      const text = JSON.stringify(manifest);
      return { manifest: text, signature: M.sign(secret(), 'manifest', req.user.name, text), sections: M.SECTIONS.map(([id, title]) => ({ id, title })), filter_rows: M.filterRows(manifest),
        period: `${M.fmtTime(r.window.from_ms)} to ${M.fmtTime(r.window.to_ms)}`, generated: M.fmtTime(now) };
    } catch (e) { if (e instanceof M.Invalid) return { __status: 400, error: e.message, field: e.field }; throw e; }
  }));

  app.post('/reports/section', ...h('read', async (req, res) => {
    const { m, error } = manifestOf(req); if (error) return error;
    const id = String((req.body || {}).section || '');
    if (!Object.prototype.hasOwnProperty.call(collect.BUILD, id)) return { __status: 400, error: 'unknown report section' };
    if (active.section >= MAX_ACTIVE_SECTIONS) return busy(res);
    active.section++;
    try {
      let section = await collect.BUILD[id](m);
      let payload = JSON.stringify({ report_id: m.report_id, ...section });
      if (Buffer.byteLength(payload) > MAX_SECTION_BYTES) {       // very long names and descriptions: list fewer rows, and say so on each table
        for (let keep = 40; Buffer.byteLength(payload) > MAX_SECTION_BYTES && keep >= 5; keep = Math.floor(keep / 2)) {
          section = { ...section, blocks: section.blocks.map((b) => (b.type === 'table' && b.rows.length > keep ? { ...b, rows: b.rows.slice(0, keep), note: `Listing shortened to ${keep} of ${M.num(b.total)} rows to keep the report a manageable size. Counts and charts include them all. ${b.note}` } : b)) };
          payload = JSON.stringify({ report_id: m.report_id, ...section });
        }
        if (Buffer.byteLength(payload) > MAX_SECTION_BYTES) return { __status: 413, error: 'this section is too large; choose a shorter period or fewer hosts' };
      }
      return { payload, signature: M.sign(secret(), 'section', req.user.name, payload) };
    } finally { active.section--; }
  }));

  app.post('/reports/pdf', ...h('read', async (req, res) => {
    const { m, error } = manifestOf(req); if (error) return error;
    const parts = Array.isArray((req.body || {}).sections) ? req.body.sections.slice(0, 20) : [];
    const found = new Map();
    for (const p of parts) {
      const s = p && M.verify(secret(), 'section', req.user.name, p.payload, p.signature);
      if (!s || s.report_id !== m.report_id) return { __status: 400, error: 'a part of this report does not match it; generate the report again', code: 'invalid_report' };
      found.set(s.id, s);
    }
    const missing = M.SECTIONS.filter(([id]) => !found.has(id)).map(([, t]) => t);
    if (missing.length) return { __status: 400, error: `the report is missing: ${missing.join(', ')}` };         // a PDF never leaves a section out without saying so
    const sections = M.SECTIONS.map(([id]) => found.get(id));
    if (sections.every((s) => s.status === 'unavailable')) return { __status: 409, error: 'none of the report data could be read, so there is no report to download' };
    const out = renderReport(m, sections);              // synchronous and small (the signed input is at most 1 MB), so no two PDFs are ever drawn at once
    const incomplete = M.executiveSummary(sections).incomplete;
    audit.log(req, 'report.pdf', m.report_id, `${out.pages} page(s), period ${new Date(m.window.from_ms).toISOString()} to ${new Date(m.window.to_ms).toISOString()}, hosts ${m.filters.hosts.length || 'all'}, severity ${m.filters.severity.join(',') || 'all'}, event types ${m.filters.families.join(',') || 'all'}, incident status ${m.filters.incident_status.join(',') || 'all'}${incomplete.length ? ', incomplete: ' + incomplete.join(', ') : ''}`);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${M.fileName(m)}"`);
    res.setHeader('X-Report-Pages', String(out.pages));
    res.setHeader('Access-Control-Expose-Headers', 'X-Report-Pages, Content-Disposition');
    res.status(200).send(out.buffer);
    return undefined;
  }));
};
module.exports.limits = { MAX_SECTION_BYTES, MAX_AGE_MS };
