'use strict';
// AI suggestions for Server Configuration Risk findings, handed to the Slack sender (docs/config-risk.md, "Slack"). A third stream beside findings and OWASP, with its own switch.
//   * for each open finding at or above the chosen severity the API makes sure the local model has produced a suggestion (the same job, dedupe and limits as the finding page), a few at a
//     time because a CPU model is slow;
//   * a finding whose suggestion for the CURRENT evidence version is saved is handed to the sender, which posts it once (key: finding id + evidence version);
//   * demo data is never sent. The API never sees the webhook: only the AI service does.
const C = require('../cfgrisk/collect');
const model = require('../cfgrisk/model');
const AI = require('../cfgrisk/ai');
const G = require('../guidance');
const M = require('../recommend/model');

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const DEFAULTS = { enabled: false, min_severity: 'high' };
const MAX_START = 3;               // new model jobs started per pass (the pass runs every couple of minutes)
const MAX_CANDIDATES = 400;        // findings looked at per pass, highest points first. A finished suggestion is posted wherever the finding ranks; only STARTING new model jobs is limited (MAX_START)
const MAX_POST = 50;

/** the console's form -> { value } or { error }. Not sent (an older console) keeps what is saved. */
function validate(body, previous) {
  const prev = { ...DEFAULTS, ...(previous || {}) };
  if (body === undefined || body === null) return { value: prev };
  if (typeof body !== 'object' || typeof body.enabled !== 'boolean') return { error: 'AI suggestion alerts: enabled must be true or false' };
  if (!SEVERITIES.includes(body.min_severity)) return { error: 'AI suggestion alerts: the threshold must be critical, high, medium or low' };
  return { value: { enabled: body.enabled, min_severity: body.min_severity } };
}

const SYSTEM_REQ = () => ({ user: { name: 'system:slack-ai-suggestions', role: 'analyst' }, ip: '', headers: {}, query: {}, body: { auto: true } });
const rank = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? 9 : i; };

/** post(path, body) -> { ok, body, error }. settings: { min_severity }. -> a summary, or { ok: false, error } */
async function handOver(post, settings, now = Date.now(), deps = {}) {
  const read = deps.read || C.read; const guidance = deps.guidance || G;
  const a = await read({ demo: 'hide' }, now);
  if (!a.sources.config && !a.sources.ports && !a.sources.vulnerabilities && !a.sources.agents) return { ok: false, error: 'no evidence source could be read' };
  const floor = rank(settings.min_severity);
  const candidates = a.findings.filter((f) => f.status === 'open' && f.counts && rank(f.severity) <= floor).sort((x, y) => model.pointsOf(y).points - model.pointsOf(x).points || x.id.localeCompare(y.id)).slice(0, MAX_CANDIDATES);
  const hostNames = a.hosts.map((h) => h.host).filter(Boolean);
  const records = []; const sum = { candidates: candidates.length, ready: 0, started: 0, waiting: 0, blocked: 0, backoff: 0 };
  for (const c of candidates) {
    const x = await AI.loadFinding(a, c.id, now, deps.cache || null); if (!x) continue;          // the same evidence (and version) as the finding page; official pages from the stored copies only: nothing is fetched here
    const subject = AI.subjectOf(c.id); const { plan, saved } = await guidance.peek(subject, x.evidence.hash);
    if (saved && saved.result) { records.push(AI.slackRecord(x, saved)); sum.ready++; continue; }
    if (plan.action === 'start' && sum.started < MAX_START) { const out = await guidance.start(SYSTEM_REQ(), subject, 'configuration', x.evidence, hostNames); if (out.status === 'running') sum.started++; else if (out.status === 'error') sum.blocked++; continue; }
    if (plan.action === 'wait' || plan.action === 'start') sum.waiting++; else if (plan.action === 'backoff') sum.backoff++; else sum.blocked++;
  }
  if (!records.length) return { ...sum, ok: true, queued: 0 };
  const total = { queued: 0, already_sent: 0, eligible: 0 };
  for (let i = 0; i < records.length; i += MAX_POST) {
    const out = await post('/v1/notify/cfgrisk-ai', { findings: records.slice(i, i + MAX_POST) });
    if (!out.ok || out.body.ok === false) return { ok: false, error: out.ok ? out.body.error : out.error };
    for (const k of Object.keys(total)) total[k] += Number(out.body[k] || 0);
    if (out.body.enabled === false) break;
  }
  return { ...sum, ...total, ok: true, notes: a.notes.slice(0, 3).map((n) => M.clip(n, 160)) };
}
module.exports = { validate, handOver, DEFAULTS, SEVERITIES, MAX_START };
