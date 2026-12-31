// Page moves, drill-down targets and pipeline status wording. Pure (no DOM), tested in frontend/test/nav.test.cjs.

/** pages and tabs that moved -> where they are now, or null. Old links, bookmarks and saved recommendation history keep working */
export function movedRoute(page, f = {}) {
  const keep = (...keys) => Object.fromEntries(keys.filter((k) => f[k]).map((k) => [k, f[k]]));
  const scope = keep('range', 'from', 'to', 'asset', 'demo');
  if (page === 'incidents' && f.open) return { page: 'incident', f: { id: f.open, ...keep('tab', 'kind', 'q', 'from', 'to', 'offset') } };         // an old link, a Slack message or a report: the same incident on its own investigation page
  if (page === 'overview' && f.tab === 'activity') return { page: 'security-events', f: { tab: 'trends', ...scope } };
  if (page === 'security-events' && f.tab === 'response') return { page: 'response', f: keep('status') };
  if (page === 'soc' && f.tab === 'health') return { page: 'data-health', f: { tab: 'sources', ...scope } };
  if (page === 'soc' && f.tab === 'coverage') return { page: 'data-health', f: { tab: 'coverage' } };
  return null;
}

/** a framework name as the dashboards report it -> the tab of the Regulatory compliance page ('' when the page has none) */
const FRAMEWORK = { 'PCI DSS': 'pci_dss', GDPR: 'gdpr', HIPAA: 'hipaa', 'NIST 800-53': 'nist_800_53', TSC: 'tsc' };
export const complianceId = (name) => (Object.prototype.hasOwnProperty.call(FRAMEWORK, name) ? FRAMEWORK[name] : '');

export const SERVICE_STATE = { up: ['Up', 'b-ok'], down: ['Down', 'b-critical'], unknown: ['Unknown', 'b-medium'], off: ['Turned off', 'b-muted'] };
export const serviceState = (s) => (Object.prototype.hasOwnProperty.call(SERVICE_STATE, s) ? SERVICE_STATE[s] : SERVICE_STATE.unknown);
/** the answer of /admin/pipeline -> one row per service, saying how each was checked. Something that was not checked is "unknown", never "up" and never "down" */
export function serviceRows(d) {
  const s = (d && d.services) || {};
  return [
    { name: 'ClickHouse (storage)', state: s.clickhouse || 'unknown', how: 'The API pinged the database.' },
    { name: 'Ingest service', state: s.ingest || 'unknown', how: 'The API asked its readiness check.' },
    { name: 'Kafka', state: s.kafka || 'unknown', how: s.kafka === 'unknown' || !s.kafka ? 'Not checked: only the ingest service can test Kafka, and it did not answer.' : 'The ingest service asked Kafka for its topic list.' },
    { name: 'AI service', state: s.ai || 'unknown', how: s.ai === 'off' ? 'AI is disabled by configuration.' : 'The API asked its health check. This does not show that a model can answer.' },
  ];
}
export const lagText = (seconds) => {
  const n = Number(seconds);
  if (seconds === null || seconds === undefined || !Number.isFinite(n) || n < 0 || n > 86400 * 3650) return 'No event is stored, or its age could not be read.';
  return n < 120 ? `${Math.round(n)} seconds ago` : n < 7200 ? `${Math.round(n / 60)} minutes ago` : n < 172800 ? `${Math.round(n / 3600)} hours ago` : `${Math.round(n / 86400)} days ago`;
};

/** where the other kinds of data health live, and the question each answers */
export const HEALTH_PAGES = [
  ['#/data-health?tab=sources', 'Data sources', 'Is each source still sending? Agents, event types, unparsed records, threat feeds.'],
  ['#/data-health?tab=coverage', 'Telemetry coverage', 'Which kinds of telemetry exist here, and which are not collected at all?'],
  ['#/syslogs', 'System log collection', 'Which hosts can read their operating-system logs, and which are denied or silent?'],
  ['#/assets', 'Hosts and agents', 'Which hosts are online, stale or offline? What does each collect?'],
  ['#/ueba', 'Behaviour baselines (UEBA)', 'Is there enough history to say anything about unusual behaviour?'],
  ['#/vulnerabilities', 'Vulnerability findings', 'What is open. Feed freshness is shown on each package page.'],
  ['#/threat-intel', 'Threat intelligence feeds', 'Which indicator feeds are loaded and when did they last update?'],
  ['#/owasp', 'OWASP coverage', 'Which OWASP categories can and cannot be observed?'],
  ['#/recommendations', 'Recommendation inputs', 'Which sources the recommendations could read ("Data used").'],
];
