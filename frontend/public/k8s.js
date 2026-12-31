// Kubernetes Security page logic that needs no DOM (docs/kubernetes.md): filter state -> API query, severity and flag wording, collection-freshness wording, image display,
// explanations for empty results, tooltips. Tested in frontend/test/k8s.test.cjs.
// Wording rule: an empty table is never "all clear". It says whether nothing was collected, the collector is stale, or the filters match nothing.

export const TABS = [['workloads', 'Workloads'], ['risks', 'Findings'], ['rbac', 'RBAC & configuration'], ['audit', 'Audit events'], ['images', 'Images']];
export const TAB_IDS = TABS.map((t) => t[0]);
export const tabOf = (f) => (TAB_IDS.includes(f.tab) ? f.tab : 'workloads');   // an unknown tab, including the old name 'inventory', opens the first tab
export const KINDS = ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob', 'ReplicaSet'];
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const FLAGS = { privileged: 'privileged', host_network: 'hostNetwork', host_pid: 'hostPID', host_path: 'hostPath', run_as_root: 'may run as root', no_limits: 'no resource limits' };
export const RBAC_FLAGS = { broad: 'broad or sensitive', cluster_admin: 'cluster-admin', wildcard_all: 'wildcard verbs and resources', wildcard_verbs: 'wildcard verbs', secrets_read: 'can read secrets', exec: 'can exec into pods', escalation: 'can escalate privileges', anonymous: 'anonymous subject', broad_group: 'all authenticated users' };
export const OUTCOMES = { success: 'Succeeded', denied: 'Denied (401/403)', failed: 'Failed (other error)', unknown: 'Not recorded' };
export const VERBS = ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete', 'deletecollection'];
export const PAGE_SIZES = [25, 50, 100, 200];

// the symbol is a second cue next to the colour: severity is never carried by colour alone
export const SEV_MARK = { critical: '▲▲', high: '▲', medium: '◆', low: '●' };
export const sevText = (s) => `${SEV_MARK[s] || ''} ${s}`.trim();
export const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

const csv = (v, allowed) => String(v || '').split(',').map((x) => x.trim()).filter((x) => allowed.includes(x));
const word = (v, n = 100) => { const s = String(v || ''); return s.length && s.length <= n && /^[A-Za-z0-9._:\/@ -]+$/.test(s) ? s : ''; };
const SORTS = { workloads: ['risk', 'name', 'namespace', 'kind', 'seen'], risks: ['severity', 'resource', 'seen', 'first'], audit: ['ts', 'severity'], images: ['workloads', 'image', 'findings'], rbac: [] };

// the one function every list uses, so the table, its pager and its links always agree. Anything not recognised is dropped here; the API validates again.
export function listQuery(tab, f) {
  const q = {}; const put = (k, v) => { if (v !== '' && v !== undefined && v !== null && !(Array.isArray(v) && !v.length)) q[k] = v; };
  put('cluster', word(f.cluster)); if (f.demo === 'hide' || f.demo === 'only') q.demo = f.demo;
  if (tab === 'audit') { if (f.from && f.to) { q.from = f.from; q.to = f.to; } else q.range = f.range || '24h'; put('ns', /^[a-z0-9-]{1,63}$/.test(f.namespace || '') ? f.namespace : ''); }
  else put('namespace', word(f.namespace));
  put('q', String(f.q || '').slice(0, 100));
  if (tab === 'workloads') { if (KINDS.includes(f.kind)) q.kind = f.kind; put('severity', csv(f.severity, [...SEVERITIES, 'none']).join(',')); put('flag', csv(f.flag, Object.keys(FLAGS)).join(',')); put('image', String(f.image || '').slice(0, 300)); }
  if (tab === 'risks') { put('severity', csv(f.severity, SEVERITIES).join(',')); if (f.kind === 'rbac' || f.kind === 'workload') q.kind = f.kind; put('name', String(f.name || '').slice(0, 200)); if (/^K8S-[A-Z0-9-]{1,20}$/.test(f.check || '')) q.check = f.check; }
  if (tab === 'rbac') { if (f.kind === 'RoleBinding' || f.kind === 'ClusterRoleBinding') q.kind = f.kind; put('flag', csv(f.flag, Object.keys(RBAC_FLAGS)).join(',')); }
  if (tab === 'audit') {
    if (f.from && f.to) { /* custom window set above */ }
    put('severity', csv(f.severity, SEVERITIES).join(',')); put('user', String(f.user || '').slice(0, 200)); if (VERBS.includes(f.verb)) q.verb = f.verb;
    if (/^[a-z0-9.\/-]{1,64}$/.test(f.resource || '')) q.resource = f.resource; if (OUTCOMES[f.outcome]) q.outcome = f.outcome;
  }
  if (tab === 'images') { if (f.tag === 'mutable' || f.tag === 'pinned') q.tag = f.tag; }
  if (SORTS[tab].includes(f.sort)) q.sort = f.sort; if (f.order === 'asc' || f.order === 'desc') q.order = f.order;
  q.limit = PAGE_SIZES.includes(Number(f.limit)) ? Number(f.limit) : 50;
  const off = parseInt(f.offset || '0', 10); q.offset = Number.isFinite(off) ? Math.min(Math.max(off, 0), 10000) : 0;
  return q;
}
// how many of the filters the administrator set (for "Clear filters" and the empty-state wording); paging and time are not filters
export const activeFilters = (tab, f) => { const q = listQuery(tab, f); for (const k of ['limit', 'offset', 'sort', 'order', 'range', 'from', 'to', 'demo']) delete q[k]; return Object.keys(q); };

// ------------------------------------------------------------------ collection freshness
export function ageText(s) {
  if (s === null || s === undefined) return 'never';
  if (s < 90) return 'just now'; if (s < 5400) return Math.round(s / 60) + ' min ago'; if (s < 129600) return Math.round(s / 3600) + ' h ago'; return Math.round(s / 86400) + ' days ago';
}
// state -> [label, tone, sentence]. 'Fresh' only ever means the newest inventory record is recent; it does not mean the cluster is healthy or secure.
export function freshnessInfo(fr, staleMin) {
  if (!fr || fr.state === 'never') return ['No inventory', 'high', 'No inventory record has been received for this cluster. The collector is not running, not enrolled, or cannot reach the ingest server.'];
  if (fr.state === 'stale') return ['Stale', 'high', `The newest inventory record is ${ageText(fr.age_s)} (more than ${staleMin} min). Everything below describes the cluster as it was then. Check the collector pod and its logs.`];
  return ['Fresh', 'ok', `The newest inventory record is ${ageText(fr.age_s)}.`];
}
export function auditInfo(a) {
  if (!a || !a.last_event) return 'No audit event received. The API server must be configured to send audit events to the webhook; until then this cluster’s audit view is empty because nothing is collected, not because nothing happened.';
  return `Last audit event ${a.last_event}; ${a.events_24h} in the last 24 h.`;
}

// ------------------------------------------------------------------ images
export function shortRepo(parts, max = 38) {
  const r = parts.repository || parts.ref || ''; const reg = parts.registry ? parts.registry.replace(/:\d+$/, '') : '';
  const full = `${reg ? reg + '/' : ''}${r}`;
  if (full.length <= max) return full;
  const segs = r.split('/'); const tail = segs.slice(-2).join('/');
  return `${reg ? reg + '/…/' : '…/'}${tail}`.slice(0, max + 8);
}
export const shortDigest = (d) => { const s = String(d || ''); const m = s.match(/(sha256:)([0-9a-f]{64})$/); return m ? m[1] + m[2].slice(0, 12) + '…' : s.slice(0, 19); };
export const imageLine = (p) => `${shortRepo(p)}${p.tag ? ':' + p.tag : ''}${p.digest ? ' @' + shortDigest(p.digest) : ''}`;
// a node's imageID looks like "docker-pullable://repo@sha256:…" or "sha256:…"; only a sha256 digest is shown as one
export const digestOf = (imageId) => { const m = String(imageId || '').match(/sha256:[0-9a-f]{64}/); return m ? m[0] : ''; };
export function scanText(scan) {
  if (!scan) return 'unknown';
  if (scan.state === 'scanned') return scan.findings ? `scanned (${scan.packages} packages): ${scan.findings} finding(s)` : `scanned (${scan.packages} packages): no findings stored`;
  return scan.findings ? `${scan.findings} finding(s) stored for this reference` : 'not scanned';
}

// ------------------------------------------------------------------ empty and error states
export function emptyInfo(tab, ctx) {
  const noun = { workloads: 'workloads', risks: 'findings', rbac: 'bindings', audit: 'audit events', images: 'images' }[tab];
  if (ctx.filtered) return { kind: 'filtered', msg: `No ${noun} match these filters.`, hint: 'Remove a filter or widen the time range. Nothing is hidden by the filters on other tabs.' };
  if (ctx.nothingCollected) return { kind: 'not_collected', msg: `No ${noun} have been collected.`, hint: tab === 'audit' ? 'Configure the API server’s audit webhook (docs/kubernetes.md).' : 'Deploy the Kubernetes collector and check that it has enrolled (docs/kubernetes.md).' };
  if (ctx.stale) return { kind: 'stale', msg: `No ${noun} to show, and the collector has not reported recently.`, hint: 'An empty list from a stale collector is not evidence that nothing is wrong.' };
  if (tab === 'audit') return { kind: 'none_in_range', msg: 'No audit events in this time range.', hint: 'Audit events exist elsewhere in the retention window: widen the range. This does not show whether the audit webhook is configured correctly.' };
  return { kind: 'none', msg: `No ${noun} reported.`, hint: 'This describes what the collector reported, not everything that exists in the cluster.' };
}
export const NOT_PROOF = 'This page shows configuration and activity that the collector and the audit webhook reported. A finding is a reason to inspect a resource, not proof of compromise, and the absence of findings is not proof of safety. Nothing here changes a cluster: recommendations are text only.';

// ------------------------------------------------------------------ tooltips (unfamiliar terms)
export const TIPS = {
  namespace: 'A named partition of a cluster. Most workloads and namespaced roles belong to exactly one.',
  workload: 'A Pod, or a controller that creates pods (Deployment, DaemonSet, StatefulSet). Pods created by a controller are listed on their own: ownership is not collected.',
  replicas: 'Desired replica count from the spec. The number of pods actually running is not collected.',
  containers: 'Container specs in the workload (including init containers), counted from the image list.',
  privileged: 'Runs with nearly all of the node’s capabilities.',
  hostNetwork: 'Uses the node’s network namespace.',
  hostPID: 'Can see every process on the node.',
  hostPath: 'Mounts part of the node’s filesystem into the pod.',
  root: 'The spec does not enforce runAsNonRoot. The declared spec is read; the actual user is not.',
  digest: 'sha256 hash of the exact image content. A tag can move; a digest cannot.',
  rbac: 'Role-based access control: roles list permissions; bindings give them to users, groups or service accounts.',
  serviceAccount: 'The identity a pod uses to call the Kubernetes API.',
  verb: 'The action in an API request: get, list, create, delete, exec…',
  outcome: 'Derived from the HTTP response code the API server recorded.',
  observed: 'Read from the cluster by the collector.',
  inferred: 'What the observed facts imply. It shows what could be done, not that it was.',
};
