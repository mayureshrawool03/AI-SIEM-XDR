// Incident investigation page (docs/incident-investigation.md): wording, URL state and the analyst-action rules that need no DOM. Tested in frontend/test/investigation.test.cjs.
// The page keeps the incident, the section and every filter in the address, so a link opens exactly this view and the browser's Back/Forward move between views.

export const TABS = [['overview', 'Overview'], ['evidence', 'Evidence'], ['timeline', 'Timeline'], ['network', 'Network activity'], ['blast', 'Blast radius'], ['detections', 'Related alerts and detections'], ['assets', 'Asset context'], ['ai', 'AI assessment'], ['actions', 'Recommended actions'], ['events', 'Raw events']];
export const TAB_IDS = TABS.map((t) => t[0]);
export const TIMELINE_KINDS = [['', 'Everything'], ['detection', 'Detections'], ['event', 'Events'], ['analyst', 'Analyst actions'], ['notification', 'Notifications'], ['ai', 'AI']];
const ID = /^[A-Za-z0-9._-]{1,40}$/;
const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z?$/;
const pick = (v, allowed) => (allowed.includes(v) ? v : '');

/** address parameters -> the view. `id` (or the older `open`) is the incident; anything unknown is dropped. */
export function filtersOf(f = {}) {
  const raw = String(f.id || f.open || ''); const id = ID.test(raw) ? raw : '';
  return { id, tab: pick(f.tab, TAB_IDS) || 'overview', kind: pick(f.kind, TIMELINE_KINDS.map((k) => k[0])), q: String(f.q || '').slice(0, 80), from: ISO.test(String(f.from || '')) ? String(f.from) : '', to: ISO.test(String(f.to || '')) ? String(f.to) : '', offset: Math.max(0, parseInt(f.offset || '0', 10) || 0),
    blast: { bt: f.bt, bf: f.bf, bk: f.bk, bfrom: f.bfrom, bto: f.bto, bq: f.bq, bn: f.bn }, limit: [40, 80, 120, 160, 200, 240, 280, 300].includes(parseInt(f.bl, 10)) ? parseInt(f.bl, 10) : 0 };           // the Blast radius panel keeps its filters and selection in the address (blast.js validates them)
}
const qs = (o) => { const s = new URLSearchParams(Object.entries(o).filter(([, v]) => v !== '' && v !== undefined && v !== null && v !== 0)).toString(); return s ? '?' + s : ''; };
/** the address of one section of one incident, keeping the filters that apply to it */
export const incidentHref = (id, tab = 'overview', extra = {}) => `#/incident${qs({ id, tab: tab === 'overview' ? '' : tab, ...extra })}`;
/** a link from the API is followed only when it stays inside the console */
export const safeLink = (href) => (/^#\/[a-z0-9-]+(\?[A-Za-z0-9_.~%&=:,+\-]*)?$/i.test(String(href || '')) ? String(href) : '#/incidents');

// ------------------------------------------------------------------ the separate concepts
export const CONCEPT_HELP = {
  severity: 'How serious the detections are. It describes the alerts, not what happened afterwards.',
  risk: 'A number from 1 to 100 that orders incidents for review. A prioritisation aid, not a probability, and not an outcome.',
  confidence: 'How well independent evidence supports that something real was detected. Not a probability and not an outcome.',
  firewall: 'What a firewall-type record says happened to the traffic. "Unknown" means no record states it.',
  compromise: 'Whether anything was compromised. Only an analyst can conclude this; the platform lists indicators and what it cannot conclude.',
};
export const FIREWALL_LABEL = { blocked: 'Blocked', allowed: 'Allowed', mixed: 'Mixed (some blocked, some allowed)', unknown: 'Outcome unknown' };
export const FIREWALL_TONE = { blocked: 'b-ok', allowed: 'b-high', mixed: 'b-medium', unknown: 'b-muted' };
export const COMPROMISE_TONE = { confirmed_by_analyst: 'b-critical', ruled_out_by_analyst: 'b-ok', indicators_present: 'b-medium', not_established: 'b-muted' };
/** "attempt observed, blocked / allowed / outcome unknown" in one sentence, from the separate facts (never from severity or confidence) */
export function outcomeLine(firewall) {
  const s = firewall && firewall.state;
  return `Attempt observed. ${s === 'blocked' ? 'The firewall record says it was blocked.' : s === 'allowed' ? 'The firewall record says it was allowed through.' : s === 'mixed' ? 'The firewall records say some of it was blocked and some allowed.' : 'No record says whether it was blocked or allowed: the outcome is unknown.'}`;
}
export const durationText = (s) => {
  if (s === null || s === undefined || s === '') return 'not available'; const n = Number(s); if (!Number.isFinite(n) || n < 0) return 'not available'; if (n < 90) return `${Math.round(n)} seconds`; if (n < 5400) return `${Math.round(n / 60)} minutes`; if (n < 172800) return `${(n / 3600).toFixed(1).replace(/\.0$/, '')} hours`; return `${(n / 86400).toFixed(1).replace(/\.0$/, '')} days`;
};
/** a value that may be unavailable -> { text, unavailable } so a page can show "Unavailable: why" instead of a blank */
export const valueOf = (v, fmt = (x) => String(x)) => (v && v.value !== null && v.value !== undefined && v.value !== '' ? { text: fmt(v.value), unavailable: false, note: v.basis || '' } : { text: 'Unavailable', unavailable: true, note: (v && v.why) || 'Not recorded.' });
export const riskText = (r) => (r ? `${r.score} of 100${r.verified ? '' : ' (stored value; components could not be reproduced exactly)'}` : 'not available');
export const partsText = (parts) => (parts || []).filter((p) => p.points !== 0 || p.key === 'base').map((p) => `${p.label} ${p.points > 0 ? '+' : ''}${p.points}`).join(' ');

// ------------------------------------------------------------------ analyst actions: what each needs, so the page asks before the server refuses
export const ACTION_LABEL = { acknowledge: 'Acknowledge', review: 'Investigate', assign: 'Assign owner', set_due: 'Set due date', escalate: 'Escalate', conclude: 'Record a conclusion', dismiss: 'Dismiss', resolve: 'Resolve', reopen: 'Reopen', note: 'Add a note', correct: 'Correct the assessment' };
export const CONCLUSION_LABEL = { suspicious: 'Mark suspicious', benign: 'Mark benign', attack_confirmed: 'Confirm attack', false_positive: 'Record false positive', undetermined: 'Undetermined' };
export const ACTION_HELP = {
  acknowledge: 'Records that you have seen this incident. It changes no status.', review: 'Moves the incident to Investigating.', escalate: 'Records that you consider this a genuine incident needing senior attention. It notifies no one.',
  conclude: 'Records YOUR conclusion with your name and the time, against the evidence as it is now. It is separate from the AI assessment, the severity and the risk, and it changes no status by itself.',
  dismiss: 'Hides the incident from the open list. It stays in the audit trail and can be reopened.', resolve: 'Records what was found and done. This is your statement; the platform does not verify it.', reopen: 'Returns a dismissed or resolved incident to Investigating.',
  note: 'An investigation note, kept with your name and the time.',
};
export const NOTE_MIN = { escalate: 5, dismiss: 5, resolve: 5, note: 5, correct: 5, conclude: 5 };
export const ATTACK_NOTE_MIN = 15;
export const DISMISS_REASONS = [['false_positive', 'False positive (the rule fired on something harmless)'], ['benign', 'Benign (real activity, expected or authorised)'], ['duplicate', 'Duplicate of another incident'], ['accepted_risk', 'Accepted risk']];
/** the client-side check of an action before it is sent: the same rules the server enforces. Returns '' when it can be sent, else what is missing. */
export function actionProblem(action, input = {}) {
  const note = String(input.note || '').trim();
  if (action === 'conclude') {
    if (!Object.keys(CONCLUSION_LABEL).includes(input.conclusion)) return 'Choose a conclusion.';
    if (input.conclusion === 'attack_confirmed') { if (note.length < ATTACK_NOTE_MIN) return `Explain what confirms the attack (at least ${ATTACK_NOTE_MIN} characters). This is your conclusion and is kept in the audit trail.`; if (!input.confirm) return 'Tick the box to confirm that this is your own conclusion, not a system finding.'; }
  }
  if (action === 'dismiss' && !DISMISS_REASONS.some((r) => r[0] === input.reason)) return 'Choose a reason.';
  if (NOTE_MIN[action] && note.length < NOTE_MIN[action]) return `A note of at least ${NOTE_MIN[action]} characters is required.`;
  return '';
}
/** the request body for an action */
export function actionBody(action, input = {}) {
  const body = { action, note: String(input.note || '').trim() };
  if (action === 'conclude') { body.data = { conclusion: input.conclusion }; if (input.conclusion === 'attack_confirmed') body.confirm = true; }
  if (action === 'dismiss') body.reason = input.reason;
  if (action === 'assign') body.data = { assignee: input.assignee || '' };
  if (action === 'set_due') body.data = { due_ts: input.due_ts || '' };
  return body;
}
/** has the evidence changed since a decision was made? snapshot: what was stored with the action; now: the current snapshot */
export function snapshotNote(snapshot, now) {
  if (!snapshot) return '';
  const same = snapshot.evidence_hash === (now && now.evidence_hash);
  return `Made against ${snapshot.alert_count} alert${snapshot.alert_count === 1 ? '' : 's'}${snapshot.last_ts ? ` (latest ${snapshot.last_ts.slice(0, 16).replace('T', ' ')} UTC)` : ''}${same ? '; the evidence has not changed since' : `; the evidence has changed since (now ${now.alert_count} alerts)`}.`;
}
export const NOTIFICATION_TONE = { delivered: 'b-ok', failed: 'b-critical', gave_up: 'b-critical', queued: 'b-medium', in_progress: 'b-medium', cancelled: 'b-muted', unconfirmed: 'b-medium', unknown: 'b-muted' };
export const AI_JOB_TEXT = { running: 'The model is analysing this incident. This can take several minutes on a CPU-only server; you can leave this page and come back.', failed: 'The analysis did not complete.', done: 'The analysis finished.' };
export const AI_STATUS_TONE = { ok: 'b-ok', none: 'b-muted', unavailable: 'b-critical', failed: 'b-critical', invalid: 'b-medium' };
export const AI_SEPARATE = 'The AI assessment is separate from everything else on this page. It cannot change the severity, risk, confidence, firewall outcome, status or any analyst conclusion, send a notification or run an action.';
