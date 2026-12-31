'use strict';
// AI Detections tab (public/aidetect.js, aidetectpage.js and their wiring in app.js): URL state, the wording of every "zero", quality figures with their sample size, and the safety wording.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const load = () => import('../public/aidetect.js');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');

test('filters come from the address and are sanitised', async () => {
  const D = await load();
  assert.deepStrictEqual(D.filtersOf({ range: '30d', state: 'building_history', q: 'web', review: 'all', band: 'high', outcome: 'below_threshold', hoff: '50', offset: '25' }), { range: '30d', state: 'building_history', q: 'web', review: 'all', band: 'high', outcome: 'below_threshold', hoff: 50, offset: 25 });
  const bad = D.filtersOf({ range: '1y', state: 'x; DROP', review: 'nope', band: 'extreme', outcome: 'a<b>', hoff: '-5', offset: 'zz', q: 'x'.repeat(500) });
  assert.deepStrictEqual([bad.range, bad.state, bad.review, bad.band, bad.outcome, bad.hoff, bad.offset, bad.q.length], ['7d', '', 'pending', '', 'ab', 0, 0, 80]);
  assert.strictEqual(D.filtersOf({}).range, '7d');
});
test('a zero is explained, and the five different reasons never read alike', async () => {
  const D = await load(); const cov = (w, o = {}) => ({ scan_data_available: true, windows_checked: w.reduce((a, x) => a + x.n, 0), windows_by_outcome: w, ...o });
  const below = D.zeroExplanation(cov([{ outcome: 'below_threshold', group: 'not_judged', n: 141, cold: 30 }]), { state: 'running', label: 'Running' }).join(' ');
  assert.match(below, /141 host windows checked: 141 not unusual enough to send to the model \(30 of the windows belong to hosts that are still building history\), 0 judged/); assert.match(below, /expected result on a quiet or young estate/);
  const failed = D.zeroExplanation(cov([{ outcome: 'below_threshold', group: 'not_judged', n: 100, cold: 0 }, { outcome: 'deferred_model_unavailable', group: 'failed', n: 4 }]), { state: 'model_failing', label: 'Model failing' }).join(' ');
  assert.match(failed, /4 could not be judged/); assert.match(failed, /are not "nothing found"/); assert.ok(!/expected result/.test(failed));
  const judged = D.zeroExplanation(cov([{ outcome: 'benign_likely', group: 'judged', n: 3 }, { outcome: 'below_threshold', group: 'not_judged', n: 7, cold: 0 }]), { state: 'running' }).join(' '); assert.match(judged, /3 judged by the model/);
  assert.match(D.zeroExplanation(cov([]), { state: 'detector_off', label: 'Detector off' }).join(' '), /detector is off \(detector off\)/); assert.match(D.zeroExplanation(cov([]), { state: 'running' }).join(' '), /No host window has been scanned in this time range/);
  assert.match(D.zeroExplanation({ scan_data_available: false }, null).join(' '), /not known why/);
});
test('quality figures carry their sample size; a small sample shows no percentage; agreement is never called recall', async () => {
  const D = await load(); const m = (tp, fp, meaningful) => ({ precision: { tp, fp, precision: tp / (tp + fp), ci95: [0.2, 0.9] }, reviews: { meaningful, min_for_precision: 30, reviewers: 2 } });
  const small = D.precisionText(m(3, 1, false)); assert.strictEqual(small.value, 'n/a'); assert.match(small.sub, /Only 4 true-or-false verdicts/); assert.match(small.sub, /below 30/); assert.match(small.sub, /95% interval 20% to 90%/);
  const big = D.precisionText(m(30, 10, true)); assert.strictEqual(big.value, '75%'); assert.match(big.sub, /30 true and 10 false positive among 40 reviewed/); assert.match(big.sub, /Reviewers: 2/);
  assert.strictEqual(D.precisionText(null).value, 'n/a'); assert.match(D.AGREEMENT_LABEL, /not recall/);
  const a = D.agreementText({ agreement_when_scanned: 0.5, flagged_by_ai_finding: 2, scanned_no_finding: 2, not_scanned: 5, rule_high_alerts: 9 }); assert.strictEqual(a.value, '50%'); assert.match(a.sub, /5 were on hosts with no scan window at that time/); assert.ok(!/recall/i.test(a.value + a.sub));
  assert.match(D.agreementText({ agreement_when_scanned: null, rule_high_alerts: 5 }).sub, /none on a host the detector scanned/);
});
test('history progress is shown as hours and events against the minimum', async () => {
  const D = await load(); const h = { hours: 6, hours_needed: 24, events: 90, events_needed: 200, progress: 0.25 };
  assert.strictEqual(D.historyText(h), '6 of 24 h · 90 of 200 events'); assert.strictEqual(D.progressPct(h), 25); assert.strictEqual(D.historyText(null), '');
});
test('the safety wording is exact: shadow mode, hypothesis, reviewer labels', async () => {
  const D = await load();
  assert.match(D.SHADOW_NOTE, /not alerts and change no severity, status, queue, dashboard, notification, rule or response action/); assert.match(D.HYPOTHESIS_NOTE, /hypothesis .* not a finding of fact/);
  assert.match(D.REVIEW_HELP, /name and the time, separate from the model output and from every alert/); assert.match(D.REVIEW_HELP, /changes no alert, rule or status/);
  assert.ok(D.CHECK_HELP.some(([q, c]) => /ollama list/.test(c)) && D.CHECK_HELP.some(([q, c]) => /api\/tags/.test(c)), 'how to check Ollama and the model is on the page');
  assert.strictEqual(D.ageText('', Date.now()), 'never recorded');
});
test('the console uses the new tab: status, coverage, host states, windows, quality, findings and the review workflow', () => {
  const app = pub('app.js'); const page = pub('aidetectpage.js');
  assert.match(app, /function aiDetections\(f\) \{ return aiDetectionsPage\(f, DET_UI\); \}/); assert.match(app, /HYPOTHESIS_NOTE/); assert.match(app, /Why the AI flagged it \(a hypothesis\)/);
  for (const word of ['/ai/detect/status', '/ai/detect/scans', '/ai/detect/metrics', '/ai/detections', 'Why each host was scanned, skipped or could not be assessed', 'Coverage:', 'Detector status', 'How to check Ollama and the model', 'Settings the detector runs with', 'Scan windows', 'What a finding means', 'zeroExplanation', 'precisionText', 'agreementText', 'ui.openFinding'])
    assert.ok(page.includes(word), word);
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write|eval\(/.test(page), 'model text and host data are only put in as text');
  assert.ok(!/method: 'POST'/.test(page), 'this tab never writes; the review is made in the finding view');
});
test('the review workflow records a verdict, the reviewer and the time, and refuses a false positive without a reason', () => {
  const route = fs.readFileSync(path.join(__dirname, '..', '..', 'backend', 'api', 'src', 'routes', 'aidetect.js'), 'utf8');
  assert.match(route, /verdict must be one of true_positive, false_positive, needs_info|VERDICTS\.join/); assert.match(route, /reviewed_by: req\.user\.name, reviewed_ts/); assert.match(route, /at least 5 characters/); assert.match(route, /audit\.log\(req, 'ai\.detection\.review'/);
});
