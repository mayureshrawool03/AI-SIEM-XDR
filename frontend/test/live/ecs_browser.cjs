'use strict';
// LIVE browser check of the ECS pages (NOT part of `npm test`): the ECS Mapping page, its NDJSON download, and the ECS block on the event page, as an administrator and as a viewer (no raw logs).
// Needs: scratch ClickHouse (migration 031) + the API + this UI (UI_URL), the rows from backend/tests/ecs_checks.py seeded and NOT cleaned up, and Playwright
// (PLAYWRIGHT_DIR=<path to node_modules/playwright>). Refuses anything but 127.0.0.1. Passwords come from ADMIN_PASSWORD and VIEWER_PASSWORD.
const { chromium } = require(process.env.PLAYWRIGHT_DIR || 'playwright');
const fs = require('fs');
const BASE = process.env.UI_URL || 'http://127.0.0.1:19480';
const SHOTS = process.env.SHOTS || '/tmp';
if (new URL(BASE).hostname !== '127.0.0.1') { console.error('refusing to run: scratch stack only (127.0.0.1)'); process.exit(2); }
let ok = 0, bad = 0; const errors = [];
const check = (n, c, d) => { if (c) { ok++; console.log('  ok   ' + n); } else { bad++; console.log('  FAIL ' + n + (d ? '  -> ' + String(d).slice(0, 300) : '')); } };
async function login(browser, user, pw) {
  const page = await (await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true })).newPage();
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error' && !/favicon|Failed to load resource/.test(m.text())) errors.push('console: ' + m.text()); });
  await page.goto(BASE + '/'); await page.fill('#u', user); await page.fill('#p', pw); await page.click('button[type=submit]'); await page.waitForSelector('nav', { timeout: 15000 });
  return page;
}
(async () => {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  const page = await login(browser, 'admin', process.env.ADMIN_PASSWORD);
  const shot = (n) => page.screenshot({ path: `${SHOTS}/ecs-${n}.png` });
  console.log('ECS Mapping page');
  check('navigation has ECS Mapping', await page.locator('nav >> text=ECS Mapping').count() > 0);
  await page.goto(BASE + '/#/ecs'); await page.waitForSelector('text=How event.category', { timeout: 20000 });
  check('stats: ECS 8.17.0 and the views are applied', await page.locator('text=8.17.0').count() > 0 && await page.locator('text=Applied').count() > 0);
  check('events table: 73 fields, with the file hash source explained', await page.locator('text=73 ECS fields').count() > 0 && await page.locator('text=data.new.sha256 or data.old.sha256').count() > 0);
  check('derived fields are explained from the spec', await page.locator('text=last part of the file path').count() > 0);
  check('custom fields are labelled as KAVACH', await page.locator('.badge:has-text("KAVACH")').count() >= 4);
  check('classification table is shown', await page.locator('text=family fim and data.change = created').count() > 0);
  check('what is not mapped, and why', await page.locator('text=What is not mapped, and why').count() > 0 && await page.locator('text=Wazuh decoder name has no ECS field').count() > 0);
  check('the container-lifecycle decision is stated, not hidden', await page.locator('text=none is set rather than a wrong one').count() > 0);
  await shot('1-page');
  await page.click('[role=tab]:has-text("Alerts")'); await page.waitForSelector('text=Alerts:'); check('Alerts tab lists the alert fields', await page.locator('text=alerts_ecs').count() > 0 && await page.locator('text=Which detector raised it').count() > 0);
  await page.click('[role=tab]:has-text("Events")'); await page.waitForSelector('[role=tab][aria-selected=true]:has-text("Events")'); await page.waitForSelector('text=Events:'); await page.waitForTimeout(500);      // the page redraws on a tab change: fill the form after it
  console.log('export');
  await page.selectOption('select[aria-label="Time range"]', '1h'); await page.fill('input[placeholder="e.g. fim, log, k8s.audit"]', 'fim');
  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), page.click('button:has-text("Download ECS documents")')]);
  const file = await dl.path(); const lines = fs.readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  check('the download is an NDJSON file of nested ECS documents', /^kavach-ecs-events-\d{14}\.ndjson$/.test(dl.suggestedFilename()) && lines.length >= 4 && lines.every((d) => d.kavach.family === 'fim' && d.ecs.version === '8.17.0'), dl.suggestedFilename());
  await page.waitForSelector('text=document(s) in kavach-ecs-events'); check('the page says how many documents and that it is audited', await page.locator('text=recorded in the audit log').count() > 0);
  console.log('event page');
  await page.goto(BASE + '/#/event?index=events&id=ecs-ssh-fail'); await page.waitForSelector('text=ECS view (Elastic Common Schema)', { timeout: 20000 });
  check('the stored sections are still there', await page.locator('text=Readable message').count() > 0 && await page.locator('text=All stored fields (JSON)').count() > 0);
  const ecsText = await page.locator('section:has(h3:has-text("ECS view (Elastic Common Schema)"))').innerText();
  check('ECS block: category, outcome, port, ATT&CK split, related', /event\.category[\s\S]*authentication/.test(ecsText) && /event\.outcome[\s\S]*failure/.test(ecsText) && /source\.port[\s\S]*51234/.test(ecsText) && /threat\.technique\.id[\s\S]*T1110/.test(ecsText) && /related\.ip/.test(ecsText), ecsText.slice(0, 300));
  check('ECS block: an administrator sees event.original', /event\.original/.test(ecsText));
  check('absent fields are not listed (no file.path, no container.id; log.file.path is a real field of this record)', !/(^|\n)file\.path\n/.test(ecsText) && !/(^|\n)container\.id\n/.test(ecsText) && /log\.file\.path/.test(ecsText));
  await shot('2-event');
  const [dl2] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), page.click('button:has-text("Download ECS JSON")')]);
  const doc = JSON.parse(fs.readFileSync(await dl2.path(), 'utf8'));
  check('single-record download: the nested ECS document', doc.event.id === 'ecs-ssh-fail' && doc.host.name === 'ecs-host-1' && doc.source.port === 51234, JSON.stringify(doc).slice(0, 200));
  check('Copy ECS JSON is offered', await page.locator('button:has-text("Copy ECS JSON")').count() > 0);
  console.log('viewer (no raw logs)');
  const v = await login(browser, 'viewer', process.env.VIEWER_PASSWORD);
  await v.goto(BASE + '/#/event?index=events&id=ecs-ssh-fail'); await v.waitForSelector('text=ECS view (Elastic Common Schema)', { timeout: 20000 });
  const vt = await v.locator('section:has(h3:has-text("ECS view (Elastic Common Schema)"))').innerText();
  check('viewer: the ECS block has no event.original and says why', !/event\.original/.test(vt.replace(/event\.original \(the redacted/i, '')) && /raw logs/.test(vt), vt.slice(0, 300));
  check('viewer: the rest of the ECS record is shown', /event\.category/.test(vt) && /host\.name/.test(vt));
  console.log('console health');
  check('no JavaScript errors in the pages or the console', errors.length === 0, errors.join(' | '));
  await browser.close();
  console.log(`\n${ok} passed, ${bad} failed`); process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('script error:', e.message); process.exit(2); });
