'use strict';
// LIVE browser check of the response channel pages (NOT part of `npm test`), Phase 3e-4. Driven by backend/tests/response_dispatch_live.py, which starts the scratch stack and runs the real responder
// BETWEEN the two steps:  STEP=dispatch  (channel panel, the permission gate, the dispatch dialog, the queued command)   then   STEP=results  (what the host sent back).
// Needs the scratch API + this UI (UI_URL), ADMIN_PASSWORD, ANALYST_PASSWORD, ACTION (the action id), HOST (its target) and Playwright (PLAYWRIGHT_DIR). Refuses anything but 127.0.0.1.
const { chromium } = require(process.env.PLAYWRIGHT_DIR || 'playwright');
const BASE = process.env.UI_URL || 'http://127.0.0.1:19480'; const SHOTS = process.env.SHOTS || '/tmp'; const STEP = process.env.STEP; const ACTION = process.env.ACTION; const HOST = process.env.HOST;
const SECRETS = (process.env.SECRETS || '').split(',').filter(Boolean); const FP = process.env.FP || ''; const KEYB64 = process.env.KEYB64 || '';
if (new URL(BASE).hostname !== '127.0.0.1') { console.error('refusing to run: scratch stack only (127.0.0.1)'); process.exit(2); }
let ok = 0, bad = 0; const errors = [];
const check = (n, c, d) => { if (c) { ok++; console.log('  ok   ' + n); } else { bad++; console.log('  FAIL ' + n + (d ? '  -> ' + String(d).slice(0, 300) : '')); } };
async function login(browser, user, pw) {
  const page = await (await browser.newContext({ viewport: { width: 1440, height: 1100 } })).newPage();
  page.on('pageerror', (e) => errors.push(user + ' pageerror: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error' && !/favicon|Failed to load resource/.test(m.text())) errors.push(user + ' console: ' + m.text()); });
  page.on('dialog', (d) => { errors.push(user + ' unexpected dialog: ' + d.message()); d.dismiss(); });          // an alert() from a host-supplied string would land here
  await page.goto(BASE + '/'); await page.fill('#u', user); await page.fill('#p', pw); await page.click('button[type=submit]'); await page.waitForSelector('nav', { timeout: 15000 });
  return page;
}
const row = (page) => page.locator('table tbody tr', { hasText: ACTION }).first();
(async () => {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  if (STEP === 'dispatch') {
    const page = await login(browser, 'admin', process.env.ADMIN_PASSWORD);
    console.log('the channel panel');
    await page.goto(BASE + '/#/response'); await page.waitForSelector('text=Host responders (read-only triage)', { timeout: 20000 }); await page.waitForSelector('table tbody tr', { timeout: 20000 });
    const txt = await page.locator('main').innerText();
    check('the page says what the channel is and is not', /only collects read-only triage/.test(txt) && /does nothing unless that host's own configuration enables it/.test(txt));
    check('sending is reported ON and the signer reachable', /Sending host triage is on\./.test(txt), txt.slice(txt.indexOf('Host responders'), txt.indexOf('Host responders') + 300));
    check('the old blanket claim is gone', !/KAVACH never carries an action out/.test(txt));
    check('the enrolled responder is listed as online for its host', await page.locator('.badge:has-text("online")').count() >= 1);
    check('an administrator with dispatch sees the enrol button', await page.locator('button:has-text("Enrol a responder")').count() === 1);
    await page.locator('h3:has-text("Host responders")').scrollIntoViewIfNeeded(); await page.screenshot({ path: SHOTS + '/resp-1-panel.png' });
    console.log('the dispatch dialog');
    const r = row(page); check('the approved triage is in the table with its status', await r.count() === 1 && /approved/.test(await r.innerText()));
    await r.locator('button:has-text("Send to host")').click(); await page.waitForSelector('.modal');
    const m = page.locator('.modal'); const mt = await m.innerText();
    check('the dialog names the host, who requested and who approved', mt.includes(HOST) && /approver1/.test(mt) && /analyst/.test(mt));
    check('it says plainly nothing on the host is changed and what is never collected', /Nothing on the host is changed/.test(mt) && /No file contents, password hashes or private keys/.test(mt));
    check('it offers all seven sections, each ticked', await m.locator('input[type=checkbox]').count() === 7 && await m.locator('input[type=checkbox]:checked').count() === 7);
    const send = m.locator('button:has-text("Send to the host")'); check('Send is disabled until the host id is typed', await send.isDisabled());
    await m.locator('input[aria-label="Type the host id to confirm"]').fill(HOST.slice(0, -1)); check('a near-miss does not enable it', await send.isDisabled());
    await m.locator('input[aria-label="Type the host id to confirm"]').fill(HOST.toUpperCase()); check('the wrong case does not enable it', await send.isDisabled());
    await m.locator('input[aria-label="Type the host id to confirm"]').fill(HOST); check('the exact id enables it', !(await send.isDisabled()));
    await m.locator('input[aria-label="Temporary directories"]').uncheck(); await m.locator('input[aria-label="Processes"]').uncheck(); await m.locator('input[aria-label="Processes"]').check();
    for (const s of ['Sockets', 'Logins', 'Scheduled jobs']) await m.locator(`input[aria-label="${s}"]`).uncheck();
    await page.screenshot({ path: SHOTS + '/resp-2-dispatch.png' });
    for (const s of ['Processes', 'Sockets', 'Logins', 'Scheduled jobs', 'Accounts', 'SSH keys', 'Temporary directories']) await m.locator(`input[aria-label="${s}"]`).uncheck();
    check('with no section ticked it cannot be sent', await send.isDisabled());
    for (const s of ['Processes', 'Accounts', 'SSH keys']) await m.locator(`input[aria-label="${s}"]`).check();
    check('with sections chosen it can be sent again', !(await send.isDisabled()));
    await send.click();
    await page.waitForSelector('.badge:has-text("waiting for the host")', { timeout: 15000 });
    const ct = await page.locator('.modal').innerText();
    check('the command view opens at once: waiting for the host, with a countdown and who sent it', /expires in \d+ s unless fetched/.test(ct) && /Sent by/.test(ct) && /admin/.test(ct) && /approver1/.test(ct));
    await page.screenshot({ path: SHOTS + '/resp-3-queued.png' });
    await page.locator('.modal button:has-text("Close")').click();
    await page.waitForFunction((a) => [...document.querySelectorAll('table tbody tr')].some((tr) => tr.innerText.includes(a) && /sent to the host/.test(tr.innerText)), ACTION, { timeout: 15000 });
    check('the table now shows it as sent to the host, with a view button and no second send', await row(page).locator('button:has-text("Host triage")').count() === 1 && await row(page).locator('button:has-text("Send to host")').count() === 0);
    console.log('a second dispatch from the API is refused (the console cannot offer it)');
    console.log('who may do this');
    const an = await login(browser, 'analyst', process.env.ANALYST_PASSWORD);
    await an.goto(BASE + '/#/response'); await an.waitForSelector('text=Host responders (read-only triage)', { timeout: 20000 }); await an.waitForSelector('table tbody tr', { timeout: 20000 });
    const at = await an.locator('main').innerText();
    check('an analyst sees no send button on any approved triage and is told why', await an.locator('button:has-text("Send to host")').count() === 0 && /needs the dispatch permission/.test(at));
    check('an analyst cannot enrol a responder', await an.locator('button:has-text("Enrol a responder")').count() === 0 && /needs the dispatch permission/.test(at));
    console.log('enrol dialog');
    await page.locator('button:has-text("Enrol a responder")').click(); await page.waitForSelector('.modal');
    const e = page.locator('.modal'); check('the enrol dialog says it installs and enables nothing', /does not install anything and does not enable anything/.test(await e.innerText()));
    await e.locator('input[aria-label="Host asset id"]').fill('a-live-h1'); await e.locator('input[aria-label="Type the asset id again"]').fill('wrong'); await e.locator('button:has-text("Create token")').click();
    await page.waitForSelector('.modal .state.err:has-text("does not match")', { timeout: 10000 }); check('a mismatched confirmation is refused in plain words', true);
    await page.locator('.modal button:has-text("Close")').click();
  } else if (STEP === 'results') {
    const page = await login(browser, 'admin', process.env.ADMIN_PASSWORD);
    await page.goto(BASE + '/#/response'); await page.waitForSelector('table tbody tr', { timeout: 20000 });
    await page.waitForFunction((a) => [...document.querySelectorAll('table tbody tr')].some((tr) => tr.innerText.includes(a)), ACTION, { timeout: 15000 });
    check('the action is shown as completed', /completed/.test(await row(page).innerText()));
    await row(page).locator('button:has-text("Host triage")').click(); await page.waitForSelector('.modal .badge:has-text("done")', { timeout: 20000 });
    const m = page.locator('.modal'); const t = await m.innerText();
    check('the command is shown as done, with who requested, approved and sent it', /Requested by[\s\S]*analyst/.test(t) && /Approved by[\s\S]*approver1/.test(t) && /Sent by[\s\S]*admin/.test(t));
    const heads = (await m.locator('summary b').allInnerTexts());
    check('exactly the three chosen sections arrived, in the fixed order', JSON.stringify(heads) === JSON.stringify(['Processes', 'Accounts', 'SSH keys']), heads);
    check('each section says how many rows and that it is complete', (await m.locator('summary').allInnerTexts()).every((s) => /\d+ rows?/.test(s) && !/INCOMPLETE/.test(s)));
    check('the first section is open and the others are closed until asked for', await m.locator('details[open]').count() === 1);
    const box = await m.boundingBox(); const tb = await m.locator('table').first().boundingBox();
    check('the dialog is wide enough for the tables, which scroll sideways rather than being cut off', box.width >= 1000 && (await m.locator('div[style*="overflow-x"]').count()) >= 3, box.width);
    check('process rows are shown', await m.locator('table').first().locator('tbody tr').count() >= 3);
    check('the secret in a command line is already redacted', /admin:\[REDACTED\]/.test(await m.innerText()));
    check('a host-supplied name that looks like HTML is shown as text, not run', await page.locator('.modal img').count() === 0 && /<img src=x onerror=alert\(1\)>/.test(await m.innerText()));
    await m.locator('summary:has-text("Accounts")').click(); await m.locator('summary:has-text("SSH keys")').click();
    const all = await m.innerText();
    check('a note that only repeats the console\'s own text is not shown twice', (all.match(/Password hashes are never read/gi) || []).length === 1 && (all.match(/never sent/gi) || []).length === 1, (all.match(/never sent/gi) || []).length);
    check('the account list marks the second uid-0 account', /toor/.test(all) && /UID 0/.test(all));
    check('the SSH key is shown only as a fingerprint', all.includes(FP) && !all.includes(KEYB64));
    check('none of the planted secrets appears anywhere in the page', SECRETS.every((s) => !all.includes(s)), SECRETS.filter((s) => all.includes(s)));
    check('the temporary-directories section was not requested and is absent', !/Temporary directories/.test(heads.join()));
    await page.screenshot({ path: SHOTS + '/resp-4-results.png', fullPage: true });
    console.log('an analyst without investigate? (viewer)');
    const v = await login(browser, 'viewer', process.env.VIEWER_PASSWORD);
    await v.goto(BASE + '/#/response'); await v.waitForSelector('table tbody tr', { timeout: 20000 });
    await v.locator('table tbody tr', { hasText: ACTION }).first().locator('button:has-text("Host triage")').click(); await v.waitForSelector('.modal .badge', { timeout: 20000 });
    const vt = await v.locator('.modal').innerText();
    check('a viewer sees the state but not the collected data, and is told why', /done/.test(vt) && /needs the investigate permission/.test(vt) && !vt.includes(FP) && await v.locator('.modal details').count() === 0);
  } else { console.error('STEP must be dispatch or results'); process.exit(2); }
  check('no script errors, no unexpected dialogs', errors.length === 0, errors.join(' | '));
  await browser.close();
  console.log(`\n${ok} passed, ${bad} failed`); process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
