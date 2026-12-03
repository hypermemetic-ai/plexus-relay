import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import test from 'node:test';
import {chromium} from './fixture.mjs';

test('the prototype transfers its outbox reader when another tab takes over', {timeout:60000}, async () => {
  const proc = spawn(process.execPath, ['prototype/run.mjs'], {stdio: ['pipe','pipe','pipe']});
  const stopped = once(proc, 'exit');
  let diagnostic = '';
  proc.stderr.on('data', bytes => { diagnostic += bytes; });
  let browser;
  try {
    let origin, token;
    const lines = createInterface({input: proc.stdout});
    for await (const line of lines) {
      if (line.startsWith('Open http')) origin = line.slice(5);
      if (line.startsWith('relay1.')) token = line;
      if (line.startsWith('Enter:')) break;
    }
    assert.ok(token && origin);
    browser = await chromium.launch({executablePath: process.env.CHROMIUM || undefined});
    const context = await browser.newContext();
    const page = await context.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
      protocol:'ctap2', transport:'usb', hasResidentKey:true, hasUserVerification:true,
      isUserVerified:true, automaticPresenceSimulation:true
    }});
    await page.goto(origin);
    await page.locator('#token').fill(token);
    await page.locator('#join').click();
    await page.locator('#text').fill('prototype-round-trip');
    await page.locator('#text').press('Enter');
    await page.waitForFunction(() => Array.from(document.querySelectorAll('#log li')).some(
      li => li.dataset.dir === 'outbox' && li.children[1].textContent === 'prototype-round-trip'));
    await page.locator('#check').click();
    await page.waitForFunction(() => document.querySelector('#result .verdict') ||
      document.getElementById('result').textContent.startsWith('The check did not finish'));
    assert.equal(await page.locator('#result').innerText().then(text => text.split('\n')[0]), 'None of your words found.', diagnostic);
    const other = await page.context().newPage();
    await other.goto(origin);
    await other.locator('#take').click();
    await other.locator('#text').fill('second-tab-round-trip');
    await other.locator('#text').press('Enter');
    await other.waitForFunction(() => Array.from(document.querySelectorAll('#log li')).some(
      li => li.dataset.dir === 'outbox' && li.children[1].textContent === 'second-tab-round-trip'), null);
  } finally {
    await browser?.close();
    if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGTERM');
    await stopped;
  }
});
