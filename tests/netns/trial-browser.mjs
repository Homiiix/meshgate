// Invoked inside trial-run.sh --browser; no routing, replay, or mocked API.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';

const [, , url, evidence] = process.argv;
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH);
const contract = readFileSync(new URL('../../docs/testing-design.md', import.meta.url), 'utf8');
const expected = JSON.parse(contract.match(/```json\n([\s\S]*?)\n```/)[1]).trial_presets;
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
try {
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
  const $ = sel => page.locator(sel);
  const pageErrors = [];
  page.on('pageerror', err => pageErrors.push(err.message));
  const response = path => page.waitForResponse(r => new URL(r.url()).pathname === path);
  await page.goto(url);
  await $('#user').fill('admin');
  await $('#pw').fill(readFileSync('/etc/meshgate-hub/initial-password', 'utf8').trim());
  const login = response('/api/login');
  await $('#loginBtn').click();
  assert.ok((await login).ok());
  await $('[data-tab=testing]').click();
  const state = () => page.evaluate(async () => (await fetch('/api/state')).json());
  const snapshot = await state();
  assert.deepEqual(snapshot.trial_presets, expected);
  const nodes = Object.fromEntries(snapshot.nodes.map(n => [n.name, n.id]));
  await $('#tIran').selectOption(nodes.iran);
  await $('#tKharej').selectOption(nodes.kharej);

  async function estimate(action, fields, count) {
    const reply = page.waitForResponse(r => {
      if (new URL(r.url()).pathname !== '/api/trial/estimate') return false;
      const body = r.request().postDataJSON();
      return Object.entries(fields).every(([k, v]) => JSON.stringify(body[k]) === JSON.stringify(v));
    });
    await action();
    const res = await reply;
    assert.equal(res.status(), 200);
    const data = await res.json();
    assert.equal(data.count, count);
    assert.ok(data.seconds > 0);
    await $('#tEstimate').filter({ hasText: new RegExp(`${count} methods?.*concurrency ${data.concurrency}`) }).waitFor();
    const label = await $('#tEstimate').innerText();
    console.log(`estimate ${JSON.stringify(fields)} → ${data.count}, ${data.seconds}s, C=${data.concurrency}: ${label}`);
    return data;
  }
  await estimate(() => $('#tScope').selectOption('all'), { preset: 'all' }, 79);
  await $('#tScope').selectOption('preset');
  for (const preset of ['kernel', 'encrypted', 'udp', 'ports', 'addons', 'shortlist']) {
    await estimate(() => $('#tPreset').selectOption(preset), { preset }, expected[preset].length);
  }
  await $('#tScope').selectOption('custom');
  assert.ok(await $('#tStart').isDisabled());
  await $('#tSearch').fill('ipip');
  await $('#tChoices input[value=ipip]').check();
  await $('#tSearch').fill('gre');
  const quick = await estimate(() => $('#tChoices input[value=gre]').check(), { methods: ['ipip', 'gre'], mode: 'quick' }, 2);
  const deep = await estimate(() => $('#tDeep').check(), { methods: ['ipip', 'gre'], mode: 'deep' }, 2);
  assert.ok(deep.seconds > quick.seconds);
  const serial = await estimate(() => $('#tConcurrency').selectOption('1'), { concurrency: 1, mode: 'deep' }, 2);
  assert.equal(serial.concurrency, 1);
  const selected = await estimate(() => $('#tConcurrency').selectOption('2'), { concurrency: 2, mode: 'deep' }, 2);
  assert.equal(selected.concurrency, 2);
  assert.ok(selected.seconds < serial.seconds);
  const quickAgain = await estimate(() => $('input[name=tMode][value=quick]').check(), { concurrency: 2, mode: 'quick' }, 2);
  const start = response('/api/trial');
  await $('#tStart').click();
  assert.equal((await start).status(), 202);
  await $('#tActive > div').first().waitFor();
  const completed = await page.waitForResponse(async r => {
    if (new URL(r.url()).pathname !== '/api/state' || !r.ok()) return false;
    const { trial } = await r.json();
    return trial && !trial.running && trial.mode === 'quick' && trial.results.length === 2;
  }, { timeout: 60_000 });
  const { trial: final } = await completed.json();
  assert.deepEqual(final.results.map(r => r.method).sort(), ['gre', 'ipip']);
  assert.equal(final.estimate_seconds, quickAgain.seconds);
  assert.ok(final.results.every(r => r.ok && r.speed?.complete));
  assert.deepEqual(pageErrors, []);
  await $('#resHead').filter({ hasText: 'partial test' }).waitFor();
  writeFileSync(`${evidence}/trial.json`, JSON.stringify(final));
  await page.screenshot({path: `${evidence}/testing-live.png`, fullPage: true});
  console.log(`real start HTTP 202; 2 complete measured rows; estimate ${quickAgain.seconds}s; no page errors`);
} finally {
  await browser.close();
}
