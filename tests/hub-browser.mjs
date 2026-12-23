// Local Hub replay. Run: node tests/hub-browser.mjs [chromium firefox webkit]
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const pw = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || 'playwright');
const html = readFileSync(new URL('../pkg/hub/ui/index.html', import.meta.url), 'utf8');
const nodes = ['Central', 'West', 'Branch-'.padEnd(40, 'x')].map((name, i) =>
  ({ id: String(i), name, online: i !== 2 }));
const methods = [
  { name: 'gre', title: 'GRE', family: 'L3-Direct', backups: ['wireguard', 'vxlan'] },
  { name: 'wireguard', title: 'WireGuard', family: 'L3-Direct', encrypted: true, backups: ['gre', 'vxlan'] },
  { name: 'vxlan', title: 'Ethernet over UDP', family: 'L2-Direct', backups: ['wireguard', 'gre'] },
  { name: 'game-kcp', title: 'Fast KCP', family: 'Gaming', groupable: true, encrypted: true, backups: ['tcp'] },
  { name: 'tcp', title: 'TCP', family: 'Reverse-L4', groupable: true, encrypted: true, backups: ['game-kcp'] },
  { name: 'frp', title: 'FRP', family: 'Add-on', summary: 'Reverse proxy', encrypted: true },
];
const route = { iran: '0', kharej: '1' };
const speed = { measured: true, up_mbps: 1200, down_mbps: 1050 };
const trial = { ...route, finished: '2026-01-01T10:00:00Z', best: 'wireguard',
  results: [{ method: 'wireguard', ok: true, speed }, { method: 'vxlan', ok: true }, { method: 'tcp', ok: false }],
  recommend: { primary: 'wireguard', backup: 'vxlan', backup_builtin: true } };
const pair = { ...route, name: 'web', method: 'tcp', backup_method: 'game-kcp', ports: ['443'], profile: 'eco' };
const pairs = [{ ...pair, id: 'p', state: 'healthy', iran_test: { ok: true, rtt_ms: 21 }, speed },
  { ...route, name: 'backup', method: 'gre', id: 'q', state: 'failed', test_error: 'Timeout: ' + 'x'.repeat(100) }];

async function check(browser) {
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [], writes = [], requests = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => {
    if (m.type() !== 'error') return;
    if (m.location().url.endsWith('/api/trial/estimate') && /status of (400|409)/.test(m.text())) return;
    errors.push(m.text());
  });
  const trial_methods = ['gre', 'ipip', 'tcp', 'wireguard'];
  const state = { nodes, pairs, methods, last_trials: { '0|1': trial }, trial_methods,
    trial_presets: { all: trial_methods, shortlist: ['gre', 'tcp'], kernel: ['gre', 'ipip', 'wireguard'] } };
  const estimates = [];
  const tooOld = 'West: the MeshGate there is too old to make and remove test tunnels safely; update your servers with: meshgate-hub server update -all';
  let refuse = false, holdEstimate;
  let moveReply = null, moved = null;
  await page.route('**/*', route => {
    const req = route.request(), path = new URL(req.url()).pathname;
    requests.push([req.method(), req.url(), req.postData()]);
    if (path === '/') return route.fulfill({ contentType: 'text/html', body: html });
    if (path === '/api/state' && moved) return route.fulfill({ status: 410, json: moved });
    if (path === '/api/state') return route.fulfill({ json: state });
    if (path === '/api/trial/estimate') {
      const body = req.postDataJSON();
      estimates.push([req.method(), body]);
      if (state.nodes[1].cannot_test) return route.fulfill({ status: 409, json: { error: tooOld } });
      if (refuse) return route.fulfill({ status: 400, json: { error: 'unknown method "<gone>"; valid methods: gre' } });
      if (holdEstimate) return holdEstimate(route);
      const count = (body.methods || state.trial_presets[body.preset]).length;
      return route.fulfill({ json: { count, seconds: body.mode === 'deep' ? 123 : 21,
        concurrency: body.concurrency || 1, notes: ['Older server <West>'] } });
    }
    if (path === '/api/move' && req.method() === 'POST') {
      writes.push([req.method(), path, req.postDataJSON()]);
      return route.fulfill(moveReply);
    }
    if (path === '/api/live') return route.fulfill({ json: { now: Date.now(), nodes, pairs: [pairs[0]] } });
    if (req.method() === 'GET' && ['/api/version', '/api/hub/update'].includes(path)) return route.fulfill({ json: {} });
    writes.push([req.method(), path, req.postDataJSON()]);
    return route.fulfill({ json: {} });
  });
  await page.addInitScript(() => {
    const draw = CanvasRenderingContext2D.prototype.fillText;
    window.overlap = false;
    CanvasRenderingContext2D.prototype.fillText = function (text, x, ...rest) {
      if (this.textAlign === 'center') {
        const half = this.measureText(text).width / 2;
        if (this.labels.some(([l, r]) => x - half < r && x + half > l) || x - half < 0 || x + half > this.canvas.clientWidth) window.overlap = true;
        this.labels.push([x - half, x + half]);
      } else this.labels = [];
      draw.call(this, text, x, ...rest);
    };
  });
  await page.goto('http://hub.test/');
  const $ = sel => page.locator(sel);
  const tab = name => $(`[data-tab=${name}]`).click();
  await $('#nodes tr').first().waitFor();
  requests.length = 0;
  await $('#moveHub > summary').click();
  assert.match(await $('#moveInventory').innerText(), /2\/3 servers online.*2 tunnels/);
  assert.ok(await $('#moveStart').isDisabled(), 'no move without an address');
  await $('#moveManual summary').click();
  assert.match(await $('#moveHub').innerText(), /backup-verify/);
  assert.match(await $('#moveHub').innerText(), /--restore-hub/);
  await $('#moveAddr').fill('bad; echo bad:8443');
  assert.doesNotMatch(await $('#moveNode').innerText(), /repoint|echo/);
  await $('#moveAddr').fill('example.org:8443');
  await page.evaluate(() => load());
  assert.equal(await $('#moveNode').innerText(), 'sudo meshgate node repoint example.org:8443');
  assert.ok(!writes.some(([method]) => method !== 'GET'));
  const [download] = await Promise.all([page.waitForEvent('download'), $('#saveMove').click()]);
  const guide = readFileSync(await download.path(), 'utf8');
  assert.match(guide, /node repoint example.org:8443/);
  assert.match(guide, /disable --now meshgate-hub/);
  assert.match(guide, /Roll back/);
  assert.ok(!guide.includes(nodes[0].name));
  assert.ok(requests.some(([,url]) => url.endsWith('/api/state')));
  assert.ok(requests.every(([method]) => method === 'GET'));
  assert.doesNotMatch(JSON.stringify(requests), /example\.org|bad;|echo/i);

  // One-command move: the hub decides; the page shows its answer.
  await $('#moveAddr').fill('203.0.113.7');
  assert.equal(await $('#moveNode').innerText(), 'sudo meshgate node repoint 203.0.113.7:8443');
  moveReply = { status: 409, json: { error: 'update these servers first (Overview → Update all servers), or move anyway: West (2.9.0)' } };
  await $('#moveStart').click();
  await $('#moveErr').filter({ hasText: 'West (2.9.0)' }).waitFor();
  assert.ok(await $('#moveForceRow').isVisible());
  await $('#moveForce').check();
  const command = "curl -fsSk --pinnedpubkey 'sha256//abc=' https://hub.test:8443/move/0123456789abcdef0123456789abcdef | sudo bash";
  moveReply = { json: { to: '203.0.113.7:8443', phase: 'pending', command, expires: '2026-01-01T11:00:00Z',
    older: ['West (2.9.0)'], offline: [nodes[2].name] } };
  await $('#moveStart').click();
  await $('#moveBox').waitFor();
  assert.equal(await $('#moveCmd').innerText(), command);
  assert.match(await $('#moveHow').innerText(), /203\.0\.113\.7:8443/);
  assert.match(await $('#moveWarn').innerText(), /too old.*West.*repoint 203\.0\.113\.7:8443.*Offline now/s);
  assert.deepEqual(writes.splice(0), [['POST', '/api/move', { to: '203.0.113.7:8443', force: false }],
    ['POST', '/api/move', { to: '203.0.113.7:8443', force: true }]]);
  state.move = { to: '203.0.113.7:8443', phase: 'frozen', expires: '2026-01-01T11:00:00Z' };
  await page.evaluate(() => load());
  assert.match(await $('#moving').innerText(), /203\.0\.113\.7:8443.*paused/);
  // A reload loses the one-time command, but the move can still be cancelled.
  await page.evaluate(() => { document.getElementById('moveBox').classList.add('hide'); return load(); });
  assert.match(await $('#moveHow').innerText(), /only shown once/);
  assert.ok(await $('#moveCmd').isHidden());
  assert.ok(await $('#cancelMove').isVisible());
  await $('#cancelMove').click();
  await $('#toasts').getByText('Move cancelled').waitFor();
  assert.deepEqual(writes.splice(0), [['DELETE', '/api/move', null]]);
  delete state.move;
  await page.evaluate(() => load());
  assert.ok(await $('#moving').isHidden());
  assert.ok(await $('#moveBox').isHidden(), 'a finished or cancelled move hides its command');
  await $('#moveAddr').fill('');
  for (const theme of ['dark', 'light']) {
    if (theme === 'light') await $('#theme').click();
    for (const width of [320, 375, 540, 768, 960, 961, 1280, 1920]) {
      await page.setViewportSize({ width, height: 800 });
      for (const name of ['overview', 'live', 'testing', 'tunnels']) {
        await tab(name);
        if (name === 'live') {
          await $('[data-lp]').click();
          assert.ok(await $('#cTotal').isVisible());
          assert.ok(await $('#cTotal').evaluate(c => c.getContext('2d').labels?.length > 0), 'missing chart time labels');
        }
        if (name === 'tunnels') await $('#newT').click();
        const issues = await page.evaluate(() => {
          const bad = [];
          if (window.overlap) bad.push('overlapping chart labels');
          if (document.documentElement.scrollWidth > innerWidth) bad.push('page overflow');
          for (const el of document.querySelectorAll('button, input, select, td, .card, canvas, .methodOption')) {
            const r = el.getBoundingClientRect();
            if (!r.width) continue;
            const id = el.id || el.dataset.l || (el.matches('button') ? el.innerText : el.tagName);
            if (r.x < -1 || r.right > innerWidth + 1 || el.scrollWidth > el.clientWidth + 1 && el.matches('button, td, .card')) bad.push(id + ' clipped');
            if (innerWidth <= 540 && el.matches('button, input:not([type=checkbox],[type=radio]), select, .methodOption') && r.height < 44) bad.push(id + ' too short');
          }
          return bad;
        });
        assert.deepEqual(issues, [], `${theme} ${width}px ${name}: ${issues.join(', ')}`);
        if (name === 'tunnels') await $('#cancel').click();
      }
    }
  }
  await page.setViewportSize({ width: 375, height: 812 });
  await tab('overview');
  await $('#quick').click();
  const chosen = () => $('#fMethod :checked').evaluateAll(els => els.map(el => el.value));
  const shown = () => $('#fMethod input:visible').evaluateAll(els => els.map(el => el.value).sort());
  assert.deepEqual(await chosen(), [], 'require an explicit method, never assume GRE');
  assert.deepEqual(await shown(), methods.map(m => m.name).sort());
  await $('#fName').fill(' api ');
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /method/i);
  for (const [goal, expected] of Object.entries({ ports: ['game-kcp', 'tcp'], ip: ['gre', 'wireguard'],
    ethernet: ['vxlan'], addons: ['frp'], gaming: ['game-kcp'] })) {
    await $(`[data-goal=${goal}]`).click();
    assert.deepEqual(await shown(), expected);
  }
  await $('[data-goal=all]').click();
  await $('#methodEncrypted').check();
  assert.deepEqual(await shown(), ['frp', 'game-kcp', 'tcp', 'wireguard']);
  await $('#methodSearch').fill('PROXY');
  assert.deepEqual(await shown(), ['frp']);
  await $('#methodSearch').fill('<unknown>');
  assert.deepEqual(await shown(), []);
  assert.match(await $('#methodCount').innerText(), /no match/i);
  await $('#resetMethods').click();
  await $('#methodSearch').fill('ethernet');
  await $('#fMethod input[value=vxlan]').press('Space');
  await $('#fBackup').selectOption('gre');
  await $('#methodSearch').fill('reverse-l4');
  assert.deepEqual(await shown(), ['tcp']);
  await $('#fMethod input[value=tcp]').check();
  assert.deepEqual(await $('#fBackup option').allTextContents(), ['None', 'game-kcp']);
  assert.equal(await $('#fBackup').inputValue(), '');
  await $('#resetMethods').click();
  await $('#fMethod input[value=frp]').check();
  assert.ok(await $('#fBackup').isDisabled());
  await $('#fPorts').fill('443, 2053=8443');
  await $('#fProfile').selectOption('turbo');
  await $('#methodSearch').fill('FRP');
  await page.evaluate(async () => { await load(); await load(); });
  assert.equal(await page.evaluate(() => document.activeElement.id), 'methodSearch');
  assert.equal(await $('#methodSearch').inputValue(), 'FRP');
  assert.deepEqual(await chosen(), ['frp']);
  assert.deepEqual(writes, []);
  await $('#fKharej').selectOption('0');
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /different servers/i);
  await $('#fKharej').selectOption('2');
  assert.equal(await $('#applyRec').isVisible(), false);
  await $('#fKharej').selectOption('1');
  assert.ok(await $('#applyRec').isVisible(), 'offer the selected pair’s saved recommendation');
  await $('#applyRec').click();
  assert.deepEqual(await chosen(), ['wireguard']);
  assert.equal(await $('#fBackup').inputValue(), 'vxlan');
  assert.equal(await $('#methodSearch').inputValue(), '');
  const summary = await $('#methodReview').innerText();
  for (const word of ['api', 'Central', 'West', 'wireguard', 'vxlan', '443', '2053=8443', 'turbo']) assert.ok(summary.includes(word), word);
  assert.deepEqual(writes, []);
  await $('#create').click();
  await $('#form').waitFor({ state: 'hidden' });
  assert.deepEqual(writes.shift(), ['POST', '/api/pairs', { ...route, name: 'api', method: 'wireguard',
    backup_method: 'vxlan', profile: 'turbo', ports: ['443', '2053=8443'] }]);

  await $('[data-edit=p]').click();
  assert.ok(await $('#fEditNote').isVisible());
  assert.deepEqual(await chosen(), ['tcp']);
  assert.equal(await $('#fBackup').inputValue(), 'game-kcp');
  await $('#fName').fill(' web ');
  await $('#fPorts').fill('8443');
  page.once('dialog', d => d.dismiss());
  await $('#create').click();
  assert.deepEqual(writes, []);
  page.once('dialog', d => d.accept());
  await $('#create').click();
  await $('#form').waitFor({ state: 'hidden' });
  assert.deepEqual(writes.shift(), ['PUT', '/api/pairs/p', { ...pair, ports: ['8443'] }]);

  await tab('testing');
  assert.equal(await $('#tRows tr').count(), trial.results.length);
  assert.deepEqual(await page.evaluate(() => ['tr-123ab','tr-abcdef0','tr-123456'].map(name => isTrialPair({name}))), [true,true,false]);
  const base = { ...route, ports: ['40080'], mode: 'quick', concurrency: 0 };
  async function start(body, count) {
    await $('#tEstimate').filter({ hasText: `${count} methods` }).waitFor();
    assert.deepEqual(estimates.at(-1), ['POST', body]);
    const sent = page.waitForRequest('**/api/trial');
    await $('#tStart').click();
    await (await sent).response();
    assert.deepEqual(writes.shift(), ['POST', '/api/trial', body]);
  }
  await start({ ...base, preset: 'shortlist' }, 2);
  assert.match(await $('#tEstimate').innerText(), /21 s.*concurrency 1.*Older server <West>/s);
  await $('#tPreset').selectOption('kernel');
  await start({ ...base, preset: 'kernel' }, 3);
  await $('#tScope').selectOption('all');
  await start({ ...base, preset: 'all' }, 4);
  await $('#tScope').selectOption('custom');
  assert.ok(await $('#tStart').isDisabled());
  assert.equal(await $('#tChoices input').count(), 4);
  await $('#tSearch').fill('L3-direct');
  await $('#tSelect').click();
  await $('#tSearch').fill('wire');
  await $('#tClear').click();
  await $('#tSearch').fill('ipip');
  const ipip = $('#tChoices input[value=ipip]');
  await ipip.focus();
  await ipip.press('Space');
  await page.evaluate(() => load());
  assert.ok(await ipip.evaluate(el => el.checked && el === document.activeElement));
  assert.equal(await $('#tCount').innerText(), '2 selected');
  await $('#tSearch').fill('');
  await $('#tConcurrency').selectOption('3');
  await $('#tDeep').check();
  await start({ ...base, methods: ['gre','ipip'], mode: 'deep', concurrency: 3 }, 2);
  assert.match(await $('#tEstimate').innerText(), /2 min 3 s.*concurrency 3/);
  const held = new Promise(resolve => { holdEstimate = resolve; });
  await $('#tConcurrency').selectOption('2');
  const late = await Promise.race([held, page.waitForTimeout(3000)]);
  assert.ok(late);
  holdEstimate = null;
  refuse = true;
  await $('#tConcurrency').selectOption('4');
  await $('#tEstimate').filter({ hasText: 'unknown method "<gone>"; valid methods: gre' }).waitFor();
  await late.fulfill({ json: { count: 2, seconds: 21, concurrency: 2, notes: [] } });
  await page.evaluate(() => load());
  assert.ok(await $('#tStart').isDisabled());
  assert.match(await $('#tEstimate').innerText(), /unknown method/);
  refuse = false;
  // A server too old for tests: refused with the command, until it is updated.
  state.nodes = nodes.map(n => ({ ...n, cannot_test: n.id === '1' }));
  await page.evaluate(() => load());
  await $('#tEstimate').filter({ hasText: 'meshgate-hub server update -all' }).waitFor();
  assert.equal(await $('#tEstimate').innerText(), tooOld);
  assert.ok(await $('#tStart').isDisabled());
  state.nodes = nodes;
  await page.evaluate(() => load());
  await $('#tEstimate').filter({ hasText: '2 methods' }).waitFor();
  assert.ok(await $('#tStart').isEnabled());
  await $('#tConcurrency').selectOption('3');
  assert.match(await $('#tRows').innerText(), /1\.2 Gbps/);
  assert.doesNotMatch(await $('#tRows').innerText(), /peak|sustained|undefined/i);
  await page.setViewportSize({ width: 320, height: 800 });
  const saved = state.last_trials['0|1'] = { ...trial, selection: 'shortlist', total: 36,
    results: [trial.results[0]], recommend: { primary: 'wireguard' }, error: 'stopped: <b>cancelled</b>' };
  await page.evaluate(() => load());
  assert.match(await $('#resCard').innerText(), /1 of 36 methods completed/);
  assert.ok((await $('#resCard').innerText()).includes(saved.error));
  assert.ok(await $('#recCard').isVisible());
  await $('#filter').fill('missing');
  assert.ok((await $('#resCard').innerText()).includes(saved.error));
  assert.match(await $('#resCard').innerText(), /1 of 36 methods completed/);
  saved.total = 1;
  saved.error = 'cleanup failed: ' + 'x'.repeat(100);
  await page.evaluate(() => load());
  assert.ok((await $('#resCard').innerText()).includes(saved.error));
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await $('#filter').fill('');
  state.last_trials['0|1'] = trial;
  const active = [{ method: 'gre', phase: 'speed', up_mbps: 1850.5, down_mbps: 1302.6 },
    ...['ipip','tcp','wireguard'].map(method => ({ method, phase: 'waiting', up_mbps: 0, down_mbps: 0 }))];
  state.trial = { ...route, running: true, mode: 'quick', selection: 'custom', concurrency: 4, partial: true,
    estimate_seconds: 21, total: 4, current: 'gre', results: [], notes: [], active };
  for (const n of [4,3,2,1]) {
    state.trial.active = active.slice(0,n);
    await page.evaluate(() => load());
    assert.equal(await $('#tActive > div').count(), n);
    assert.match(await $('#tActive').innerText(), /gre.*speed.*1\.85 Gbps.*1\.3 Gbps/s);
    if (n > 1) assert.match(await $('#tActive').innerText(), /ipip.*waiting/s);
    assert.ok(await $('#tStart').isDisabled());
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  }
  delete state.trial.active;
  await page.evaluate(() => load());
  assert.match(await $('#tProg').innerText(), /gre/);
  Object.assign(state.trial, { mode: 'deep', total: 1, active: active.slice(0,1),
    results: [{ method: 'gre', ok: true, speed: { measured: true, up_mbps: 0, down_mbps: 0,
      up_streams: 4, error: 'download failed' } }] });
  await page.evaluate(() => load());
  assert.match(await $('#tRows').innerText(), /Sustained ↑ 0 Mbps · ↓ –.*Peak ↑ 0 Mbps · ↓ –/s);
  assert.match(await $('#tNow').innerText(), /confirming/i);
  assert.ok(!await $('#tBar').isVisible() || await $('#tBar').evaluate(el => el.style.width !== '100%'));
  state.trial = { ...trial, mode: 'deep', total: 1, partial: true, notes: ['Older server <West>'], finished: '2026-01-02T03:04:12Z',
    best: 'gre', recommend: { primary: 'gre' }, results: [{ method: 'gre', family: 'L3-Direct', ok: true,
      confirmed: true, unstable: true, rtt_ms: 2.1, jitter_ms: 0.3, loss_pct: 0, speed: { measured: true, complete: true, slow: false,
        up_mbps: 1810, down_mbps: 999, up_peak_mbps: 1960, down_peak_mbps: 1000, up_streams: 8, down_streams: 8,
        host_limited: true, host_limit_reason: 'Kharej: CPU saturated' } }] };
  await page.evaluate(() => load());
  assert.match(await $('#resHead').innerText(), /partial test/);
  assert.match(await $('#recCard').innerText(), /partial test/);
  for (const target of ['#tRows','#recCard']) {
    assert.match(await $(target).innerText(), /measured twice.*unstable.*>20%/is);
  }
  assert.match(await $('#resCard').innerText(), /Older server <West>/);
  assert.match(await $('#tRows').innerText(), /2\.1 ms.*0\.3 ms.*0%.*Sustained.*1\.81 Gbps.*999 Mbps.*Peak.*1\.96 Gbps.*1 Gbps.*limited by test host.*Kharej: CPU saturated/s);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  if (process.env.HUB_SHOTS) {
    await $('#tEstimate').filter({ hasText: '2 methods' }).waitFor();
    await page.evaluate(() => { window.scrollTo(0,0); document.getElementById('toasts').replaceChildren(); });
    for (const width of [320,1280]) {
      await page.setViewportSize({ width, height: 800 });
      await page.screenshot({ fullPage: true, path: `${process.env.HUB_SHOTS}/testing-${width}.png` });
    }
  }
  await page.setViewportSize({ width: 375, height: 812 });
  delete state.trial;
  await page.evaluate(() => load());
  await $('#filter').fill('vpn');
  assert.match(await $('#tRows').innerText(), /No matching/);
  await $('#filter').fill('wire');
  assert.equal(await $('#tRows [data-use]').count(), 1);
  await $('#recCard [data-use]').click();
  assert.deepEqual(await chosen(), ['wireguard']);
  assert.equal(await $('#fBackup').inputValue(), 'vxlan');
  assert.equal(await $('#fKharej').inputValue(), '1');
  await $('#cancel').click();
  assert.deepEqual(writes, []);
  await $('#newT').click();
  await $('#fName').fill('web2');
  await $('#fPorts').fill('443');
  await $('#fProfile').selectOption('eco');
  await $('#fMethod input[value=gre]').check();
  await $('#methodEncrypted').check();
  await $('#create').click();
  assert.deepEqual(writes, [], 'cannot deploy a hidden selection');
  assert.match(await $('#formErr').innerText(), /filter/i);
  await $('#resetMethods').click();
  await $('#fPorts').fill('8443=65536');
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /port/i);
  await $('#fPorts').fill('443');
  await $('#fKharej').selectOption('2');
  await $('#comparePair').click();
  assert.equal(await $('#tKharej').inputValue(), '2');
  assert.deepEqual(writes, []);
  state.last_trials['0|2'] = { ...trial, kharej: '2', recommend: { primary: 'wireguard', backup: 'tcp', backup_builtin: false } };
  await page.evaluate(() => load());
  await $('#tRows [data-use=wireguard]').click();
  assert.equal(await $('#fName').inputValue(), 'web2');
  assert.equal(await $('#fPorts').inputValue(), '443');
  assert.equal(await $('#fProfile').inputValue(), 'eco');
  await $('#applyRec').click();
  assert.equal(await $('#fBackup').inputValue(), '');
  state.last_trials['0|2'].recommend.backup_builtin = true;
  await page.evaluate(() => load());
  await $('#applyRec').click();
  assert.equal(await $('#fBackup').inputValue(), '', 'reject incompatible recommendation');
  state.last_trials['0|2'].running = true;
  await page.evaluate(() => load());
  assert.equal(await $('#applyRec').isVisible(), false);
  state.last_trials['0|2'].running = false;
  delete state.last_trials['0|2'].finished;
  await page.evaluate(() => load());
  assert.equal(await $('#applyRec').isVisible(), false, 'unfinished trial cannot be applied');
  state.last_trials['0|2'].finished = '0001-01-01T00:00:00Z';
  await page.evaluate(() => load());
  assert.equal(await $('#applyRec').isVisible(), false, 'zero finish time cannot be applied');
  state.nodes = nodes.slice(0, 2);
  await page.evaluate(() => load());
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /server/i);
  assert.deepEqual(writes, []);
  await $('#cancel').click();
  state.nodes = nodes;
  await page.evaluate(() => load());
  await $('#newT').click();
  await $('#fMethod input[value=frp]').check();
  await $('#fName').fill('bad!');
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /letters/);
  await $('#fName').fill('data');
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /port/i);
  await $('#fPorts').fill('80, 80=81');
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /twice/);
  await $('#fPorts').fill('80');
  await tab('overview');
  await $('#quick').click();
  assert.equal(await $('#fName').inputValue(), 'data', 'resume the active draft');
  assert.deepEqual(writes, []);
  await page.evaluate(() => { $('create').click(); $('create').click(); });
  await $('#form').waitFor({ state: 'hidden' });
  assert.equal(writes.length, 1, 'one submission even on double click');
  await $('#newT').click();
  await $('#fMethod input[value=gre]').check();
  await $('#fBackup').selectOption('vxlan');
  await $('#fName').fill('draft');
  await $('#methodSearch').fill('gr');
  state.methods = [...methods, { name: 'vti', family: 'L3-Direct', title: 'VTI', backups: ['gre'] }];
  state.last_trials['0|1'] = { ...trial, recommend: { primary: 'vti', backup: 'gre', backup_builtin: true } };
  await page.evaluate(() => load());
  assert.deepEqual(await chosen(), ['gre']);
  assert.equal(await $('#fBackup').inputValue(), 'vxlan');
  assert.equal(await $('#methodSearch').inputValue(), 'gr');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'methodSearch');
  await $('#applyRec').click();
  assert.deepEqual(await chosen(), ['vti'], 'newly recommended catalog method must be selectable');
  assert.equal(await $('#fBackup').inputValue(), 'gre');
  assert.equal(await $('#fName').inputValue(), 'draft');

  // Use native tab order: locator.press() would focus the match even if Tab skips it.
  await $('#fMethod input[value=gre]').check();
  await $('#fBackup').selectOption('vxlan');
  await $('#methodSearch').fill('wireguard');
  const focus = () => page.evaluate(() => document.activeElement.id || document.activeElement.value || document.activeElement.tagName);
  for (const target of ['methodEncrypted', 'resetMethods', 'wireguard', 'fPorts']) {
    await page.keyboard.press('Tab');
    assert.equal(await focus(), target, 'forward tab with a hidden selection');
  }
  await page.keyboard.press('Shift+Tab');
  assert.equal(await focus(), 'wireguard', 'reverse tab with a hidden selection');
  state.methods = methods;
  await page.evaluate(() => load());
  assert.equal(await focus(), 'wireguard', 'catalog changes preserve focus, not just selection');
  assert.deepEqual(await chosen(), ['gre']);
  assert.equal(await $('#fBackup').inputValue(), 'vxlan');
  await page.keyboard.press('Space');
  assert.deepEqual(await chosen(), ['wireguard']);
  assert.equal(await $('#fBackup').inputValue(), '');
  state.methods = methods.filter(m => m.name !== 'wireguard');
  await page.evaluate(() => load());
  assert.equal(await focus(), 'methodSearch', 'focused method removed');
  assert.deepEqual(await chosen(), []);

  // Servers with several IPs: each tunnel can choose its own.
  state.methods = methods.map(m => ({ ...m, pins_ips: !['wireguard', 'frp'].includes(m.name) }));
  state.nodes = [{ ...nodes[0], ips: [{ ip: '192.0.2.1' }, { ip: '192.0.2.2', label: '<b>two</b>' }] },
    { ...nodes[1], ips: [{ ip: '198.51.100.1' }] }, nodes[2]];
  state.pairs = [{ ...pairs[0], iran_ip: '192.0.2.2', ports: ['443'], port_ip: '192.0.2.1' }, pairs[1]];
  await page.evaluate(() => { closeForm(); return load(); });
  assert.match(await $('#pairs').innerText(), /192\.0\.2\.2 → main IP/);
  assert.match(await $('#pairs').innerText(), /ports 443 on 192\.0\.2\.1/);
  const groupsBefore = state.groups;
  state.groups = [{ id: 'g', name: 'g', iran: pairs[0].iran, port: 9100, state: 'healthy', policy: 'failover', members: [{ pair: pairs[0].id, target: 443, weight: 1 }] }];
  await page.evaluate(() => load());
  assert.doesNotMatch(await $('#pairs').innerText(), /443 on 192/, 'the port of a group is not on that IP only');
  state.groups = groupsBefore;
  await page.evaluate(() => load());
  await $('#newT').click();
  assert.ok(await $('#fIranIP').isVisible(), 'two IPs: a choice');
  assert.ok(await $('#fKharejIP').isHidden(), 'one IP: nothing to choose');
  assert.deepEqual(await $('#fIranIP option').allInnerTexts(), ['Automatic', '192.0.2.1', '192.0.2.2 (<b>two</b>)']);
  await $('#fName').fill('second');
  await $('#fIranIP').selectOption('192.0.2.2');
  assert.match(await $('#methodReview').innerText(), /192\.0\.2\.2/);
  await $('#fPortIP').selectOption('192.0.2.1');
  await $('#fPorts').fill('');
  assert.doesNotMatch(await $('#methodReview').innerText(), /users connect/, 'no ports, no IP for them');
  await $('#fPorts').fill('443');
  assert.match(await $('#methodReview').innerText(), /users connect to 192\.0\.2\.1/);
  await $('#fMethod input[value=wireguard]').check();
  await $('#create').click();
  assert.match(await $('#formErr').innerText(), /wireguard cannot be kept to chosen IPs/);
  await $('#fMethod input[value=tcp]').check();
  await page.evaluate(() => load());
  assert.equal(await $('#fIranIP').inputValue(), '192.0.2.2', 'a refresh keeps the choice');
  const before = requests.length;
  await $('#create').click();
  await $('#form').waitFor({ state: 'hidden' });
  const sent = JSON.parse(requests.slice(before).find(([m, u]) => m === 'POST' && u.endsWith('/api/pairs'))[2]);
  assert.deepEqual([sent.iran_ip, sent.kharej_ip, sent.port_ip], ['192.0.2.2', undefined, '192.0.2.1']);
  await page.evaluate(() => openForm(S.pairs[0]));
  assert.equal(await $('#fIranIP').inputValue(), '192.0.2.2', 'an edit starts from the current IP');
  assert.equal(await $('#fPortIP').inputValue(), '192.0.2.1', 'and from the current IP for users');
  // The server no longer lists the IP: only the owner may drop it.
  state.nodes[0] = { ...state.nodes[0], ips: [{ ip: '192.0.2.1' }] };
  await page.evaluate(() => load());
  await page.evaluate(() => openForm(S.pairs[0]));
  await $('#fPorts').fill('443, 8443');
  await page.evaluate(() => load());
  assert.equal(await page.evaluate(() => formSpec().iran_ip), '192.0.2.2', 'a missing IP is not silently dropped');
  assert.match(await $('#fIranIP').innerText(), /no longer on this server/);
  state.nodes[0] = { ...state.nodes[0], ips: [{ ip: '192.0.2.1' }, { ip: '192.0.2.2' }] };
  await page.evaluate(() => load());
  await $('#fIran').selectOption('2');
  assert.equal(await $('#fIranIP').inputValue(), '', 'another server: the old IP is dropped');
  assert.equal(await page.evaluate(() => formSpec().port_ip), undefined, 'and so is the one for users');
  await page.evaluate(() => { closeForm(); setTab('testing'); });
  await $('#tIran').selectOption('0');
  await $('#tIranIP').selectOption('192.0.2.2');
  await page.waitForFunction(() => approvedBody?.iran_ip === '192.0.2.2');
  assert.equal(estimates.at(-1)[1].iran_ip, '192.0.2.2');

  // After a move the old hub only points the way.
  moved = { error: 'this hub moved to https://javascript:alert(1)', moved_to: 'javascript:alert(1)' };
  await page.evaluate(() => load().catch(() => {}));
  assert.ok(await $('#movedGate').isHidden(), 'never link to anything but an https address');
  moved = { error: 'this hub moved to https://203.0.113.7:8443: use the dashboard there', moved_to: 'https://203.0.113.7:8443' };
  await page.evaluate(() => load().catch(() => {}));
  await $('#movedGate').waitFor();
  assert.ok(await $('#app').isHidden());
  assert.equal(await $('#movedLink').getAttribute('href'), 'https://203.0.113.7:8443/');
  assert.match(await $('#movedGate').innerText(), /disable --now meshgate-hub/);
  // Browsers log the hub's expected 409 and 410 answers as failed loads.
  errors.splice(0, errors.length, ...errors.filter(e => !/status of 4(09|10)/.test(e)));
  assert.deepEqual(errors, []);
}

for (const name of process.argv.length > 2 ? process.argv.slice(2) : ['chromium']) {
  const browser = await pw[name].launch({ executablePath: name === 'chromium' ? process.env.CHROMIUM_PATH : undefined });
  try {
    await check(browser);
    console.log(name, browser.version(), 'Hub OK');
  } finally { await browser.close(); }
}
