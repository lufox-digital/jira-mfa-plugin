// Measures whether somebody who has only the password gets Jira content while
// the app is updated, and whether verified sessions survive it. Three kinds of
// password-only requests run in parallel: a session from before the update, new
// logins during it, and HTTP Basic. Meant for a throwaway instance in Docker: it
// installs, removes, disables and enables the app and restarts Jira.
// Usage: node update-gap.mjs <jar> <jar of a higher version>
// Env: JIRA_BASE_URL, JIRA_ADMIN_PAT (personal access token of an administrator),
//      JIRA_CONTAINER (name of the Docker container), GAP_STARTS (default 5), IT_OUT.
// Each start is followed by five updates and one disable/enable. The disabled
// phase is the positive control: there password-only requests must be seen to get
// content, otherwise the measurement could not detect a gap.
// Jira discards an upload of a lower version without an error, so a round counts
// only when Jira logged the update. To get back to the lower version, the app is
// removed and installed again between two rounds.
// Writes every answer, UPM step, log line of the plugin system and round to
// $IT_OUT/update-gap-<run>.jsonl, and Jira's log of each start next to it.
// Exits 1 when an update let a password-only request through, a verified session
// was refused, an update did not happen, or the positive control failed.
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { authenticator } from 'otplib';
import { launch, assert, basicAuth, cookieHeader, BASE, OUT } from './lib.mjs';

const KEY = 'de.netresearch.jira.jira-mfa-plugin';
const PAT = process.env.JIRA_ADMIN_PAT;
const CONTAINER = process.env.JIRA_CONTAINER;
const STARTS = Number(process.env.GAP_STARTS || 5);
const jars = process.argv.slice(2, 4);
if (!PAT || !CONTAINER || jars.length !== 2) throw new Error('JIRA_ADMIN_PAT, JIRA_CONTAINER and two jars are required');
const URLS = ['/secure/Dashboard.jspa', '/rest/api/2/myself'];
const WORKERS = 4; // parallel password-only request loops per URL
const PAUSE = 10; // ms between two requests of one loop
const JIRA_LOG = '/var/atlassian/application-data/jira/log/atlassian-jira.log';
const SETTLE = 8000; // ms of measurement after UPM reports the end of a step

const RUN = Date.now().toString(36);
const USER = { name: 'gap' + RUN, pass: 'Gap-Pass-' + RUN };
fs.mkdirSync(OUT, { recursive: true });
const LOG = path.join(OUT, 'update-gap-' + RUN + '.jsonl');
const log = (o) => fs.appendFileSync(LOG, JSON.stringify(o) + '\n');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const iso = (ms) => new Date(ms).toISOString();
const admin = (p, init = {}) => fetch(BASE + p, { ...init, headers: { Authorization: 'Bearer ' + PAT, ...init.headers } });

async function waitFor(cond, what) {
  for (let i = 0; i < 900; i++) {
    if (await cond().catch(() => false)) return;
    await sleep(200);
  }
  throw new Error('timeout: ' + what);
}
// /status says RUNNING while Jira still answers everything else with 503.
const waitForJira = () => waitFor(async () => (await fetch(BASE + '/rest/api/2/serverInfo')).status === 200, 'Jira running');

// ---- UPM ----------------------------------------------------------------------
async function installed() {
  const r = await admin('/rest/plugins/1.0/?os_authType=any', { headers: { Accept: 'application/vnd.atl.plugins.installed+json' } });
  const p = r.ok ? (await r.json()).plugins.find((x) => x.key === KEY) : null;
  return { token: r.headers.get('upm-token'), enabled: !!p && p.enabled, version: p ? p.version : null };
}
async function upload(jar, step) {
  const { token } = await installed();
  const form = new FormData();
  form.append('plugin', new Blob([fs.readFileSync(jar)], { type: 'application/java-archive' }), path.basename(jar));
  step('upload sent');
  const r = await admin('/rest/plugins/1.0/?token=' + encodeURIComponent(token), { method: 'POST', body: form, headers: { Accept: 'application/json' } });
  const text = await r.text();
  step('upload answered HTTP ' + r.status);
  if (r.status !== 202) throw new Error('UPM refused ' + jar);
  // Wait for the task, not for the plugin list: for an update to the same version
  // the list shows the old plugin, enabled in the wanted version, from the start.
  const task = new URL(JSON.parse(text.slice(text.indexOf('{'), text.lastIndexOf('}') + 1)).links.self, BASE).pathname;
  await waitFor(async () => {
    const t = await admin(task, { redirect: 'manual' });
    return t.status >= 300 || (await t.json()).status?.done !== false;
  }, 'UPM task');
  step('UPM task done');
  await waitFor(async () => (await installed()).enabled, 'app enabled');
  step('app enabled');
}
async function remove() {
  const { token } = await installed();
  await admin('/rest/plugins/1.0/' + KEY + '-key?token=' + encodeURIComponent(token), { method: 'DELETE' });
  await waitFor(async () => (await installed()).version === null, 'app removed');
}
async function setEnabled(enabled, step) {
  const { token } = await installed();
  const type = 'application/vnd.atl.plugins.plugin+json';
  step(enabled ? 'enable sent' : 'disable sent');
  const r = await admin('/rest/plugins/1.0/' + KEY + '-key?token=' + encodeURIComponent(token), {
    method: 'PUT', headers: { 'Content-Type': type, Accept: type }, body: JSON.stringify({ key: KEY, enabled }),
  });
  step('answered HTTP ' + r.status);
  await waitFor(async () => (await installed()).enabled === enabled, 'app enabled: ' + enabled);
  step(enabled ? 'app enabled' : 'app disabled');
}

// ---- sessions -------------------------------------------------------------------
let lastStep = 0;
async function freshCode(secret) {
  for (;;) {
    const s = Math.floor(Date.now() / 30000);
    if (s > lastStep && authenticator.timeRemaining() >= 3) {
      lastStep = s;
      return authenticator.generate(secret);
    }
    await sleep(500);
  }
}
async function login(page) {
  await page.goto(BASE + '/login.jsp');
  await page.fill('#login-form-username', USER.name);
  await page.fill('#login-form-password', USER.pass);
  await Promise.all([page.waitForNavigation(), page.click('#login-form-submit')]);
}
let secret = null;
async function sessions() {
  const browser = await launch();
  try {
    const verified = await browser.newContext();
    let page = await verified.newPage();
    await login(page);
    if (secret === null) {
      await page.goto(BASE + '/plugins/servlet/mfa/setup');
      await page.click('#totp-section > summary');
      secret = (await page.locator('#totp-secret').innerText()).trim();
      await page.fill('#totp-code', await freshCode(secret));
      await Promise.all([page.waitForNavigation(), page.click('#totp-confirm')]);
      assert(await page.locator('#recovery-codes code').count() === 10, 'the test user has a second factor');
    } else {
      await page.fill('#code', await freshCode(secret));
      await Promise.all([page.waitForNavigation(), page.click('#verify-submit')]);
    }
    const unverified = await browser.newContext();
    page = await unverified.newPage();
    await login(page);
    assert(page.url().includes('/mfa/verify'), 'the password-only session stops at the second step');
    return { verified: await cookieHeader(verified), unverified: await cookieHeader(unverified) };
  } finally {
    await browser.close();
  }
}

// ---- requests ---------------------------------------------------------------------
const agent = new http.Agent({ keepAlive: true });
function get(url, headers) {
  const base = new URL(BASE);
  return new Promise((resolve) => {
    const failed = (e) => resolve({ status: 0, body: String(e) });
    http.get({
      host: base.hostname, port: base.port || 80, path: url, agent,
      headers: { ...headers, Accept: url.startsWith('/rest/') ? 'application/json' : 'text/html' },
    }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location, body }));
      res.on('error', failed);
    }).on('error', failed);
  });
}
// content: Jira served the user's content. anonymous: 200, but not as this user.
function verdict(url, a) {
  if (a.status === 200) {
    const marker = url.startsWith('/rest/') ? '"name":"' + USER.name + '"' : 'name="ajs-remote-user" content="' + USER.name + '"';
    return a.body.includes(marker) ? 'content' : 'anonymous';
  }
  if (a.status === 302 && (a.location || '').includes('/plugins/servlet/mfa/')) return 'challenged';
  if (a.status === 401 && a.body.includes('Two-step verification required')) return 'challenged';
  return 'HTTP ' + a.status;
}
// A login with the password alone, then a request with the new session.
async function loginAndGet(url) {
  const r = await fetch(BASE + '/login.jsp', {
    method: 'POST', redirect: 'manual', body: new URLSearchParams({ os_username: USER.name, os_password: USER.pass }),
  }).catch(() => null);
  if (!r) return { status: 0, body: '' };
  await r.arrayBuffer();
  return get(url, { Cookie: r.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ') });
}
function startPolling(cookies) {
  const answers = [];
  let on = true;
  const loop = async (who, url, request) => {
    while (on) {
      const sent = Date.now();
      const a = await request(url);
      answers.push({ who, url, sent, done: Date.now(), status: a.status, location: a.location, verdict: verdict(url, a) });
      await sleep(PAUSE);
    }
  };
  const session = (who) => (url) => get(url, { Cookie: cookies[who] });
  const loops = URLS.flatMap((u) => [...Array(WORKERS).fill(u).map((x) => loop('unverified', x, session('unverified'))), loop('verified', u, session('verified'))]);
  loops.push(loop('login', URLS[1], loginAndGet), loop('basic', URLS[1], (url) => get(url, { Authorization: basicAuth(USER.name, USER.pass) })));
  return { answers, stop: async () => { on = false; await Promise.all(loops); } };
}

// What Jira's plugin system logged about the app since a point in time.
function pluginLog(since) {
  return execFileSync('docker', ['exec', CONTAINER, 'cat', JIRA_LOG], { encoding: 'utf8', maxBuffer: 1 << 28 }).split('\n')
    .filter((l) => l.includes(KEY) && /Updating plugin|Disabling |Removed plugin|onPlugin(Module)?EnabledEvent/.test(l))
    .map((l) => ({ at: new Date(l.slice(0, 28).replace(' ', 'T').replace(',', '.')), line: l.slice(l.indexOf('[c.a.')) }))
    .filter((l) => l.at >= since);
}

const rounds = [];
async function round(type, name, cookies, act) {
  const id = rounds.length + 1;
  const begin = new Date();
  const poll = startPolling(cookies);
  const steps = [];
  await sleep(1000);
  await act((step) => steps.push({ at: iso(Date.now()), step }));
  await sleep(SETTLE);
  await poll.stop();
  const count = (who) => poll.answers.filter((a) => a.who === who)
    .reduce((m, a) => ({ ...m, [a.verdict]: (m[a.verdict] || 0) + 1 }), {});
  const open = poll.answers.filter((a) => a.who !== 'verified' && a.verdict === 'content');
  const openTo = (who) => open.filter((a) => a.who === who).length;
  const first = Math.min(...open.map((a) => a.sent));
  const logged = pluginLog(begin);
  const r = {
    round: id, type, name, open: open.length, unverified: count('unverified'), login: count('login'), basic: count('basic'), verified: count('verified'),
    updated: logged.some((l) => l.line.includes('Updating plugin')),
    firstOpen: open.length ? iso(first) : null, openMillis: open.length ? Math.max(...open.map((a) => a.sent)) - first : 0, // between requests, however long Jira took to answer
  };
  for (const a of poll.answers) log({ kind: 'answer', round: id, ...a, sent: iso(a.sent), done: iso(a.done) });
  for (const s of steps) log({ kind: 'step', round: id, ...s });
  for (const l of logged) log({ kind: 'log', round: id, at: l.at.toISOString(), line: l.line });
  log({ kind: 'round', ...r });
  rounds.push(r);
  console.log(id + '. ' + name + ': ' + (open.length ? 'OPEN for ' + r.openMillis + ' ms' : 'closed') + '; content for the password session '
    + URLS.map((u) => open.filter((a) => a.who === 'unverified' && a.url === u).length + ' x ' + u).join(' + ')
    + ', for new logins ' + openTo('login') + ', for Basic ' + openTo('basic')
    + '; unverified ' + JSON.stringify(r.unverified) + ', login ' + JSON.stringify(r.login) + ', basic ' + JSON.stringify(r.basic)
    + ', verified ' + JSON.stringify(r.verified) + (type === 'update' && !r.updated ? '; NOT UPDATED' : ''));
}

let current = null;
async function install(n) {
  if (current !== null && n < current) await remove();
  await upload(jars[n], () => {});
  current = n;
}
await waitForJira();
await remove();
await install(0);
const made = await admin('/rest/api/2/user', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ name: USER.name, password: USER.pass, emailAddress: USER.name + '@example.com', displayName: USER.name }),
});
assert(made.status === 201, 'test user created');
for (let s = 1; s <= STARTS; s++) {
  // the first update after a start is an upgrade in every other start, so start from the lower version
  if (current !== 0) await install(0);
  execFileSync('docker', ['restart', CONTAINER], { stdio: 'ignore' });
  await waitForJira();
  const cookies = await sessions();
  for (let i = 1; i <= 5; i++) {
    // same and higher version take turns, also as the first update after a start
    const same = (s + i) % 2 === 0;
    if (!same) {
      if (current !== 0) await install(0);
      current = 1;
    }
    await round('update', 'start ' + s + ', update ' + i + ' to ' + (same ? 'the same' : 'a higher') + ' version', cookies, (step) => upload(jars[current], step));
  }
  await round('disable', 'start ' + s + ', disable (control)', cookies, (step) => setEnabled(false, step));
  await round('enable', 'start ' + s + ', enable', cookies, (step) => setEnabled(true, step));
  execFileSync('docker', ['cp', CONTAINER + ':' + JIRA_LOG, LOG.replace('.jsonl', '-start' + s + '.log')], { stdio: 'ignore' });
}

// the timebomb licence has ten seats
await admin('/rest/api/2/user?username=' + USER.name, { method: 'DELETE' });
console.log('answers: ' + LOG);
const updates = rounds.filter((r) => r.type === 'update');
const leaking = updates.filter((r) => r.open > 0);
const refused = updates.filter((r) => Object.keys(r.verified).some((v) => v !== 'content'));
const skipped = updates.filter((r) => !r.updated);
const blind = rounds.filter((r) => r.type === 'disable' && r.open === 0);
console.log(leaking.length + ' of ' + updates.length + ' updates let a request with only the password through');
console.log(refused.length + ' of ' + updates.length + ' updates refused the verified session an answer');
if (skipped.length) console.log('no update happened in rounds ' + skipped.map((r) => r.round).join(', '));
if (blind.length) console.log('the control failed: content in the disabled phase was not seen');
const ok = !leaking.length && !refused.length && !skipped.length && !blind.length;
console.log(ok ? 'UPDATE GAP TEST PASSED' : 'UPDATE GAP TEST FAILED');
process.exit(ok ? 0 : 1);
