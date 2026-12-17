// Black-box checks of sign-in and database writes. Only HTTP: the test itself plays the
// WhatsApp reader by calling POST /robo/login. Run through scripts/test_blind.sh.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import http from 'node:http';

const { BASE, OWNER_PHONE: OWNER, ROBOT_LOGIN_KEY: ROBOT_KEY } = process.env;
// Made-up numbers. Each one stays well under the per-sender hourly limit.
const SILENT = '5561900000002';
const STRANGER = '5561900000003';
const IMPOSTOR = '5561900000004';
const NEWCOMER = '5561900000005';

const PORTAL = { Origin: BASE, 'X-Portal': '1' };

// Stand-in for Cloudflare's siteverify: a token "ok.<hostname>.<action>.<nonce>" passes once.
const spent = new Set();
const verifier = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => { raw += d; });
  req.on('end', () => {
    const f = new URLSearchParams(raw);
    const token = f.get('response') ?? '';
    const [kind, ...rest] = token.split('.');
    const [action, nonce] = rest.splice(-2);
    const good = f.get('secret') === 'test_secret' && kind === 'ok' && !!nonce && !spent.has(token);
    spent.add(token);
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(good ? { success: true, hostname: rest.join('.'), action } : { success: false }));
  });
});
await new Promise((r) => verifier.listen(Number(process.env.VERIFY_PORT), '127.0.0.1', r));
verifier.unref();
const CHALLENGED = { '/api/login/start': 'login', '/api/pair/start': 'pair' };
const turnstile = (action) => `ok.${new URL(BASE).hostname}.${action}.${randomUUID()}`;

async function call(method, path, { body, cookie, headers = method === 'GET' ? {} : PORTAL } = {}) {
  if (CHALLENGED[path] && body && !('turnstile' in body)) body = { ...body, turnstile: turnstile(CHALLENGED[path]) };
  const res = await fetch(BASE + path, {
    method,
    redirect: 'manual',
    signal: AbortSignal.timeout(15000),
    headers: {
      ...headers,
      ...(cookie ? { Cookie: cookie } : {}),
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, json, text, cookies: res.headers.getSetCookie() };
}

const sessionCookie = (res) => res.cookies.find((c) => /^__Host-a5s=[^;]+/.test(c));

async function start(phone) {
  const res = await call('POST', '/api/login/start', { body: { phone } });
  assert.equal(res.status, 201, `login/start answered ${res.status}: ${res.text}`);
  return res.json;
}

function robot(code, phone, key = ROBOT_KEY) {
  return call('POST', '/robo/login', {
    headers: key === null ? {} : { 'X-A5-Robot-Key': key },
    body: { code, phone, msg_id: `msg-${randomBytes(8).toString('hex')}`, self_chat: false },
  });
}

async function expectStatus(login, expected) {
  const res = await call('POST', '/api/login/status', { body: { secret: login.secret } });
  assert.equal(res.status, 200, `login/status answered ${res.status}: ${res.text}`);
  assert.equal(res.json?.status, expected);
  if (expected !== 'ok') assert.equal(sessionCookie(res), undefined, `a cookie came with "${expected}"`);
  return res;
}

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`ok ${name}`);
  } catch (error) {
    failures += 1;
    console.log(`FAIL ${name}: ${String(error.message).replace(/\s+/g, ' ').slice(0, 600)}`);
  }
}

let cookie; // the owner's session, "name=value"
let ownerLogin;
const needCookie = () => assert.ok(cookie, 'no owner session (sign-in failed earlier)');

async function me() {
  needCookie();
  return call('GET', '/api/me', { cookie });
}

async function adminList(path) {
  needCookie();
  const res = await call('GET', path, { cookie });
  assert.equal(res.status, 200, `${path} answered ${res.status}: ${res.text}`);
  return res;
}

// Number of pending requests, whether the list is the body itself or one of its fields.
async function pendingCount() {
  const { json, text } = await adminList('/api/admin/requests');
  const list = Array.isArray(json) ? json : json?.requests;
  assert.ok(Array.isArray(list), `no request list in: ${text}`);
  return list.length;
}

await check('4 without the robot the sign-in stays waiting and gets no cookie', async () => {
  const login = await start(SILENT);
  assert.match(login.code, /^A5-[A-Z0-9]{4}$/);
  assert.equal(login.message, `Entrar no Portal A5: ${login.code}`);
  assert.equal(typeof login.secret, 'string');
  assert.ok(login.wa_link, 'no wa_link');
  assert.ok(login.expires_at, 'no expires_at');
  await expectStatus(login, 'waiting');
  await expectStatus(login, 'waiting');
});

await check('5 a wrong or missing robot key gets 401 and changes nothing', async () => {
  ownerLogin = await start(OWNER);
  for (const key of [`pa5_robo_${'0'.repeat(64)}`, '', null]) {
    const res = await robot(ownerLogin.code, OWNER, key);
    assert.equal(res.status, 401, `key ${JSON.stringify(key)} answered ${res.status}: ${res.text}`);
    await expectStatus(ownerLogin, 'waiting');
  }
});

await check('1 the owner signs in and is a weak admin', async () => {
  ownerLogin ??= await start(OWNER);
  const res = await robot(ownerLogin.code, OWNER);
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json?.ok, true, res.text);
  assert.ok(res.json.device, 'no device');
  assert.ok(res.json.requested_at, 'no requested_at');
  const done = await expectStatus(ownerLogin, 'ok');
  const set = sessionCookie(done);
  assert.ok(set, 'no __Host-a5s cookie');
  for (const attr of [/;\s*HttpOnly/i, /;\s*Secure/i, /;\s*SameSite=Lax/i, /;\s*Path=\/(;|$)/i]) {
    assert.match(set, attr);
  }
  assert.doesNotMatch(set, /;\s*Domain=/i);
  cookie = set.split(';')[0];
  const who = await me();
  assert.equal(who.status, 200, who.text);
  assert.equal(who.json.admin, true);
  assert.equal(who.json.strong, false);
  assert.ok(who.json.person?.id, who.text);
  assert.ok(who.json.session_id, who.text);
  const anonymous = await call('GET', '/api/me');
  assert.equal(anonymous.status, 401);
});

await check('2 the code works only once', async () => {
  needCookie();
  await expectStatus(ownerLogin, 'used');
  await expectStatus(ownerLogin, 'used');
});

await check('3a the session is stored and listed as the current device', async () => {
  needCookie();
  const res = await call('GET', '/api/me/devices', { cookie });
  assert.equal(res.status, 200, res.text);
  const list = Array.isArray(res.json) ? res.json : res.json?.devices;
  assert.ok(Array.isArray(list), `no device list in: ${res.text}`);
  const current = list.filter((d) => d.current === true);
  assert.equal(current.length, 1, res.text);
  assert.equal(list.length, 1, `expected only this session: ${res.text}`);
});

await check('6 an unknown number waits for the owner, who sees the request', async () => {
  const before = await pendingCount();
  const login = await start(STRANGER);
  const res = await robot(login.code, STRANGER);
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json?.ok, false, res.text);
  assert.equal(res.json.reason, 'awaiting_owner');
  await expectStatus(login, 'pending');
  assert.equal(await pendingCount(), before + 1);
  const anonymous = await call('GET', '/api/admin/requests');
  assert.ok([401, 403].includes(anonymous.status), `no session answered ${anonymous.status}`);
});

for (const [label, typed, sender] of [
  ['typed the owner number, sent from another', OWNER, IMPOSTOR],
  ['typed one number, sent from another', NEWCOMER, IMPOSTOR],
]) {
  await check(`7 nobody signs in: ${label}`, async () => {
    const before = await pendingCount();
    const login = await start(typed);
    const res = await robot(login.code, sender);
    assert.equal(res.status, 200, res.text);
    assert.equal(res.json?.ok, false, res.text);
    assert.equal(res.json.reason, 'awaiting_owner');
    await expectStatus(login, 'pending');
    assert.equal(await pendingCount(), before + 1);
  });
}

await check('9 a weak owner session cannot write people and sees masked phones', async () => {
  const before = await adminList('/api/admin/people');
  assert.ok(!before.text.includes(OWNER), 'the owner phone is not masked');
  const res = await call('POST', '/api/admin/people', {
    cookie,
    body: { name: 'Invented Person', phone: NEWCOMER, groups: ['residents'] },
  });
  assert.equal(res.status, 403, `answered ${res.status}: ${res.text}`);
  const after = await adminList('/api/admin/people');
  assert.ok(!after.text.includes('Invented Person'), 'the person was created');
  assert.deepEqual(after.json, before.json);
});

const badHeaders = {
  'no Origin': { 'X-Portal': '1' },
  'foreign Origin': { Origin: 'https://evil.example', 'X-Portal': '1' },
  'no X-Portal': { Origin: BASE },
};

await check('8 writes without the right Origin and X-Portal get 403 and write nothing', async () => {
  const who = await me();
  assert.equal(who.status, 200, who.text);
  const pending = await pendingCount();
  for (const [label, headers] of Object.entries(badHeaders)) {
    for (const [method, path, body] of [
      ['POST', '/api/login/start', { phone: SILENT }],
      ['POST', '/api/logout', {}],
      ['DELETE', `/api/me/devices/${who.json.session_id}`, undefined],
    ]) {
      const res = await call(method, path, { cookie, headers, body });
      assert.equal(res.status, 403, `${label}: ${method} ${path} answered ${res.status}: ${res.text}`);
      assert.equal(res.cookies.length, 0, `${label}: ${method} ${path} set a cookie`);
    }
    // A refused status call must not use up a code either.
    const login = await start(SILENT).catch(() => null);
    if (login) {
      const res = await call('POST', '/api/login/status', { headers, body: { secret: login.secret } });
      assert.equal(res.status, 403, `${label}: login/status answered ${res.status}`);
    }
  }
  assert.equal((await me()).status, 200, 'a refused write ended the session');
  assert.equal(await pendingCount(), pending);
});

await check('3b logout deletes the session: the same cookie gets 401', async () => {
  needCookie();
  const res = await call('POST', '/api/logout', { cookie, body: {} });
  assert.ok(res.status >= 200 && res.status < 300, `logout answered ${res.status}: ${res.text}`);
  const after = await me();
  assert.equal(after.status, 401, `answered ${after.status}: ${after.text}`);
});

console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
process.exit(failures ? 1 : 0);
