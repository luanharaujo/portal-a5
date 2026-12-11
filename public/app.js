// Portal A5 page. No framework, no innerHTML: every value from the server goes in as text.
// Look: /visual.css ("the house"): a cover with the house drawing for sign-in, pairing and
// Face ID, and the account as an index with one part per page (side by side on wide screens).
'use strict'

const $toast = document.getElementById('toast')
const ACCOUNT = '/conta/'
const onAccount = () => location.pathname === ACCOUNT
const MODE = (window.matchMedia('(display-mode: standalone)').matches || navigator.standalone) ? 'app' : 'browser'
const WIDE = window.matchMedia('(orientation: landscape) and (min-width: 900px)')
let ME = null
// "see as" is a rehearsal: signing out of it only draws the signed-out pages here, with made-up
// data and no call to the sign-in, pairing or passkey routes. The owner's session stays as it is.
const OUT_KEY = 'a5.rehearsalOut'
const store = {
  get: () => { try { return sessionStorage.getItem(OUT_KEY) === '1' } catch { return false } },
  set: (on) => { try { if (on) sessionStorage.setItem(OUT_KEY, '1'); else sessionStorage.removeItem(OUT_KEY) } catch { /* private mode: the rehearsal just ends */ } },
}
let REHEARSAL = false
// per device: a passkey of this person was created or used here; the welcome was shown here
const flag = (key) => ({
  get: () => { try { return localStorage.getItem(key) === '1' } catch { return false } },
  set: () => { try { localStorage.setItem(key, '1') } catch { /* private mode: asked again next time */ } },
})
const PASSKEY_HERE = flag('a5.passkeyHere')
const WELCOMED = flag('a5.welcomed')

// ------------------------------------------------------------------ helpers
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v)
    else if (k === 'class') e.className = v
    else e.setAttribute(k, v === true ? '' : String(v))
  }
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)))
  return e
}

// Line icons (24 x 24, stroke only). Each one is a list of [tag, attributes].
const ICONS = {
  chat: [['path', { d: 'M20.5 11.6a8.4 8.4 0 0 1-12.3 7.5L3.5 20.5l1.4-4.5A8.4 8.4 0 1 1 20.5 11.6z' }], ['path', { d: 'M8.5 11.5h.01M12 11.5h.01M15.5 11.5h.01', 'stroke-width': '2.6' }]],
  screen: [['rect', { x: '2.5', y: '4.5', width: '19', height: '13', rx: '2' }], ['path', { d: 'M8 21h8M12 17.5V21' }]],
  phone: [['rect', { x: '7', y: '2.5', width: '10', height: '19', rx: '2.5' }], ['path', { d: 'M11 18.5h2' }]],
  chev: [['path', { d: 'm9 6 6 6-6 6' }]],
  back: [['path', { d: 'm15 6-6 6 6 6' }]],
  faceid: [['path', { d: 'M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2' }], ['path', { d: 'M9 9.5v1M15 9.5v1M12 9.5v3.5h-1M9.5 15.5c1.5 1.2 3.5 1.2 5 0' }]],
  hourglass: [['path', { d: 'M6.5 3h11M6.5 21h11M7.5 3v3.5a4.5 4.5 0 0 0 9 0V3M7.5 21v-3.5a4.5 4.5 0 0 1 9 0V21' }]],
  inbox: [['path', { d: 'M3 13h5l1.5 2.5h5L16 13h5' }], ['path', { d: 'M5.5 5h13l2.5 8v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5z' }]],
  people: [['circle', { cx: '9', cy: '8', r: '3.5' }], ['path', { d: 'M2.5 20c.8-3.4 3.4-5.5 6.5-5.5s5.7 2.1 6.5 5.5' }], ['path', { d: 'M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.8c1.8.7 3 2.5 3.5 5.2' }]],
  layers: [['path', { d: 'm12 3 9 5-9 5-9-5z' }], ['path', { d: 'm3 13 9 5 9-5' }]],
  key: [['circle', { cx: '7.5', cy: '15.5', r: '4' }], ['path', { d: 'm10.5 12.5 9-9M17 6l3 3M14.5 8.5l2 2' }]],
  devices: [['rect', { x: '2.5', y: '5', width: '13', height: '10', rx: '1.5' }], ['path', { d: 'M1 18h16' }], ['rect', { x: '17.5', y: '9', width: '5', height: '10', rx: '1.2' }]],
  list: [['path', { d: 'M8 6h13M8 12h13M8 18h13' }], ['path', { d: 'M3.5 6h.01M3.5 12h.01M3.5 18h.01', 'stroke-width': '3' }]],
  logout: [['path', { d: 'M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3' }], ['path', { d: 'M10 17l-5-5 5-5M5 12h11' }]],
  check: [['path', { d: 'm5 12.5 4.5 4.5L19 7.5' }]],
  eye: [['path', { d: 'M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z' }], ['circle', { cx: '12', cy: '12', r: '3' }]],
  wifi: [['path', { d: 'M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0' }], ['circle', { cx: '12', cy: '19.5', r: '.8' }]],
  alert: [['path', { d: 'M12 3.5 2.5 20h19z' }], ['path', { d: 'M12 10v4.5M12 17.2h.01' }]],
  bolt: [['path', { d: 'M13 2.5 4.5 13.5H12l-1 8 8.5-11H12z' }]],
  power: [['path', { d: 'M12 3v8' }], ['path', { d: 'M6.6 6.6a7.5 7.5 0 1 0 10.8 0' }]],
  robot: [['rect', { x: '4', y: '7', width: '16', height: '12', rx: '3' }], ['path', { d: 'M12 3v4M9 12.5h.01M15 12.5h.01M9.5 16h5', 'stroke-width': '2.2' }]],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
}
const SVGNS = 'http://www.w3.org/2000/svg'
function icon(name, cls) {
  const s = document.createElementNS(SVGNS, 'svg')
  s.setAttribute('class', cls || 'ico')
  s.setAttribute('viewBox', '0 0 24 24')
  s.setAttribute('aria-hidden', 'true')
  for (const [tag, attrs] of ICONS[name]) {
    const p = document.createElementNS(SVGNS, tag)
    for (const [k, v] of Object.entries(attrs)) p.setAttribute(k, v)
    s.append(p)
  }
  return s
}

// The house drawing: day in the light theme, night in the dark one; wide art when the screen lies down.
function houseArt(wide) {
  return el('picture', {},
    wide ? el('source', { media: '(orientation: landscape) and (prefers-color-scheme: dark)', srcset: '/art/house-night-wide.svg' }) : null,
    wide ? el('source', { media: '(orientation: landscape)', srcset: '/art/house-day-wide.svg' }) : null,
    el('source', { media: '(prefers-color-scheme: dark)', srcset: '/art/house-night-tall.svg' }),
    el('img', { src: '/art/house-day-tall.svg', alt: '' }))
}

// replaceChildren with nested lists and empty slots, like el()
const fill = (node, ...kids) => node.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false))

// the rehearsal's yellow bar: 'out' on its signed-out pages, 'in' once the made-up resident is in
let BAND = null
function setPage(cls, ...nodes) {
  document.body.className = cls
  document.body.replaceChildren(...nodes, $toast)
  document.documentElement.toggleAttribute('data-a5-rehearsal', !!BAND)
  if (BAND) document.body.prepend(rehearsalBar(BAND))
}

let toastTimer
function toast(msg) {
  $toast.textContent = msg
  $toast.hidden = false
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { $toast.hidden = true }, 4000)
}

const when = (iso) => iso ? new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' }) : ''
// "hoje 17:51", "ontem 09:10", "05/11 17:51": for alerts and list lines
function shortWhen(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime()
  const diff = Math.round((day(new Date()) - day(d)) / 864e5)
  const t = hhmm(d)
  return diff === 0 ? `${T.today} ${t}` : diff === 1 ? `${T.yesterday} ${t}` : `${d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' })} ${t}`
}
const city = (place) => place ? String(place).split(',')[0].trim() : ''
const hhmm = (d) => d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })
const fmtPhone = (d) => d ? '+' + d : ''
const groupName = (g) => (T.groupNames && T.groupNames[g.id || g]) || g.name || g
const initial = (name) => (String(name || '?').trim()[0] || '?').toUpperCase()

class ApiError extends Error { constructor(status, data) { super(T.errors[data.error] || data.error || T.genericError); this.status = status; this.data = data } }

// `signal` cancels the call; `timeout` (ms) gives up on an answer that does not come
async function rawApi(method, path, body, { signal, timeout } = {}) {
  const opts = { method, headers: { 'X-Portal': '1' }, credentials: 'same-origin' }
  if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body) }
  let timer = null
  if (timeout) {
    const c = new AbortController()
    timer = setTimeout(() => c.abort(), timeout)
    if (signal) signal.addEventListener('abort', () => c.abort(), { once: true })
    opts.signal = c.signal
  } else if (signal) opts.signal = signal
  try {
    const r = await fetch(path, opts)
    const data = await r.json().catch(() => ({}))
    if (!r.ok) throw new ApiError(r.status, data)
    return data
  } finally { clearTimeout(timer) }
}

// Writes that need a Face ID from the last 5 minutes (src/index.ts: requireStrongAdmin, removePasskey,
// view_as). When the session is past that window, the tap asks Face ID first, with options fetched
// before the tap, so nothing is awaited before navigator.credentials.get (house rule H2: iOS wants the
// tap). The server still decides: a write that answers "passkey" anyway gets the Face ID and one retry.
function needsFresh(method, path, body) {
  if (!ME || method === 'GET' || ME.credential !== 'browser') return false
  // leaving "see as" drops the session's Face ID on the way in, so coming back always asks one
  if (ME.view_as) return path === '/api/tabs' && !!body && body.view_as === null
  if (!ME.passkeys) return false
  if (/^\/api\/me\/passkeys\/\d+$/.test(path)) return method === 'DELETE'
  if (!ME.admin) return false
  if (path === '/api/admin/commands') return !(body && body.off)
  if (/^\/api\/admin\/agent-requests\/\d+\/refuse$/.test(path)) return false
  if (path.startsWith('/api/admin/')) return true
  if (path === '/api/me/shortcuts' || path === '/api/me/readkeys' || /^\/api\/me\/alerts\/\d+\/ack$/.test(path)) return method === 'POST'
  const dev = /^\/api\/me\/devices\/(\d+)$/.exec(path)
  return !!dev && method === 'DELETE' && Number(dev[1]) !== ME.session_id
}

// Admin writes may answer "confirm with Face ID": do the passkey check and retry once.
function api(method, path, body) {
  if (needsFresh(method, path, body) && !freshNow() && pkReady('')) {
    return passkeyCheck().then(() => apiTry(method, path, body))
  }
  return apiTry(method, path, body)
}

async function apiTry(method, path, body) {
  try {
    return await rawApi(method, path, body)
  } catch (e) {
    if (e instanceof ApiError && e.data.passkey) {
      await passkeyCheck()
      return await rawApi(method, path, body)
    }
    throw e
  }
}

async function guarded(fn) {
  try { await fn() } catch (e) {
    if (e instanceof ApiError && e.status === 401) return start()
    toast(e.name === 'NotAllowedError' ? T.cancelled : e.message || T.genericError)
  }
}

// ------------------------------------------------------------------ passkeys
const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

// Options fetched before the tap (house rule H2). The portal keeps one pending challenge per session
// and kind ('get', 'create'), so each kind keeps only the last purpose asked: for 'get', '' (the
// portal's own Face ID) or 'agent:<id>', 'entry:<tab>', 'command:<tab>'; 'create' for a new passkey.
// They serve once and live 5 minutes on the server: fetched again after every use, every 4 minutes
// while the page is in view and when it comes back into view.
const PK_TTL_MS = 4 * 60e3
const PK = { get: { purpose: null, o: null, at: 0, ask: null, timer: null, inUse: false }, create: { purpose: null, o: null, at: 0, ask: null, timer: null, inUse: false }, until: 0 }
const pkSlot = (purpose) => (purpose === 'create' ? PK.create : PK.get)

function pkWarm(purpose, force) {
  if (!window.PublicKeyCredential || !ME || ME.credential !== 'browser') return
  // never while a prompt of this kind is open: a new challenge would replace the one being answered
  if (pkSlot(purpose).inUse) return
  if (purpose !== 'create' && !ME.passkeys && !force) return
  const slot = pkSlot(purpose)
  clearTimeout(slot.timer)
  slot.purpose = purpose; slot.o = null
  const ask = purpose === 'create'
    ? rawApi('POST', '/api/passkey/create/options', {})
    : rawApi('POST', '/api/passkey/get/options', purpose ? { purpose } : {})
  slot.ask = ask
  ask.then((o) => { if (slot.ask === ask) { slot.o = o; slot.at = Date.now() } })
    .catch(() => {}) // no passkey, not allowed, signed out, offline: the tap falls back to the old way
    .finally(() => { if (slot.ask === ask) slot.ask = null })
  slot.timer = setTimeout(() => { if (slot.purpose === purpose) (document.hidden ? (slot.o = null) : pkWarm(purpose, force)) }, PK_TTL_MS)
}
// keep options for this purpose ready, without asking again while they are (redraws happen often)
function pkKeep(purpose, force) {
  const slot = pkSlot(purpose)
  if (slot.purpose === purpose && (slot.ask || pkReady(purpose))) return
  pkWarm(purpose, force)
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) return
  for (const slot of [PK.get, PK.create]) if (slot.purpose !== null && !slot.ask && !pkReady(slot.purpose)) pkWarm(slot.purpose)
})
function pkReady(purpose) {
  const slot = pkSlot(purpose)
  return slot.purpose === purpose && !!slot.o && Date.now() - slot.at < PK_TTL_MS
}
// options for this purpose, taken (they serve once); null when none are ready
function pkTake(purpose) {
  if (!pkReady(purpose)) return null
  const slot = pkSlot(purpose)
  const o = slot.o
  slot.o = null; slot.ask = null
  return o
}
// around one prompt and its verify: nothing asks new options meanwhile; afterwards the next tap finds
// fresh ones (only when this purpose was being kept ready)
async function pkUse(purpose, run) {
  const slot = pkSlot(purpose)
  slot.inUse = true
  try { return await run() } finally {
    slot.inUse = false
    if (slot.purpose === purpose) pkWarm(purpose, true)
  }
}
// the server's Face ID window for writes (5 minutes), with a margin so a tap never races its end
const freshNow = () => Date.now() < Math.max(PK.until, ME && ME.fresh_until ? Date.parse(ME.fresh_until) : 0) - 15e3

function passkeyCreate() {
  const ready = pkTake('create')
  return pkUse('create', () => passkeyCreateWith(ready))
}
async function passkeyCreateWith(ready) {
  const o = ready || await rawApi('POST', '/api/passkey/create/options', {})
  const cred = await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: b64uToBuf(o.challenge),
      user: { ...o.user, id: b64uToBuf(o.user.id) },
      excludeCredentials: o.excludeCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) })),
    },
  })
  const r = cred.response
  await rawApi('POST', '/api/passkey/create/verify', {
    id: cred.id,
    clientDataJSON: bufToB64u(r.clientDataJSON),
    authenticatorData: bufToB64u(r.getAuthenticatorData()),
    publicKey: bufToB64u(r.getPublicKey()),
    publicKeyAlgorithm: r.getPublicKeyAlgorithm(),
  })
  PASSKEY_HERE.set()
}

// Called in the tap: with options ready, navigator.credentials.get runs before anything is awaited.
function passkeyCheck(purpose) {
  const ready = pkTake(purpose || '')
  return pkUse(purpose || '', () => passkeyCheckWith(purpose, ready))
}
async function passkeyCheckWith(purpose, ready) {
  const o = ready || await rawApi('POST', '/api/passkey/get/options', purpose ? { purpose } : {})
  const cred = await navigator.credentials.get({
    publicKey: { ...o, challenge: b64uToBuf(o.challenge), allowCredentials: o.allowCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) })) },
  })
  const r = cred.response
  const out = await rawApi('POST', '/api/passkey/get/verify', {
    id: cred.id,
    clientDataJSON: bufToB64u(r.clientDataJSON),
    authenticatorData: bufToB64u(r.authenticatorData),
    signature: bufToB64u(r.signature),
  })
  PASSKEY_HERE.set()
  if (!purpose) PK.until = Date.now() + 5 * 60e3
  return out
}

// A passkey for this device: the first one goes straight in; after that the server asks a Face ID
// with one the person has (a passkey synced to this device answers it, and then nothing new is made:
// the device refuses a second one, InvalidStateError, which means it is already here).
async function passkeyHere() {
  try {
    // a second key needs a Face ID first (src/index.ts canAddPasskey): ask it on the tap, not after a refusal
    if (ME && ME.passkeys && !ME.passkey_invite && !freshNow() && pkReady('')) { await passkeyCheck(); await passkeyCreate(); return }
    await passkeyCreate().catch(async (e) => { if (!(e instanceof ApiError && e.data.passkey)) throw e; await passkeyCheck(); await passkeyCreate() })
  } catch (e) {
    if (e && e.name === 'InvalidStateError') { PASSKEY_HERE.set(); return }
    throw e
  }
}

// ------------------------------------------------------------------ small pieces
function btn(label, fn, cls, ico) {
  return el('button', { type: 'button', class: 'btn ' + (cls || ''), onclick: () => guarded(fn) }, ico ? icon(ico) : null, ico ? el('span', {}, label) : label)
}

// A red button that asks twice: the first tap only arms it for a few seconds.
function confirmButton(label, confirmLabel, fn) {
  let armed = null
  const b = el('button', { type: 'button', class: 'btn btn-sm btn-danger', onclick: () => {
    if (!armed) {
      b.textContent = confirmLabel
      armed = setTimeout(() => { armed = null; b.textContent = label }, 5000)
      return
    }
    clearTimeout(armed); armed = null; b.textContent = label
    guarded(fn)
  } }, label)
  return b
}

// On/off pills (groups of a person, tabs of a group). Read back with picked().
function toggles(options, selected) {
  return el('div', { class: 'toggles' }, options.map(([value, label]) => {
    const b = el('button', { type: 'button', 'data-v': value, 'aria-pressed': selected.includes(value) ? 'true' : 'false' }, label)
    b.addEventListener('click', () => b.setAttribute('aria-pressed', b.getAttribute('aria-pressed') === 'true' ? 'false' : 'true'))
    return b
  }))
}
const picked = (box) => [...box.querySelectorAll('[aria-pressed="true"]')].map((b) => b.dataset.v)

const status = (text, live) => el('div', { class: 'status' }, live ? el('span', { class: 'pulse' }) : null, el('span', { class: 'status-text' }, text))
function setStatus(box, text, live) { box.replaceWith(status(text, live)) }
const backLink = (label, fn) => el('button', { type: 'button', class: 'back', onclick: fn }, icon('back'), label)
const field = (label, input) => el('label', { class: 'field' }, el('span', { class: 'caps' }, label), input)
const textInput = (attrs) => el('input', { class: 'text-input', ...attrs })
const line = (lead, title, small, ...end) => el('div', { class: 'line' }, lead, el('span', { class: 'row-text' }, el('b', {}, title), small ? el('small', {}, small) : null), ...end)
const screenIcon = (name) => el('span', { class: 'screen-icon' }, icon(name || 'screen'))
const avatar = (name, id, extra) => el('div', { class: `avatar ${id ? 'c' + (2 + (Number(id) % 4)) : ''} ${extra || ''}` }, initial(name))
const keyOnce = (text, key) => el('div', { class: 'key-once' }, el('p', {}, text), el('span', { class: 'code' }, key),
  btn(T.bridges.copy, () => navigator.clipboard.writeText(key).then(() => toast(T.bridges.copied)), 'btn-sm'))

// ------------------------------------------------------------------ cover: sign-in, pairing, Face ID
function cover(kids, pair, noBand) {
  BAND = REHEARSAL && !noBand ? (store.get() ? 'out' : 'in') : null
  const sheet = el('main', { class: 'sheet' }, kids)
  setPage(pair ? 'cover pair' : 'cover',
    el('div', { class: 'scene' }, houseArt(true)),
    el('a', { class: 'brand', href: '/' }, el('img', { src: '/favicon.svg', alt: '' }), el('b', {}, T.title)),
    sheet)
  return sheet
}

function steps(now, third) {
  const names = [T.steps.number, T.steps.message, third || T.steps.approval].slice(0, Math.max(2, now))
  const out = el('div', { class: 'steps' })
  names.forEach((n, i) => {
    if (i) out.append(el('span', { class: 'dash' }))
    const k = i + 1
    out.append(el('span', { class: 'step ' + (k < now ? 'done' : k === now ? 'now' : '') }, el('span', { class: 'num' }, k < now ? '✓' : String(k)), n))
  })
  return out
}

function nextPath() {
  const n = new URLSearchParams(location.search).get('next') || ''
  return /^\/[a-z][a-z0-9-]*(\/|$)/.test(n) ? n : null
}

// ------------------------------------------------------------------ robot check (Turnstile)
// Sign-in and screen pairing carry a single-use token. The widget loads only on those screens,
// stays invisible unless it needs a tap, and starts working while the number is being typed.
const TURNSTILE_JS = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
const TOKEN_WAIT_MS = 60e3
let turnstileScript = null
let siteKey = null

function loadTurnstile() {
  if (window.turnstile) return Promise.resolve()
  if (!turnstileScript) turnstileScript = new Promise((resolve, reject) => {
    const s = el('script', { src: TURNSTILE_JS })
    s.onload = () => resolve()
    s.onerror = () => { turnstileScript = null; s.remove(); reject(new Error(T.errors.challenge_unavailable)) }
    document.head.append(s)
  })
  return turnstileScript
}

// One widget in `box` (put it on the page right away). take() waits for a token and hands it
// out once; reset() asks the widget for a new one.
function robotCheck(action) {
  const box = el('div', { class: 'challenge' })
  let id = null
  let token = ''
  let failure = null
  let waiting = null
  const settle = () => {
    if (!waiting || (!token && !failure)) return
    const { resolve, reject, timer } = waiting
    waiting = null
    clearTimeout(timer)
    if (failure) reject(failure)
    else { resolve(token); token = '' }
  }
  const fail = (code) => { failure = new Error(T.errors[code]); settle() }
  const mount = async () => {
    try {
      const [key] = await Promise.all([siteKey || rawApi('GET', '/api/challenge').then((r) => r.sitekey), loadTurnstile()])
      if (!key) return fail('not_configured')
      siteKey = key
      if (!box.isConnected) return
      id = window.turnstile.render(box, {
        sitekey: key, action, appearance: 'interaction-only', size: 'flexible',
        callback: (t) => { token = t; failure = null; settle() },
        'expired-callback': () => { token = '' },
        'error-callback': () => { fail('challenge_failed'); return true },
      })
    } catch (e) { failure = e; settle() }
  }
  mount()
  return {
    box,
    take: () => new Promise((resolve, reject) => {
      if (waiting) clearTimeout(waiting.timer)
      waiting = { resolve, reject, timer: setTimeout(() => { waiting = null; reject(new Error(T.errors.challenge_failed)) }, TOKEN_WAIT_MS) }
      settle()
    }),
    reset: () => {
      token = ''
      failure = null
      if (id === null) mount()
      else window.turnstile.reset(id)
    },
  }
}

// The account page's policy does not load the widget: sign in on "/" and come back.
function leftForSignInPage() {
  if (location.pathname === '/') return false
  location.replace('/?next=' + encodeURIComponent(location.pathname + location.search + location.hash))
  return true
}

function loginView() {
  endWait()
  if (leftForSignInPage()) return
  // a sign-in already on its way on this device (reload, a tab iOS put to sleep, another tab)
  const going = signInNow.get()
  if (going) return waitForMessage(going)
  const check = robotCheck('login')
  let busy = false
  const send = async (phone) => {
    if (busy) return
    busy = true
    try {
      const token = await check.take()
      if (check.box.isConnected) await askCode(phone, token, check.box)
    } finally {
      busy = false
      // a token works once: a new one for the next try
      if (check.box.isConnected) check.reset()
    }
  }
  const input = el('input', { type: 'tel', inputmode: 'tel', autocomplete: 'tel', placeholder: T.phonePlaceholder, required: true, id: 'phone' })
  cover([
    el('form', { onsubmit: (ev) => { ev.preventDefault(); guarded(() => send(input.value)) } },
      el('h1', {}, T.signInTitle),
      el('p', { class: 'sub' }, T.signInSub),
      el('label', { class: 'field' }, el('span', { class: 'caps' }, T.phoneLabel), el('div', { class: 'tel' }, el('span', { class: 'ddi' }, '+55'), input)),
      check.box,
      el('button', { type: 'submit', class: 'btn btn-wa btn-block' }, icon('chat'), el('span', {}, T.signIn)),
      el('p', { class: 'hint' }, T.signInHint)),
    el('button', { type: 'button', class: 'screen-link', onclick: () => guarded(pairScreenView) }, icon('screen'), el('span', {}, T.pair.isScreen), icon('chev', 'ico chev')),
  ])
  if (!window.matchMedia('(pointer: coarse)').matches) input.focus()
}

// the message as WhatsApp will show it, with the code in bold
function bubble(message, code, at) {
  const i = code ? message.lastIndexOf(code) : -1
  const text = i < 0 ? [message] : [message.slice(0, i), el('span', { class: 'code' }, code), message.slice(i + code.length)]
  return el('div', { class: 'bubble-wrap' }, el('div', { class: 'bubble' }, text, el('small', {}, hhmm(at ? new Date(at) : new Date()))))
}

// ------------------------------------------------------------------ waiting for something outside the page
// Sign-in (the WhatsApp message) and screen pairing (the owner's Face ID) ask the server every few
// seconds until something happens elsewhere. iOS freezes a page that is off screen (another app,
// another tab), can leave the request it was making without an answer for good, and may reload the
// tab later. So: every request has a deadline, a failed one only delays the next, the page asks
// again as soon as it is back on screen, and only an answer from the server ends the wait.
// onAnswer / onTrouble return the milliseconds to the next request, or null when the wait is over.
const ASK_DEADLINE_MS = 10e3
let endWait = () => {}
function keepAsking(ask, { first, onAnswer, onTrouble, onStop }) {
  endWait()
  let over = false
  let timer = null
  let ctrl = null
  let turn = 0 // answers to an older turn are ignored
  let fails = 0
  let askedAt = 0 // a request on its way since
  let dueAt = 0 // the next request is due at
  const next = (ms) => { clearTimeout(timer); dueAt = Date.now() + ms; timer = setTimeout(go, ms) }
  const drop = () => { turn += 1; if (ctrl) ctrl.abort(); ctrl = null; askedAt = 0 }
  async function go() {
    clearTimeout(timer)
    dueAt = 0
    if (over || document.hidden) return // coming back on screen asks again
    drop()
    const mine = turn
    const c = (ctrl = new AbortController())
    askedAt = Date.now()
    let wait
    try {
      const answer = await rawApi(...ask(), { signal: c.signal, timeout: ASK_DEADLINE_MS })
      if (over || mine !== turn) return
      fails = 0
      wait = onAnswer(answer)
    } catch (e) {
      if (over || mine !== turn) return
      fails += 1
      wait = onTrouble(e, fails)
    }
    askedAt = 0
    ctrl = null
    if (over) return
    if (wait == null) stop()
    else next(wait)
  }
  // back on screen: a fresh request right away (a short pause first: iOS may refuse a request
  // made the very moment the page wakes up)
  const back = () => {
    if (over || document.hidden || (askedAt && Date.now() - askedAt < 1500)) return
    drop()
    next(400)
  }
  const onVisible = () => { if (!document.hidden) back() }
  const EVENTS = ['pageshow', 'focus', 'online']
  // a request past its deadline that never settled, or a timer that never fired
  const watch = setInterval(() => {
    if (over || document.hidden) return
    const t = Date.now()
    if (askedAt ? t - askedAt > ASK_DEADLINE_MS + 3e3 : !dueAt || t - dueAt > 3e3) { drop(); next(0) }
  }, 2e3)
  function stop() {
    if (over) return
    over = true
    clearTimeout(timer)
    clearInterval(watch)
    drop()
    document.removeEventListener('visibilitychange', onVisible)
    for (const e of EVENTS) window.removeEventListener(e, back)
    if (onStop) onStop()
  }
  document.addEventListener('visibilitychange', onVisible)
  for (const e of EVENTS) window.addEventListener(e, back)
  endWait = stop
  next(first)
}

// ------------------------------------------------------------------ sign-in by WhatsApp
// The sign-in on its way is kept on this device until it ends (signed in, refused, expired, or
// "back"), so a reload, a tab iOS put to sleep or another tab of the portal carries on with it:
// the code on the screen and the secret that picks up the session, once.
const SIGN_IN_KEY = 'a5.signIn'
const PICKUP_MS = 10 * 60e3 // src/index.ts LOGIN_PICKUP_MS
const signInNow = {
  get() {
    let p = null
    try { p = JSON.parse(localStorage.getItem(SIGN_IN_KEY) || 'null') } catch { /* private mode or junk */ }
    // only what this page itself wrote: a code, a wa.me link (it becomes an href) and a valid time
    if (p && typeof p.secret === 'string' && typeof p.message === 'string' && /^A5-[A-Z0-9]{4}$/.test(p.code) &&
      /^https:\/\/wa\.me\/\d+\?text=/.test(p.wa_link) && Date.parse(p.expires_at) + PICKUP_MS > Date.now()) return p
    if (p) signInNow.clear()
    return null
  },
  set(p) { try { localStorage.setItem(SIGN_IN_KEY, JSON.stringify(p)) } catch { /* private mode: this page only */ } },
  clear() { try { localStorage.removeItem(SIGN_IN_KEY) } catch { /* nothing kept */ } },
  // only this code: a newer one asked in another tab stays
  done(secret) { try { if ((JSON.parse(localStorage.getItem(SIGN_IN_KEY) || 'null') || {}).secret === secret) localStorage.removeItem(SIGN_IN_KEY) } catch { /* nothing kept */ } },
}
let waitingFor = null // secret of the sign-in this page shows
// another tab of the portal signed in, gave up or asked for a new code: this one follows
window.addEventListener('storage', (e) => {
  if (e.key !== SIGN_IN_KEY || !waitingFor) return
  const p = signInNow.get()
  if (!p) return void start()
  if (p.secret !== waitingFor) waitForMessage(p)
})

// this page's last code: asking again retires it (and only it)
let lastSecret = null
async function askCode(phone, turnstile, from) {
  const r = await rawApi('POST', '/api/login/start', { phone, mode: MODE, turnstile, previous: lastSecret || undefined })
  lastSecret = r.secret
  // the person left the sign-in screen while the answer was on its way
  if (!from.isConnected) return
  const p = { secret: r.secret, code: r.code, message: r.message, wa_link: r.wa_link, expires_at: r.expires_at, at: Date.now() }
  signInNow.set(p)
  waitForMessage(p)
}

const LOGIN_EVERY_MS = 2000
// The WhatsApp button. On a phone it stays in this tab: Safari opens WhatsApp from here (or asks
// first) and the way back lands on this page, still waiting. A new tab left this page frozen behind
// it, and the new tab's back button was off. On a computer WhatsApp Web opens in a tab of its own.
const WA_LINK = window.matchMedia('(pointer: coarse)').matches ? {} : { target: '_blank', rel: 'noopener' }
function waitForMessage(p) {
  const backToStart = () => { endWait(); signInNow.clear(); loginView() }
  let st = null
  let said = ''
  const say = (key, text, live) => {
    if (key === said) return // the pulse keeps going
    said = key
    const n = status(text, live)
    st.replaceWith(n)
    st = n
  }
  // the code was answered for good: whatever happens, this device stops carrying it
  const end = (key, text) => { signInNow.done(p.secret); say(key, text) }
  const sendView = () => {
    st = status(T.status.waiting, true)
    said = 'waiting'
    cover([
      steps(2),
      el('h1', {}, T.sendTitle),
      el('p', { class: 'sub' }, T.sendHint),
      bubble(p.message, p.code, p.at),
      el('p', { class: 'bubble-note' }, T.bubbleNote),
      el('a', { class: 'btn btn-wa btn-block', href: p.wa_link, ...WA_LINK }, icon('chat'), el('span', {}, T.openWhatsApp)),
      st,
      backLink(T.back, backToStart),
    ])
  }
  let pendingShown = false
  const pendingView = (why) => {
    pendingShown = true
    st = status(T.status.waitingApproval, true)
    said = 'approval'
    cover([
      steps(3),
      el('h1', {}, T.pendingTitle),
      el('div', { class: 'notice' }, icon('hourglass'), el('div', {}, el('b', {}, T.pendingHead), T.status.pendingWhy[why] || T.status.pending)),
      st,
      backLink(T.back, backToStart),
    ])
  }
  sendView()
  waitingFor = p.secret
  // a code taken up again here (reload, another tab) is this page's code: asking anew retires it
  lastSecret = p.secret
  keepAsking(() => ['POST', '/api/login/status', { secret: p.secret, mode: MODE }], {
    first: LOGIN_EVERY_MS,
    onStop: () => { if (waitingFor === p.secret) waitingFor = null },
    onAnswer: (s) => {
      if (s.status === 'ok') { signInNow.done(p.secret); guarded(afterSignIn); return null }
      if (s.status === 'waiting') {
        // the robot saw the message but an owner signs in once every 10 minutes: when to send it again
        const hold = Date.parse(s.hold_until || '')
        if (hold > Date.now()) say('hold' + hold, T.status.hold(hhmm(new Date(hold))), true)
        else if (hold) say('holdOver', T.status.holdOver, true)
        else say('waiting', T.status.waiting, true)
        return LOGIN_EVERY_MS
      }
      if (s.status === 'pending') {
        if (!pendingShown) pendingView(s.why || '')
        else say('approval', T.status.waitingApproval, true)
        return LOGIN_EVERY_MS
      }
      if (s.status === 'used') {
        // picked up by another tab of the portal on this device, or really gone
        rawApi('GET', '/api/me', undefined, { timeout: ASK_DEADLINE_MS }).then(() => start(), () => end('used', T.status.used))
        return null
      }
      end(s.status, T.status[s.status] || s.status) // expired, refused
      return null
    },
    onTrouble: (e, n) => {
      if (e instanceof ApiError && (e.status === 404 || e.status === 400)) { end('lost', T.status.lost); return null }
      if (e instanceof ApiError && e.status === 429) {
        say('busy', T.status.busy, true)
        return Math.max(5, Math.min(Number(e.data.retry_after) || 60, 300)) * 1e3
      }
      // no answer (offline, iOS waking up, a slow network): keep asking, a little slower
      if (n >= 2) say('retrying', T.status.retrying, true)
      return Math.min(LOGIN_EVERY_MS * 2 ** (n - 1), 15e3)
    },
  })
}

// ------------------------------------------------------------------ rehearsal (signed out, made up)
function rehearsalBar(state) {
  const b = T.shell.band
  const g = ME && ME.view_as ? (T.shell.groupNames[ME.view_as.id] || ME.view_as.name) : ''
  return el('div', { class: 'a5-rehearsal', role: 'status' }, el('b', {}, b.label),
    el('span', {}, state === 'out' || !g ? b.out : b.state(ME.view_as.id, g)),
    el('button', { type: 'button', onclick: () => guarded(backToOwner) }, b.back))
}

// ------------------------------------------------------------------ after signing in on a device
// The owner on a device without a passkey: step 3, Face ID here. Then, once per device, the welcome.
async function afterSignIn() {
  ME = await rawApi('GET', '/api/me')
  if (ME.admin && ME.credential === 'browser' && !PASSKEY_HERE.get()) return ownerFaceIdView()
  return welcomeOrGo()
}

function welcomeOrGo() {
  const n = nextPath()
  if (n) { location.href = n; return }
  if (WELCOMED.get()) return start()
  return welcomeView(ME.person.name)
}

function ownerFaceIdView() {
  pkKeep('create')
  cover([
    steps(3, T.steps.faceId),
    el('div', { class: 'faceid-mark' }, icon('faceid')),
    el('h1', {}, T.ownerFaceId.title),
    el('p', { class: 'sub' }, T.ownerFaceId.why),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: () => guarded(async () => { await passkeyHere(); toast(T.passkeyAdded); welcomeOrGo() }) },
      icon('faceid'), el('span', {}, T.ownerFaceId.add)),
    el('button', { type: 'button', class: 'back', onclick: welcomeOrGo }, T.ownerFaceId.later),
  ])
}

// the title of a tab as it looks on top of the page: name and arrow
function miniTitle(name) {
  const s = document.createElementNS(SVGNS, 'svg')
  s.setAttribute('viewBox', '0 0 12 12')
  s.setAttribute('class', 'a5-tabs-arrow')
  s.setAttribute('aria-hidden', 'true')
  const p = document.createElementNS(SVGNS, 'path')
  p.setAttribute('d', 'M2 4l4 4 4-4')
  p.setAttribute('fill', 'none')
  p.setAttribute('stroke', 'currentColor')
  p.setAttribute('stroke-width', '2')
  s.append(p)
  return el('span', { class: 'mini-title', 'aria-hidden': 'true' }, name, s)
}

async function welcomeView(fullName) {
  const target = await lastTabTarget().catch(() => null)
  const tab = target && target.id !== 'conta' ? target : null
  const name = tab ? tab.label || tab.id : T.account
  // the made-up resident keeps the whole name (its first word alone reads as a group)
  const first = REHEARSAL ? fullName : String(fullName || '').trim().split(/\s+/)[0]
  const w = T.welcome
  cover([
    el('div', { class: 'done-mark' }, icon('check')),
    el('h1', {}, w.title(first)),
    el('p', { class: 'sub' }, w.sub),
    el('p', { class: 'tip' }, miniTitle(name), el('span', {}, w.tipBefore, el('b', {}, w.tipBold), w.tipAfter)),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: () => { if (!REHEARSAL) WELCOMED.set(); location.replace(target ? target.path : ACCOUNT) } },
      el('span', {}, tab ? w.open(name) : w.openAccount)),
  ])
}

// ------------------------------------------------------------------ Face ID for an owner's command
// The tab pages cannot run WebAuthn (their CSP): a tab sends the person here and gets them back.
// Nothing is resent on the way back: the person taps the command again.
// House rule H2: a page whose only job is a Face ID check asks for it on load (Safari allows one call
// without a tap per navigation); the button stays only as the way back in after a cancel.
function once(fn) {
  let busy = false
  return async () => { if (busy) return; busy = true; try { await fn() } finally { busy = false } }
}
function sameOriginReferrer() {
  if (!document.referrer) return true
  try { return new URL(document.referrer).origin === location.origin } catch { return false }
}
function faceIdNow(go, purpose) {
  if (!window.PublicKeyCredential) return
  // opens by itself only when the person came from the portal or typed the address; a link from
  // another site gets the button (pkKeep below leaves its options ready for the tap)
  if (!sameOriginReferrer()) return void pkKeep(purpose, true)
  // after the first try (cancelled or failed) the button finds options ready, so its tap opens Face ID at once
  const first = () => go().then(() => pkKeep(purpose, true))
  if (!document.hidden) return void first()
  const onShow = () => { if (!document.hidden) { document.removeEventListener('visibilitychange', onShow); first() } }
  document.addEventListener('visibilitychange', onShow)
}

function commandStepUpView(tab) {
  const n = nextPath()
  const next = n && n.startsWith(`/${tab}/`) ? n : `/${tab}/`
  const go = once(() => guarded(async () => {
    await passkeyCheck(`command:${tab}`)
    location.href = next
  }))
  cover([
    el('div', { class: 'faceid-mark' }, icon('faceid')),
    el('h1', {}, ME.admin ? T.commandStepUp.title : T.commandStepUp.titleAnyone),
    el('p', { class: 'sub' }, ME.admin ? T.commandStepUp.why : T.commandStepUp.whyAnyone),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: go }, icon('faceid'), el('span', {}, T.stepUp.confirm)),
    el('button', { type: 'button', class: 'back', onclick: () => location.assign(next) }, T.commandStepUp.later),
  ])
  faceIdNow(go, `command:${tab}`)
}

// back to the owner: Face ID first (the server asks for one made after going in)
function backToOwner() {
  const next = nextPath()
  const go = once(() => guarded(async () => {
    await api('POST', '/api/tabs', { view_as: null })
    store.set(false)
    location.assign(next && !next.startsWith(ACCOUNT + '?') ? next : ACCOUNT)
  }))
  cover([
    el('div', { class: 'faceid-mark' }, icon('faceid')),
    el('h1', {}, T.rehearsal.back),
    el('p', { class: 'sub' }, T.rehearsal.backWhy),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: go }, icon('faceid'), el('span', {}, T.stepUp.confirm)),
    backLink(T.back, () => { history.replaceState(null, '', ACCOUNT); start() }),
    // no Face ID on this device, or it failed: sign out for real and sign in again by WhatsApp
    el('button', { type: 'button', class: 'screen-link', onclick: () => guarded(async () => {
      await rawApi('POST', '/api/logout', { real: true })
      if (window.A5Tabs && window.A5Tabs.forget) window.A5Tabs.forget()
      store.set(false)
      location.assign(ACCOUNT)
    }) }, icon('logout'), el('span', {}, T.rehearsal.signOutReal), icon('chev', 'ico chev')),
  ], false, true)
  faceIdNow(go, '')
}

function rehearsalSignOut() {
  store.set(true)
  REHEARSAL = true
  history.replaceState(null, '', '/')
  rehearsalLogin()
}

// the end of every rehearsal path: signed in again as the made-up resident
function rehearsalIn() {
  store.set(false)
  const n = nextPath()
  if (n) { location.assign(n); return }
  history.replaceState(null, '', '/')
  welcomeView(T.rehearsal.name)
}

const fakeCode = () => 'A5-' + Array.from(crypto.getRandomValues(new Uint8Array(4)), (x) => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[x % 31]).join('')
const rehearsalNote = (text) => el('p', { class: 'rehearsal-note' }, text)

function rehearsalLogin() {
  const input = el('input', { type: 'tel', inputmode: 'tel', autocomplete: 'off', placeholder: T.phonePlaceholder, id: 'phone' })
  cover([
    el('form', { onsubmit: (ev) => { ev.preventDefault(); rehearsalSend() } },
      el('h1', {}, T.signInTitle),
      el('p', { class: 'sub' }, T.signInSub),
      el('label', { class: 'field' }, el('span', { class: 'caps' }, T.phoneLabel), el('div', { class: 'tel' }, el('span', { class: 'ddi' }, '+55'), input)),
      el('button', { type: 'submit', class: 'btn btn-wa btn-block' }, icon('chat'), el('span', {}, T.signIn)),
      el('p', { class: 'hint' }, T.signInHint)),
    el('button', { type: 'button', class: 'screen-link', onclick: rehearsalPair }, icon('screen'), el('span', {}, T.pair.isScreen), icon('chev', 'ico chev')),
    rehearsalNote(T.rehearsal.note),
  ])
}

function rehearsalSend() {
  const code = fakeCode()
  cover([
    steps(2),
    el('h1', {}, T.sendTitle),
    el('p', { class: 'sub' }, T.sendHint),
    bubble(T.rehearsal.message + code, code),
    el('p', { class: 'bubble-note' }, T.bubbleNote),
    el('button', { type: 'button', class: 'btn btn-wa btn-block', onclick: rehearsalIn }, icon('chat'), el('span', {}, T.rehearsal.simulateSend)),
    status(T.status.waiting, true),
    el('button', { type: 'button', class: 'btn btn-ghost btn-block', onclick: () => rehearsalPending(false) }, el('span', {}, T.rehearsal.seePending)),
    rehearsalNote(T.rehearsal.note),
    backLink(T.back, rehearsalLogin),
  ])
}

// a new person waits for the owner (the usual case); "other number" is the typed/sent mismatch
function rehearsalPending(other) {
  const pick = (v, label) => el('button', { type: 'button', 'data-v': v, 'aria-pressed': String(!!other === (v === 'other')), onclick: () => rehearsalPending(v === 'other') }, label)
  cover([
    steps(3),
    el('h1', {}, T.pendingTitle),
    el('div', { class: 'notice' }, icon('hourglass'), el('div', {}, el('b', {}, T.pendingHead), T.status.pendingWhy[other ? 'other_number' : 'new_number'])),
    el('div', { class: 'toggles rehearsal-cases', role: 'group', 'aria-label': T.rehearsal.casesLabel }, pick('new', T.rehearsal.caseNew), pick('other', T.rehearsal.caseOther)),
    status(T.status.waitingApproval, true),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: rehearsalIn }, icon('check'), el('span', {}, T.rehearsal.simulateApproval)),
    rehearsalNote(T.rehearsal.note),
    backLink(T.back, rehearsalLogin),
  ])
}

function rehearsalPair() {
  const code = fakeCode()
  cover([
    el('span', { class: 'caps' }, T.pair.kicker),
    el('h1', {}, T.pair.title),
    el('p', { class: 'sub' }, howTo()),
    el('div', { class: 'code-qr' }, el('div', { class: 'pair-code', 'aria-label': code }, code.replace(/[^A-Z0-9]/gi, '').split('').map((c) => el('span', {}, c))),
      drawQr(location.origin + '/')),
    status(T.pair.waiting, true),
    rehearsalNote(T.rehearsal.pairNote),
    el('button', { type: 'button', class: 'btn btn-ghost pair-back', onclick: rehearsalLogin }, icon('back'), el('span', {}, T.back)),
  ], true)
}

// ------------------------------------------------------------------ fixed screen pairing (screen side)
function drawQr(text) {
  const qr = qrcode(0, 'M')
  qr.addData(text)
  qr.make()
  const n = qr.getModuleCount()
  const scale = 6
  const quiet = 2
  const size = (n + quiet * 2) * scale
  const c = el('canvas', { width: size, height: size, role: 'img', 'aria-label': T.pair.qrLabel })
  const g = c.getContext('2d')
  g.fillStyle = '#fff'
  g.fillRect(0, 0, size, size)
  g.fillStyle = '#000'
  for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (qr.isDark(r, k)) g.fillRect((k + quiet) * scale, (r + quiet) * scale, scale, scale)
  return el('div', { class: 'qr' }, c)
}

const howTo = () => T.pair.howTo.map((part, i) => i % 2 ? el('b', {}, part) : part)

const PAIR_RETRY_MS = 30e3

async function pairScreenView() {
  endWait()
  if (leftForSignInPage()) return
  const check = robotCheck('pair')
  const back = () => el('button', { type: 'button', class: 'btn btn-ghost pair-back', onclick: () => { endWait(); loginView() } }, icon('back'), el('span', {}, T.back))
  let waiting = status(T.pair.checking, true)
  cover([el('span', { class: 'caps' }, T.pair.kicker), el('h1', {}, T.pair.title), check.box, waiting, back()], true)
  let r
  try {
    const turnstile = await check.take()
    if (!check.box.isConnected) return
    r = await rawApi('POST', '/api/pair/start', { turnstile })
  } catch (e) {
    // a screen is unattended: say what happened and try again by itself
    if (!check.box.isConnected) return
    waiting.replaceWith(status(e.message))
    const t = setTimeout(pairScreenView, PAIR_RETRY_MS)
    endWait = () => clearTimeout(t)
    return
  }
  if (!check.box.isConnected) return
  const chars = r.code.replace(/[^A-Z0-9]/gi, '').split('')
  let st = status(T.pair.waiting, true)
  cover([
    el('span', { class: 'caps' }, T.pair.kicker),
    el('h1', {}, T.pair.title),
    el('p', { class: 'sub' }, howTo()),
    el('div', { class: 'code-qr' }, el('div', { class: 'pair-code', 'aria-label': r.code }, chars.map((c) => el('span', {}, c))), drawQr(r.pair_url)),
    st,
    back(),
  ], true)
  const say = (text, live) => { const n = status(text, live); st.replaceWith(n); st = n }
  // a screen is unattended: a fresh code by itself (pairScreenView tries again on its own when the portal does not answer)
  const fresh = () => { pairScreenView().catch(() => {}) }
  keepAsking(() => ['POST', '/api/pair/status', { secret: r.secret }], {
    first: 3000,
    onAnswer: (s) => {
      if (s.status === 'ok') { location.replace(nextPath() || '/'); return null }
      if (s.status === 'expired') { fresh(); return null }
      say(T.pair.status[s.status] || T.pair.waiting, s.status === 'waiting')
      return s.status === 'waiting' ? 3000 : null
    },
    onTrouble: (e) => {
      // a network blip must not stop the polling for good
      if (e instanceof ApiError && e.status === 404) { fresh(); return null }
      say(T.offline)
      return e instanceof ApiError && e.status === 429 ? PAIR_RETRY_MS : 5000
    },
  })
}

// ------------------------------------------------------------------ pairing prepared by a house agent (screen side)
// The agent opened "/#screen_ticket=…" on this screen. The ticket works once, so it leaves the
// address bar at once; the screen then waits for the owner's Face ID.
async function screenTicketView(ticket) {
  endWait()
  history.replaceState(null, '', '/')
  let r
  try { r = await rawApi('POST', '/api/pair/claim', { ticket }) } catch (e) {
    cover([el('span', { class: 'caps' }, T.pair.kicker), el('h1', {}, T.pair.title), el('p', { class: 'sub' }, e.message)], true)
    return
  }
  const next = /^\/[a-z][a-z0-9-]*(\/|$)/.test(r.next || '') ? r.next : '/'
  let st = status(T.agentReq.screenWaiting, true)
  cover([el('span', { class: 'caps' }, T.pair.kicker), el('h1', {}, r.name), el('p', { class: 'sub' }, T.agentReq.screenHowTo), st], true)
  const say = (text, live) => { const n = status(text, live); st.replaceWith(n); st = n }
  keepAsking(() => ['POST', '/api/pair/status', { secret: r.secret }], {
    first: 3000,
    onAnswer: (s) => {
      if (s.status === 'ok') { location.replace(next); return null }
      if (s.status === 'waiting') { say(T.agentReq.screenWaiting, true); return 3000 }
      say(T.agentReq.screenStatus[s.status] || T.agentReq.screenStatus.refused)
      return null
    },
    onTrouble: (e) => {
      if (e instanceof ApiError && e.status === 404) { say(T.agentReq.screenStatus.refused); return null }
      say(T.offline)
      return e instanceof ApiError && e.status === 429 ? PAIR_RETRY_MS : 5000
    },
  })
}

// ------------------------------------------------------------------ Face ID before entering a tab (D9)
function stepUpView(tab) {
  const next = nextPath() || `/${tab}/`
  const go = once(() => guarded(async () => {
    const r = await passkeyCheck(`entry:${tab}`)
    location.href = next.startsWith(`/${tab}/`) ? next : r.next
  }))
  cover([
    el('div', { class: 'faceid-mark' }, icon('faceid')),
    el('h1', {}, T.stepUp.title(tab.charAt(0).toUpperCase() + tab.slice(1))),
    el('p', { class: 'sub' }, T.stepUp.why),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: go }, icon('faceid'), el('span', {}, T.stepUp.confirm)),
    backLink(T.back, () => { if (history.length > 1) history.back(); else location.assign(ACCOUNT) }),
  ])
  faceIdNow(go, `entry:${tab}`)
  // the tab's own name, when the list knows it
  if (window.A5Tabs) window.A5Tabs.load().then((d) => {
    const t = d && d.tabs.find((x) => x.id === tab)
    const h = document.querySelector('.sheet h1')
    if (t && t.label && h) h.textContent = T.stepUp.title(t.label)
  }).catch(() => {})
}

// ------------------------------------------------------------------ opening
// No home page: "/" opens the last tab used on this device, else the first tab, else the account.
async function openLastTab(menu) {
  const tab = await lastTabTarget(menu)
  location.replace(tab ? tab.path : ACCOUNT)
}

// the tab "/" opens: the last one used on this device, else the first tab, else the account
async function lastTabTarget(menu) {
  const data = (menu && await menu) || (window.A5Tabs ? await window.A5Tabs.load() : null)
  if (!data) return null
  const last = window.A5Tabs.lastTab()
  return last === data.account.id ? data.account : data.tabs.find((t) => t.id === last) || data.tabs[0] || data.account
}

// ------------------------------------------------------------------ the account tab: index + parts
// /conta/ is the index; /conta/#<part> opens one part. Phone: one or the other. Wide screen: both.
const D = {} // what the index and the parts show, loaded together
let $index, $pane, $title
let agentReqId = null // ?agent_request=<id> shows that request in the pane

const PARTS = {
  aparelhos: { ico: 'phone', color: 'off', title: () => T.myDevices, render: partMyDevices },
  // everyone with a browser has their own Face ID (08/11); a rehearsal's made-up resident has none
  faceid: { show: () => ME.admin || (ME.credential === 'browser' && !ME.rehearsal), ico: 'faceid', color: 'ok', title: () => T.faceId, render: partFaceId },
  pedidos: { admin: true, ico: 'inbox', color: 'sun', title: () => T.requests, render: partRequests },
  pessoas: { admin: true, ico: 'people', color: 'on', title: () => T.people, render: partPeople },
  grupos: { admin: true, ico: 'layers', color: 'gray', title: () => T.groups, render: partGroups },
  telas: { admin: true, ico: 'screen', color: 'off', title: () => T.pair.screens, render: partScreens },
  agentes: { admin: true, ico: 'robot', color: 'gray', title: () => T.agents.title, render: partAgents },
  pontes: { admin: true, ico: 'key', color: 'gray', title: () => T.bridges.title, render: partBridges },
  comandos: { admin: true, ico: 'power', color: 'gray', title: () => T.commands.title, render: partCommands },
  atalhos: { admin: true, ico: 'bolt', color: 'gray', title: () => T.shortcuts.title, render: partShortcuts },
  todos: { admin: true, ico: 'devices', color: 'gray', title: () => T.allDevices, render: partAllDevices },
  auditoria: { admin: true, ico: 'list', color: 'gray', title: () => T.audit, render: partAudit },
}
const YOU = ['aparelhos', 'faceid']
const HOUSE = ['pedidos', 'pessoas', 'grupos', 'telas', 'agentes', 'pontes', 'comandos', 'atalhos', 'todos', 'auditoria']
const allowed = (k) => PARTS[k] && (PARTS[k].show ? PARTS[k].show() : (!PARTS[k].admin || ME.admin))

async function loadData() {
  const get = (p) => rawApi('GET', p)
  // everything at once: each call is a trip to the database, none needs another's answer
  const admin = ME.admin ? Promise.all([
    get('/api/admin/people'), get('/api/admin/groups'), get('/api/admin/requests'), get('/api/admin/devices'),
    get('/api/admin/machines'), get('/api/me/shortcuts'), get('/api/admin/agents'), get('/api/admin/agent-requests'),
    get('/api/me/readkeys'),
  ]) : null
  if (admin) admin.catch(() => {}) // a failure is thrown below, where it is awaited
  const [devices, passkeys] = await Promise.all([
    get('/api/me/devices'),
    ME.credential === 'browser' && !ME.rehearsal ? get('/api/me/passkeys') : [],
  ])
  D.devices = devices
  D.passkeys = passkeys
  if (!admin) return
  const [people, groups, requests, all, machines, shortcuts, agents, agentReqs, readKeys] = await admin
  Object.assign(D, { people: people.filter((p) => p.kind !== 'screen'), screens: people.filter((p) => p.kind === 'screen'),
    groups, requests, all, machines, shortcuts, agents, agentReqs, readKeys })
}

// reload what the server knows and draw again (after every change)
async function refresh() {
  ME = await rawApi('GET', '/api/me')
  await loadData()
  renderAccount()
}

function accountShell() {
  if (document.body.classList.contains('account') && $index) return
  $title = el('h1', { class: 'account-title' })
  $index = el('nav', { class: 'index', 'aria-label': T.account })
  $pane = el('main', { class: 'pane' })
  BAND = ME.rehearsal ? 'in' : null
  setPage('account', el('div', { class: 'side' }, el('div', { class: 'account-top' }, houseArt(false), $title), $index), $pane)
  // the title is the tab selector too (Conta + arrow), except on a fixed screen
  if (ME.credential !== 'browser' || !window.A5Tabs) $title.replaceChildren(T.account)
  else { const b = el('button', { type: 'button', 'data-a5-tabs': true }, T.account); $title.replaceChildren(b); window.A5Tabs.mount(b) }
}

function currentPart() {
  const h = location.hash.slice(1)
  if (allowed(h)) return { part: h, chosen: true }
  if (agentReqId) return { part: 'agentes', chosen: true }
  return { part: ME.admin && D.requests && D.requests.length ? 'pedidos' : 'aparelhos', chosen: false }
}

let paneTouched = false // the admin typed or toggled in the open pane: a background refresh must not redraw it

function renderAccount() {
  accountShell()
  paneTouched = false
  const { part, chosen } = currentPart()
  const showPane = chosen || WIDE.matches
  document.body.classList.toggle('at-pane', chosen)
  renderIndex(showPane ? part : null)
  // writes here may need the portal's Face ID: options ready before any tap (house rule H2)
  if (!ME.view_as && !(part === 'agentes' && agentReqId) && (ME.admin || (showPane && part === 'faceid'))) pkKeep('')
  if (showPane && part === 'faceid' && ME.passkey_can_add) pkKeep('create')
  if (!showPane) { $pane.replaceChildren(); return }
  const p = PARTS[part]
  const top = (title, intro, extra) => el('div', { class: 'pane-top' },
    backLink(T.account, () => { agentReqId = null; history.pushState(null, '', ACCOUNT); renderAccount(); window.scrollTo(0, 0) }),
    el('h1', {}, el('span', {}, title), extra || null), intro ? el('p', {}, intro) : null)
  if (part === 'agentes' && agentReqId) return guarded(() => partAgentRequest(top, agentReqId))
  fill($pane, WIDE.matches ? alerts() : null, p.render(top))
}

function indexRow(key, small, end, current) {
  const p = PARTS[key]
  return el('a', { class: 'row', href: '#' + key, 'aria-current': current ? 'page' : null },
    el('span', { class: 'row-icon ' + p.color }, icon(p.ico)),
    el('span', { class: 'row-text' }, el('b', {}, p.title()), small ? el('small', {}, small) : null),
    el('span', { class: 'row-end' }, end != null ? end : null, icon('chev')))
}

function renderIndex(current) {
  const me = D.devices.find((d) => d.current)
  const groups = ME.groups || []
  const name = ME.rehearsal ? T.rehearsal.name : ME.person.name
  const profile = el('div', { class: 'card profile' }, avatar(name, null),
    el('div', {}, el('b', {}, name), el('small', {}, T.thisDeviceIs(me ? me.label || T.device : T.device)),
      el('div', { class: 'chips' }, groups.map((g) => el('span', { class: 'chip fill ' + (g.id === 'owner' ? 'sun' : 'ok') }, groupName(g))),
        ME.passkeys ? el('span', { class: 'chip fill ok' }, T.faceId) : null)))
  const rows = (keys) => el('div', { class: 'group' }, keys.filter(allowed).map((k) => indexRow(k, ...summary(k), k === current)))
  fill($index, profile, WIDE.matches ? null : alerts(),
    el('span', { class: 'section caps' }, T.you), rows(YOU),
    ME.admin ? [el('span', { class: 'section caps' }, T.house), rows(HOUSE)] : null,
    el('button', { type: 'button', class: 'logout', onclick: () => guarded(async () => { if (ME.rehearsal) return rehearsalSignOut(); await rawApi('POST', '/api/logout', {}); if (window.A5Tabs && window.A5Tabs.forget) window.A5Tabs.forget(); start() }) }, icon('logout'), T.nav.logout))
}

// the small line and the end (count or badge) of each index row
function summary(k) {
  const names = (list, n) => list.slice(0, n || 3).map((x) => x.name || x.label).join(' · ')
  const badge = (n) => n ? el('span', { class: 'badge' }, String(n)) : null
  switch (k) {
    case 'aparelhos': return [D.devices.map((d) => (d.label || T.device) + (d.current ? T.thisOne : '')).slice(0, 2).join(', '), String(D.devices.length)]
    case 'faceid': return [ME.passkeys ? T.passkeyShort(ME.passkeys) : T.noPasskeyShort, !ME.passkeys && ME.passkey_can_add ? badge('!') : null]
    case 'pedidos': return [D.requests.length ? T.requestsLine(D.requests.length) : T.noRequests, badge(D.requests.length)]
    case 'pessoas': return [names(D.people, 4), String(D.people.length)]
    case 'grupos': return [D.groups.map(groupName).join(' · '), null]
    case 'telas': return [names(D.screens) || T.pair.noScreens, String(D.screens.length)]
    case 'agentes': return [D.agentReqs.length ? T.agents.waiting(D.agentReqs.length) : names(D.agents.filter((a) => !a.revoked_at)) || T.agents.none, D.agentReqs.length ? badge(D.agentReqs.length) : null]
    case 'pontes': { const live = D.machines.filter((m) => !m.revoked_at); return [live.map((m) => m.label).slice(0, 3).join(' · ') || T.bridges.none, String(live.length)] }
    case 'comandos': return [ME.commands_off ? T.commands.offShort : T.commands.onShort, ME.commands_off ? el('span', { class: 'chip bad' }, T.commands.offTag) : null]
    case 'atalhos': { const live = D.shortcuts.keys.filter((x) => !x.revoked_at); return [live.map((x) => x.label).slice(0, 2).join(' · ') || T.shortcuts.none, String(live.length)] }
    case 'todos': return [T.allDevicesSub, String(D.all.length)]
    case 'auditoria': return [T.auditSub, null]
  }
  return [null, null]
}

// a tab's scheduled check (kind tab_watch, label "<tab>:<code>:<since>"): codes only, text from the locale
function watchAlert(a) {
  const [tab, code, ...rest] = String(a.label || '').split(':')
  const since = rest.join(':')
  return el('div', { class: 'alert' }, icon('alert'),
    el('div', {},
      el('b', {}, T.watchAlert[code] || T.watchAlertOther),
      `${tabLabels[tab] || tab}, ${T.watchSince} ${shortWhen(since || a.created_at)}.`,
      el('div', { class: 'btn-row' },
        btn(T.watchSeen, async () => { await api('POST', `/api/me/alerts/${a.id}/ack`, {}); await refresh() }, 'btn-sm'))))
}

function alerts() {
  return (ME.alerts || []).map((a) => a.kind === 'tab_watch' ? watchAlert(a) : el('div', { class: 'alert' }, icon(a.kind === 'device' ? 'faceid' : 'alert'),
    el('div', {},
      el('b', {}, (a.kind === 'bridge' ? T.bridgeAlert : a.kind === 'bridge_ip' ? T.bridgeIpAlert : a.kind === 'shortcut_place' ? T.shortcutPlaceAlert : a.kind === 'read_key_place' ? T.readKeys.placeAlert : a.kind === 'read_key_day' ? T.readKeys.dayAlert : a.kind === 'read_key_ip' ? T.readKeys.ipAlert : a.kind === 'agent_ip' ? T.agentIpAlert : a.kind === 'passkey' ? T.passkeyAlert : a.kind === 'resident_login' ? T.residentLoginAlert : T.newDevice(ME.person.name)).replace(/:\s*$/, '')),
      `${a.label || T.device}, ${shortWhen(a.created_at)}${a.place ? ', ' + city(a.place) : ''}${a.current ? T.thisDevice : ''}.`,
      el('div', { class: 'btn-row' },
        btn(T.itWasMe, async () => { await api('POST', `/api/me/alerts/${a.id}/ack`, {}); await refresh() }, 'btn-sm'),
        a.current || !a.live || a.kind !== 'device' ? null : btn(T.revoke, async () => { await api('DELETE', `/api/me/devices/${a.session_id}`); await refresh() }, 'btn-sm btn-danger'),
        // a resident's new device: sign it out from here (the owner's Face ID)
        a.kind === 'resident_login' && a.live ? btn(T.revoke, async () => { await api('DELETE', `/api/admin/devices/${a.session_id}`); await api('POST', `/api/me/alerts/${a.id}/ack`, {}); await refresh() }, 'btn-sm btn-danger') : null))))
}

// ---- parts
function deviceItem(d, owner, release) {
  const mine = d.current || d.id === ME.session_id
  return el('div', { class: 'item' },
    line(screenIcon(d.kind === 'screen' ? 'screen' : 'phone'), owner ? `${d.name} · ${d.label || T.device}` : d.label || T.device,
      T.devLine(when(d.created_at), d.place, when(d.last_used_at)),
      mine ? el('span', { class: 'chip gray' }, T.thisTag) : null,
      d.kind === 'screen' && owner ? el('span', { class: 'chip ok' }, T.pair.screenChip) : null),
    release || !mine ? el('div', { class: 'btn-row more' }, release,
      mine ? null : btn(T.disconnect, async () => {
        await api('DELETE', owner ? `/api/admin/devices/${d.id}` : `/api/me/devices/${d.id}`); await refresh()
      }, 'btn-sm btn-danger')) : null)
}

function partMyDevices(top) {
  return [top(T.myDevices, T.myDevicesIntro), el('div', { class: 'group' }, D.devices.map((d) => deviceItem(d, false)))]
}

function partAllDevices(top) {
  // (no "release" button since 08/11: a resident's new device acts at once)
  return [top(T.allDevices, T.allDevicesSub), el('div', { class: 'group' }, D.all.map((d) => deviceItem(d, true)))]
}

function partFaceId(top) {
  const add = async () => {
    await passkeyHere()
    toast(T.passkeyAdded); await refresh()
  }
  const mine = passkeyList(D.passkeys || [], (k) => api('DELETE', `/api/me/passkeys/${k.id}`))
  // a resident adds their own from a device past the 24 h hold (or released, or with an invite), up to 3
  if (!ME.admin) {
    const why = ME.passkey_limit ? T.passkeyLimit : ME.passkeys ? T.residentPasskeys : T.noPasskeyResident
    return [top(T.faceId, why),
      el('div', { class: 'card pad' }, el('div', { class: 'faceid-mark' }, icon('faceid')),
        ME.passkey_can_add ? btn(ME.passkeys ? T.addPasskeyAnother : T.addFaceIdHere, add, ME.passkeys ? 'btn-block' : 'btn-primary btn-block', 'plus') : null), mine]
  }
  return [top(T.faceId, ME.passkeys ? T.passkeyCount(ME.passkeys) : T.noPasskey),
    el('div', { class: 'card pad' }, el('div', { class: 'faceid-mark' }, icon('faceid')),
      btn(ME.passkeys ? T.addAnotherPasskey : T.addPasskeyHere, add, ME.passkeys ? 'btn-block' : 'btn-primary btn-block', 'plus')), mine]
}

// a person's passkeys, each with a remove button that asks twice
function passkeyList(keys, remove) {
  if (!keys.length) return null
  return el('div', { class: 'group' }, keys.map((k) => el('div', { class: 'item' },
    line(el('span', { class: 'row-icon ok' }, icon('faceid')), k.label || T.device, T.passkeyLine(shortWhen(k.created_at), k.last_used_at ? shortWhen(k.last_used_at) : null)),
    el('div', { class: 'btn-row' }, confirmButton(T.removePasskey, T.confirmRemovePasskey, async () => { await remove(k); toast(T.passkeyRemoved); await refresh() })))))
}

// /conta/?add_passkey=1&next=/<tab>/...: a tab sends here a person who has no Face ID yet. One tap
// (creating a passkey needs it), then back to the tab. Registering never happens inside a tab.
function addPasskeyView() {
  // only a tab's own path (query and hash as they came, decoded once by URLSearchParams); never
  // "//host", a backslash, a scheme or a control character
  const n = new URLSearchParams(location.search).get('next') || ''
  const next = /^\/[a-z][a-z0-9-]{0,30}\/[^\\\s\x00-\x1f]*$/.test(n) && !n.startsWith(ACCOUNT) ? n : null
  const back = () => location.assign(next || ACCOUNT)
  if (ME.credential !== 'browser' || ME.rehearsal || !ME.passkey_can_add) {
    const why = ME.passkey_limit ? T.passkeyLimit : T.genericError
    return cover([el('div', { class: 'faceid-mark' }, icon('faceid')), el('h1', {}, T.addFaceId.title), el('p', { class: 'sub' }, why),
      el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: back }, el('span', {}, T.back))])
  }
  pkKeep('create')
  if (ME.passkeys && !ME.passkey_invite) pkKeep('') // a second key asks Face ID first, on the same tap
  cover([
    el('div', { class: 'faceid-mark' }, icon('faceid')),
    el('h1', {}, T.addFaceId.title),
    el('p', { class: 'sub' }, T.addFaceId.why),
    el('button', { type: 'button', class: 'btn btn-primary btn-block', onclick: () => guarded(async () => {
      await passkeyHere()
      back()
    }) }, icon('faceid'), el('span', {}, T.addFaceId.confirm)),
    el('button', { type: 'button', class: 'back', onclick: back }, T.commandStepUp.later),
  ])
}

// people pick from the groups for people: groups made only for screens never show up here
const groupOptions = () => D.groups.filter((g) => !g.screens_only).map((g) => [g.id, groupName(g)])

function partRequests(top) {
  return [top(T.requests, T.requestsIntro), D.requests.length ? el('div', { class: 'group' }, D.requests.map((r) => {
    const name = textInput({ placeholder: T.name, maxlength: 40 })
    const gs = toggles(groupOptions(), ['residents'])
    return el('div', { class: 'item' },
      line(avatar(r.sender_known_as || '?', r.id), fmtPhone(r.sender_phone) + (r.sender_known_as ? ` (${r.sender_known_as})` : ''), T.reqLine(fmtPhone(r.typed_phone), r.device || '', shortWhen(r.created_at), r.code_valid)),
      el('div', { class: 'more' }, el('span', { class: 'chip ' + (r.why === 'new_number' ? 'ok' : 'warn') }, T.reqWhy[r.why] || r.why)),
      r.sender_person_id ? null : el('div', { class: 'edit' }, field(T.name, name), el('span', { class: 'caps' }, T.groups), gs),
      el('div', { class: 'btn-row' },
        btn(T.approve, async () => { await api('POST', `/api/admin/requests/${r.id}/approve`, { name: name.value, groups: picked(gs) }); await refresh() }, 'btn-sm btn-primary', 'check'),
        btn(T.refuse, async () => { await api('POST', `/api/admin/requests/${r.id}/refuse`, {}); await refresh() }, 'btn-sm btn-danger')))
  })) : el('div', { class: 'card pad muted' }, T.noRequests)]
}

function partPeople(top) {
  const list = el('div', { class: 'group' })
  const addItem = () => {
    const name = textInput({ placeholder: T.name, maxlength: 40 })
    const phone = textInput({ type: 'tel', placeholder: T.phoneWithArea })
    const gs = toggles(groupOptions(), ['residents'])
    const it = el('div', { class: 'item open' }, el('div', { class: 'edit' }, field(T.name, name), field(T.phoneWithArea, phone), el('span', { class: 'caps' }, T.groups), gs),
      el('div', { class: 'btn-row' }, btn(T.add, async () => { await api('POST', '/api/admin/people', { name: name.value, phone: phone.value, groups: picked(gs) }); await refresh() }, 'btn-sm btn-primary', 'check')))
    list.prepend(it); name.focus()
  }
  for (const p of D.people) {
    const it = el('div', { class: 'item' })
    let edit = null
    const head = el('button', { type: 'button', class: 'line line-btn', 'aria-expanded': 'false', onclick: () => {
      const open = !it.classList.contains('open')
      it.classList.toggle('open', open); head.setAttribute('aria-expanded', String(open))
      if (open && !edit) { edit = personEdit(p); it.append(edit) }
      if (edit) edit.hidden = !open
    } }, avatar(p.name, p.id), el('span', { class: 'row-text' }, el('b', {}, p.name),
      el('small', {}, fmtPhone(p.phone) + T.devicesCount(p.devices) + (p.status === 'blocked' ? T.blocked : ''))), icon('chev'))
    it.append(head, el('div', { class: 'more' }, p.groups.map((g) => el('span', { class: 'chip ' + (g === 'owner' ? 'sun' : 'gray') }, groupName(g)))))
    list.append(it)
  }
  return [top(T.people, T.peopleIntro, btn(T.add, addItem, 'btn-sm', 'plus')), list]
}

function personEdit(p) {
  const name = textInput({ value: p.name, maxlength: 40 })
  const gs = toggles(groupOptions(), p.groups)
  return el('div', { class: 'edit' }, field(T.name, name), el('span', { class: 'caps' }, T.groups), gs,
    el('div', { class: 'btn-row' },
      btn(T.save, async () => { await api('POST', `/api/admin/people/${p.id}`, { name: name.value, groups: picked(gs) }); toast(T.saved); await refresh() }, 'btn-sm btn-primary'),
      p.status === 'blocked'
        ? btn(T.unblock, async () => { await api('POST', `/api/admin/people/${p.id}`, { status: 'active' }); await refresh() }, 'btn-sm')
        : confirmButton(T.block, T.confirmBlock, async () => { await api('POST', `/api/admin/people/${p.id}`, { status: 'blocked' }); await refresh() }),
      p.status !== 'blocked' && p.id !== ME.person.id
        ? btn(T.invitePasskey, async () => { await api('POST', `/api/admin/people/${p.id}/passkey-invite`, {}); toast(T.inviteSent) }, 'btn-sm') : null),
    personPasskeys(p))
}

// the person's Face IDs, loaded when the person is opened; removing one asks for the owner's Face ID
function personPasskeys(p) {
  const box = el('div', { class: 'person-passkeys' })
  rawApi('GET', `/api/admin/people/${p.id}/passkeys`).then((keys) => {
    box.replaceChildren(el('span', { class: 'caps' }, T.faceId),
      passkeyList(keys, (k) => api('DELETE', `/api/admin/people/${p.id}/passkeys/${k.id}`)) || el('p', { class: 'muted' }, T.noPasskeyShort))
  }).catch(() => {})
  return box
}

function partGroups(top) {
  const tabs = [...new Set([...(ME.all_tabs || []), ...D.groups.flatMap((g) => g.tabs || [])])]
  const label = (t) => (tabLabels[t]) || t
  return [top(T.groups, T.groupsIntro), el('div', { class: 'group' }, D.groups.map((g) => {
    if (g.is_admin) return el('div', { class: 'item' }, line(el('span', { class: 'row-icon sun' }, icon('layers')), groupName(g), T.seesAll))
    // a tab that takes no screen credential: off and not clickable in a screens group, a note in a mixed one
    const noScreen = (t) => !(ME.screen_tabs || []).includes(t)
    const box = toggles(tabs.map((t) => [t, label(t)]), g.screens_only ? g.tabs.filter((t) => !noScreen(t)) : g.tabs)
    if (g.screens_only) for (const b of box.children) if (noScreen(b.dataset.v)) { b.disabled = true; b.title = T.notOnScreens; b.append(el('small', { class: 'toggle-note' }, ' · ' + T.notOnScreens)) }
    const hidden = g.screens_only ? g.tabs.filter(noScreen) : []
    const note = g.screens_only ? null : tabs.filter(noScreen).length ? el('small', { class: 'muted toggle-hint' }, T.screensSkip(tabs.filter(noScreen).map(label).join(', '))) : null
    return el('div', { class: 'item' }, line(el('span', { class: 'row-icon gray' }, icon('layers')), groupName(g), g.screens_only ? T.groupTabsScreens : T.groupTabs),
      el('div', { class: 'more' }, box, note, hidden.length ? el('small', { class: 'muted toggle-hint' }, T.screensDropped(hidden.map(label).join(', '))) : null, btn(T.save, async () => { await api('POST', `/api/admin/groups/${g.id}`, { tabs: picked(box) }); toast(T.saved); await refresh() }, 'btn-sm btn-primary')))
  }))]
}
let tabLabels = {}

function partScreens(top) {
  const paired = el('section', {}, el('span', { class: 'caps' }, T.screens.paired),
    D.screens.length ? el('div', { class: 'group' }, D.screens.map((s) => el('div', { class: 'item' },
      el('div', { class: 'line' }, screenIcon('screen'), el('span', { class: 'row-text' }, el('b', {}, s.name, ...(s.groups || []).map((g) => el('span', { class: 'chip ' + (g === 'owner-screens' ? 'sun' : 'gray') + ' group-chip' }, groupName(g)))),
        el('small', { class: 'with-chip' }, s.status === 'blocked' ? null : el('span', { class: 'chip ' + (s.devices ? 'ok' : 'warn') }, s.devices ? T.screens.onAir : T.screens.waitingTag),
          (s.devices ? T.screens.live : T.screens.idle) + (s.status === 'blocked' ? T.blocked : ''))),
        s.status === 'blocked'
          ? btn(T.unblock, async () => { await api('POST', `/api/admin/people/${s.id}`, { status: 'active' }); await refresh() }, 'btn-sm')
          : confirmButton(T.block, T.confirmBlock, async () => { await api('POST', `/api/admin/people/${s.id}`, { status: 'blocked' }); await refresh() }))))) : el('div', { class: 'card pad muted' }, T.pair.noScreens))

  // type the code shown on the screen (or arrive here from its QR): six boxes over a hidden input
  const code = el('input', { id: 'pair-code', inputmode: 'text', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', maxlength: 12, 'aria-label': T.pair.codePlaceholder, value: partScreens.code || '' })
  partScreens.code = ''
  const boxes = el('label', { class: 'code-boxes', for: 'pair-code' })
  const drawBoxes = () => {
    const v = code.value.toUpperCase().replace(/[^A-Z0-9]/g, '')
    boxes.replaceChildren(code, ...Array.from({ length: Math.max(6, v.length) }, (_, i) => el('span', { class: i === v.length ? 'cur' : '' }, v[i] || '')))
  }
  drawBoxes()
  const info = el('div')
  let chosen = ''
  const name = textInput({ placeholder: T.pair.screenName, maxlength: 40 })
  const seg = el('div', { class: 'seg', role: 'group' })
  const drawSeg = () => seg.replaceChildren(...[...D.screens.map((s) => [String(s.id), s.name]), ['', T.screens.new]].map(([v, l]) =>
    el('button', { type: 'button', 'aria-pressed': v === chosen ? 'true' : 'false', onclick: () => { chosen = v; name.hidden = !!v; drawSeg() } }, l)))
  drawSeg()
  let last = ''
  const lookup = async () => {
    const v = code.value.trim()
    if (v.replace(/[^A-Za-z0-9]/g, '').length < 6 || v === last) return
    last = v
    try {
      const p = await rawApi('GET', `/api/admin/pair?code=${encodeURIComponent(v)}`)
      const far = !p.same_ip
      info.replaceChildren(el('div', { class: 'screen-request' + (far ? ' far' : '') }, icon(far ? 'alert' : 'wifi'),
        el('div', {}, el('b', {}, T.screens.requestNow), T.pair.asking(p.label || T.device, city(p.place), shortWhen(p.created_at), p.ip),
          far ? el('p', {}, p.other_ip_refused ? T.pair.otherIpRefused(p.ip, p.admin_ip) : T.pair.otherIp(p.ip, p.admin_ip)) : null)))
    } catch (e) { info.replaceChildren(el('p', { class: 'muted small' }, e.message)) }
  }
  code.addEventListener('input', () => { drawBoxes(); code.focus(); guarded(lookup) })
  if (code.value) guarded(lookup)
  const pairCard = el('section', {}, el('span', { class: 'caps' }, T.screens.pairOne),
    el('div', { class: 'card pad' }, el('span', { class: 'caps code-caption' }, T.screens.codeCaption), boxes, info, D.screens.length ? seg : null, name,
      btn(T.pair.approve, async () => {
        await api('POST', '/api/admin/pair', chosen ? { code: code.value, screen: Number(chosen) } : { code: code.value, name: name.value })
        toast(T.pair.approved); await refresh()
      }, 'btn-primary btn-block pad-top', 'check')))
  return [top(T.pair.screens, T.screens.intro), el('div', { class: 'two-cols' }, paired, pairCard)]
}

function partAgents(top) {
  const label = textInput({ placeholder: T.agents.label, maxlength: 40 })
  const out = el('div')
  return [top(T.agents.title, T.agents.what),
    D.agentReqs.length ? [el('span', { class: 'caps' }, T.agents.requests), el('div', { class: 'group' }, D.agentReqs.map((r) => el('div', { class: 'item' },
      line(screenIcon('robot'), r.kind === 'pair' ? T.agentReq.pairTitle(r.name) : T.agentReq.changeTitle(r.name), `${r.agent || T.agentReq.anAgent} · ${shortWhen(r.created_at)}`,
        btn(T.agents.see, async () => { agentReqId = r.id; history.pushState(null, '', `${ACCOUNT}?agent_request=${r.id}`); renderAccount() }, 'btn-sm')))))] : null,
    el('span', { class: 'caps' }, T.agents.keys),
    D.agents.length ? el('div', { class: 'group' }, D.agents.map((a) => el('div', { class: 'item' },
      line(screenIcon('robot'), a.label + (a.revoked_at ? T.bridges.revoked : ''), T.bridges.line(when(a.created_at), when(a.last_used_at), a.last_ip),
        a.revoked_at ? null : btn(T.revoke, async () => { await api('DELETE', `/api/admin/agents/${a.id}`); await refresh() }, 'btn-sm btn-danger'))))) : el('div', { class: 'card pad muted' }, T.agents.none),
    el('span', { class: 'caps' }, T.agents.add),
    el('div', { class: 'card pad' }, label, btn(T.bridges.create, async () => {
      const r = await api('POST', '/api/admin/agents', { label: label.value })
      out.replaceChildren(keyOnce(T.agents.copyOnce, r.key))
    }, 'btn-primary btn-block pad-top', 'plus'), out)]
}

// what an agent asked (admin side, 1 tap + Face ID)
async function partAgentRequest(top, id) {
  const r = await rawApi('GET', `/api/admin/agent-requests/${id}`)
  const leave = () => { agentReqId = null; history.replaceState(null, '', ACCOUNT + '#agentes') }
  const groupLabel = (g) => (T.groupNames && T.groupNames[g]) || g
  const warn = (text) => el('div', { class: 'notice' }, icon('alert'), el('div', {}, text))
  pkKeep(`agent:${r.id}`) // the approval is the Face ID itself: options ready for the tap
  fill($pane,
    top(r.kind === 'pair' ? T.agentReq.pairTitle(r.name) : T.agentReq.changeTitle(r.name), T.agentReq.asked(r.agent || T.agentReq.anAgent, when(r.created_at))),
    el('div', { class: 'card pad' },
      r.kind === 'pair' ? el('p', {}, r.existing ? T.agentReq.existing(r.name) : T.agentReq.newScreen(r.name)) : null,
      r.group ? el('p', {}, T.agentReq.group(groupLabel(r.group), r.current_groups.map(groupLabel).join(', '))) : null,
      r.at_home ? null : warn(T.agentReq.notHome),
      r.unblock ? warn(T.agentReq.unblock) : null,
      r.kind === 'pair' && !r.claimed ? warn(T.agentReq.notOpened) : null,
      r.kind === 'pair' && r.claimed ? el('div', { class: 'screen-request' + (r.same_ip === false ? ' far' : '') }, icon(r.same_ip === false ? 'alert' : 'wifi'),
        el('div', {}, el('b', {}, T.screens.requestNow), T.agentReq.screen(r.screen_label || T.device, r.screen_place, r.screen_ip),
          r.same_ip === false ? el('p', {}, T.agentReq.otherIp(r.screen_ip, r.agent_ip)) : null)) : null,
      el('div', { class: 'btn-row pad-top' },
        el('button', { type: 'button', class: 'btn btn-primary', disabled: r.kind === 'pair' && !r.claimed, onclick: () => guarded(async () => {
          await passkeyCheck(`agent:${r.id}`)
          leave(); toast(r.kind === 'pair' ? T.agentReq.paired(r.name) : T.agentReq.changed(r.name)); await refresh()
        }) }, T.agentReq.approve),
        r.kind === 'pair' && !r.claimed ? btn(T.agentReq.reload, () => partAgentRequest(top, id), 'btn-ghost') : null,
        btn(T.refuse, async () => { await rawApi('POST', `/api/admin/agent-requests/${r.id}/refuse`, {}); leave(); toast(T.agentReq.refused); await refresh() }, 'btn-danger'))))
}

function partBridges(top) {
  const tabNames = [...(ME.all_tabs || []), ...(ME.bridge_only || [])]
  const tab = el('select', { class: 'text-input' }, tabNames.map((t) => el('option', { value: t }, tabLabels[t] || t)))
  const label = textInput({ placeholder: T.bridges.label, maxlength: 40 })
  const out = el('div')
  return [top(T.bridges.title, T.bridges.intro),
    D.machines.length ? el('div', { class: 'group' }, D.machines.map((m) => el('div', { class: 'item' },
      line(screenIcon('key'), `${tabLabels[m.tab] || m.tab} · ${m.label}${m.revoked_at ? T.bridges.revoked : ''}`, T.bridges.line(when(m.created_at), when(m.last_used_at), m.last_ip),
        m.revoked_at ? null : btn(T.revoke, async () => { await api('DELETE', `/api/admin/machines/${m.id}`); await refresh() }, 'btn-sm btn-danger'))))) : el('div', { class: 'card pad muted' }, T.bridges.none),
    tabNames.length ? [el('span', { class: 'caps' }, T.bridges.add), el('div', { class: 'card pad' }, field(T.bridges.tab, tab), field(T.bridges.machine, label),
      btn(T.bridges.create, async () => {
        const r = await api('POST', '/api/admin/machines', { tab: tab.value, label: label.value })
        out.replaceChildren(keyOnce(T.bridges.copyOnce, r.key))
      }, 'btn-primary btn-block pad-top', 'plus'), out)] : null]
}

// the brake: no command reaches the house while it is off
function partCommands(top) {
  return [top(T.commands.title, T.commands.intro),
    el('div', { class: 'card pad' },
      el('div', { class: ME.commands_off ? 'screen-request far' : 'screen-request' }, icon(ME.commands_off ? 'alert' : 'power'), el('div', {}, ME.commands_off ? T.commands.offNow : T.commands.onNow)),
      btn(ME.commands_off ? T.commands.turnOn : T.commands.turnOff, async () => { await api('POST', '/api/admin/commands', { off: !ME.commands_off }); await refresh() },
        (ME.commands_off ? 'btn-primary' : 'btn-danger') + ' btn-block pad-top'))]
}

// Shortcuts keys: one per device and shortcut, shown once
function partShortcuts(top) {
  const s = D.shortcuts
  const label = textInput({ placeholder: T.shortcuts.label, maxlength: 60 })
  const scope = toggles(s.available.map((a) => [`${a.tab}/${a.action}`, `${a.tab} · ${a.action}`]), [])
  const out = el('div')
  return [top(T.shortcuts.title, T.shortcuts.intro),
    s.keys.length ? el('div', { class: 'group' }, s.keys.map((k) => el('div', { class: 'item' },
      line(screenIcon('bolt'), k.label + (k.revoked_at ? T.shortcuts.revoked : ''), T.shortcuts.line(when(k.created_at), when(k.last_used_at), k.last_ip, k.last_place),
        k.revoked_at ? null : btn(T.revoke, async () => { await api('DELETE', `/api/me/shortcuts/${k.id}`); await refresh() }, 'btn-sm btn-danger')),
      el('div', { class: 'more' }, k.scope.map((x) => el('span', { class: 'chip gray' }, x.replace('/', ' · '))))))) : el('div', { class: 'card pad muted' }, T.shortcuts.none),
    s.available.length ? [el('span', { class: 'caps' }, T.shortcuts.add), el('div', { class: 'card pad' }, field(T.shortcuts.labelCaps, label), el('span', { class: 'caps' }, T.shortcuts.actions), scope,
      btn(T.shortcuts.create, async () => {
        const r = await api('POST', '/api/me/shortcuts', { label: label.value, scope: picked(scope) })
        out.replaceChildren(keyOnce(T.shortcuts.copyOnce, r.key))
      }, 'btn-primary btn-block pad-top', 'plus'), out)] : el('p', { class: 'muted small pad-top' }, T.shortcuts.noActions),
    readKeysPart()]
}

// Read keys (docs/READ_KEYS.md): an agent of the owner reads one tab's data, GET only; shown once
function readKeysPart() {
  const r = D.readKeys
  if (!r || (!r.keys.length && !r.available.length)) return null
  const live = r.keys.filter((k) => !k.revoked_at)
  const label = textInput({ placeholder: T.readKeys.label, maxlength: 60 })
  const tab = el('select', { class: 'text-input' }, r.available.map((a) => el('option', { value: a.tab }, a.label || a.tab)))
  const out = el('div')
  return [el('span', { class: 'caps' }, T.readKeys.title), el('p', { class: 'muted small' }, T.readKeys.intro(r.day_alert)),
    live.length ? el('div', { class: 'group' }, live.map((k) => el('div', { class: 'item' },
      line(screenIcon('key'), k.label, T.readKeys.line(k.tab, when(k.created_at), when(k.last_used_at), k.last_ip, k.today),
        btn(T.revoke, async () => { await api('DELETE', `/api/me/readkeys/${k.id}`); await refresh() }, 'btn-sm btn-danger'))))) : el('div', { class: 'card pad muted' }, T.readKeys.none),
    r.available.length ? el('div', { class: 'card pad' }, field(T.readKeys.labelCaps, label), r.available.length > 1 ? field(T.readKeys.tab, tab) : null,
      btn(T.readKeys.create, async () => {
        const k = await api('POST', '/api/me/readkeys', { label: label.value, tab: tab.value })
        out.replaceChildren(keyOnce(T.readKeys.copyOnce, k.key))
      }, 'btn-primary btn-block pad-top', 'plus'), out) : null]
}

function partAudit(top) {
  const list = el('div', { class: 'group audit' })
  const more = btn(T.showAudit, async () => {
    const rows = await rawApi('GET', '/api/admin/audit')
    list.replaceChildren(...rows.map((a) => el('div', { class: 'item' }, el('time', { datetime: a.at }, when(a.at)),
      el('span', {}, `${a.name || '-'} · ${a.strength || ''} · ${a.action}${a.target ? ' · ' + a.target : ''}${a.place ? ' · ' + a.place : ''}`))))
    more.remove()
  }, 'btn-block', 'list')
  return [top(T.audit, T.auditSub), more, list]
}

// ------------------------------------------------------------------ boot
async function account(q) {
  await loadData()
  if (window.A5Tabs) window.A5Tabs.load().then((d) => { if (d) { tabLabels = Object.fromEntries(d.tabs.map((t) => [t.id, t.label || t.id])); if ($index) renderAccount() } }).catch(() => {})
  if (q.get('pair') && ME.admin) {
    partScreens.code = q.get('pair').slice(0, 12)
    history.replaceState(null, '', ACCOUNT + '#telas')
  }
  renderAccount()
}

function loading() {
  setPage('loading', el('p', { class: 'muted loading-text' }, T.loading))
}

async function start() {
  endWait()
  $index = null
  const ticket = new URLSearchParams(location.hash.slice(1)).get('screen_ticket')
  if (ticket) return guarded(() => screenTicketView(ticket.slice(0, 64)))
  // "/" opens a tab: ask for the list together with the session, not after it
  const menu = !onAccount() && !location.search && window.A5Tabs ? window.A5Tabs.load() : null
  try {
    ME = await rawApi('GET', '/api/me')
  } catch (e) {
    ME = null
    if (e instanceof ApiError && e.status === 401) {
      if (window.A5Tabs && window.A5Tabs.forget) window.A5Tabs.forget()
      if (new URLSearchParams(location.search).get('screen') === '1') return guarded(pairScreenView)
      return loginView()
    }
    setPage('loading', el('p', { class: 'muted loading-text' }, T.offline))
    return
  }
  REHEARSAL = !!ME.rehearsal
  const q = new URLSearchParams(location.search)
  if (q.get('owner') === '1') {
    if (REHEARSAL) return backToOwner()
    history.replaceState(null, '', ACCOUNT)
  }
  if (!REHEARSAL) store.set(false)
  else if (store.get()) return rehearsalLogin()
  if (q.get('add_passkey') === '1') return addPasskeyView()
  const stepUp = q.get('step_up')
  if (stepUp && /^[a-z][a-z0-9-]{0,30}$/.test(stepUp)) return q.get('purpose') === 'command' ? commandStepUpView(stepUp) : stepUpView(stepUp)
  const agentReq = q.get('agent_request')
  if (agentReq && /^\d{1,12}$/.test(agentReq) && ME.admin) {
    if (!onAccount()) { location.replace(`${ACCOUNT}?agent_request=${agentReq}`); return }
    agentReqId = Number(agentReq)
  }
  const n = nextPath()
  if (n && ME.credential === 'screen') { location.href = n; return }
  if (!onAccount()) {
    // the pairing QR lands on "/?pair=": hand it to the account page
    if (q.get('pair') && ME.admin) { location.replace(`${ACCOUNT}?pair=${encodeURIComponent(q.get('pair').slice(0, 12))}`); return }
    return openLastTab(menu)
  }
  return guarded(() => account(q))
}

// New sign-in requests show up without a reload: poll lightly while the page is visible, and when it comes back.
const REQUESTS_POLL_MS = 12000
let pollingRequests = false
async function pollRequests() {
  if (pollingRequests || document.hidden || !$index || !ME || !ME.admin || !document.body.classList.contains('account')) return
  pollingRequests = true
  try {
    const fresh = await rawApi('GET', '/api/admin/requests', undefined, { timeout: 10e3 })
    const ids = (l) => l.map((r) => r.id).join(',')
    if (!Array.isArray(fresh) || ids(fresh) === ids(D.requests || [])) return
    D.requests = fresh
    const { part, chosen } = currentPart()
    const busy = paneTouched || ($pane && $pane.contains(document.activeElement) && /^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName))
    if (busy && part === 'pedidos') renderIndex(chosen || WIDE.matches ? part : null) // keep what is being typed; the list catches up on the next quiet poll
    else renderAccount()
  } catch (e) { /* offline or signed out: the next tick or the next action sorts it out */ } finally { pollingRequests = false }
}
setInterval(pollRequests, REQUESTS_POLL_MS)
document.addEventListener('visibilitychange', () => { if (!document.hidden) pollRequests() })
window.addEventListener('focus', pollRequests)
window.addEventListener('pageshow', pollRequests)
document.addEventListener('input', (e) => { if ($pane && $pane.contains(e.target)) paneTouched = true })
document.addEventListener('click', (e) => { if ($pane && $pane.contains(e.target) && e.target.closest('.toggles')) paneTouched = true })

window.addEventListener('hashchange', () => { if ($index && ME) { if (allowed(location.hash.slice(1))) agentReqId = null; renderAccount(); if (!WIDE.matches) window.scrollTo(0, 0) } })
window.addEventListener('popstate', () => { if ($index && ME) { const a = new URLSearchParams(location.search).get('agent_request'); agentReqId = a && /^\d{1,12}$/.test(a) ? Number(a) : null; renderAccount() } })
WIDE.addEventListener('change', () => { if ($index && ME) renderAccount() })

loading()
start()
