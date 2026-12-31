# portal-a5

A small home portal on Cloudflare Workers, free plan. People sign in by sending a code over WhatsApp, and the portal decides who they are, which device they are on and which tabs they can open. Each tab is its own private Worker; the portal is the only public address.

There is no password and no SMS. The sign-in is inverted: the page shows a ready-made message, the person sends it from their own WhatsApp, and a reader on a machine at home reports which number sent it. Identity is the number WhatsApp proves, never the number typed on the page.

## Pieces

- `src/index.ts`: the Worker. API under `/api/*`, the reader's endpoint at `/robo/login`, tab router for `/<tab>/*`.
- `src/webauthn.ts`: passkey checks (ES256 only).
- `public/`: the page, served by Workers Static Assets from the same origin as the API.
- `migrations/`: D1 schema.
- `scripts/test_local.sh`: end-to-end test against `wrangler dev` with a fake reader and a software passkey.
- `scripts/deploy.sh`: deploy with an API token from the macOS Keychain.

## Sign-in flow

1. The page posts the typed number and a Turnstile token to `POST /api/login/start` and gets a one-time code (`A5-XXXX`, 10 minutes), a tab secret and a `wa.me` link with the exact phrase `Entrar no Portal A5: A5-XXXX`. Known and unknown numbers get the same answer. Asking again retires the code made by that same page (it sends the old secret as `previous`) and no other one.
2. The person sends the phrase. The reader matches the whole text and calls `POST /robo/login`.
3. The page polls `POST /api/login/status` with its secret. On `ok` the code is burned and the session cookie is set. A confirmed code can still be picked up for 10 minutes after the robot saw it, even past its own 10 minutes.

The page keeps the sign-in on its way (code, phrase and secret) in `localStorage` until it ends, so a reload, a tab the phone put to sleep or another tab of the portal carries on with it. Every status request has a 10-second deadline; a failed or unanswered one only delays the next; the page asks again as soon as it is back on screen (`visibilitychange`, `pageshow`, `focus`, `online`). Only an answer from the server ends the wait. Screen pairing waits the same way.

If the sender is not the number that was typed, or is unknown, nobody signs in: the code turns into a pending request and the owner approves or refuses it. Approving signs the waiting tab in as the sender.

Only SHA-256 hashes of codes, tab secrets and session tokens are stored.

### Reader contract

```
POST /robo/login
X-A5-Robot-Key: <ROBOT_LOGIN_KEY>
Content-Type: application/json

{"code": "A5-XXXX", "phone": "<digits, country code first>", "msg_id": "<message id>", "self_chat": false}
```

`self_chat: true` means the owner's own "message yourself" chat and is accepted only with the owner's number. Answers are always 200 with `{"ok": true, "device", "requested_at"}` or `{"ok": false, "reason"}`, plus `"repeated": true` when the code was already handled. `reason` is one of `invalid_code`, `awaiting_owner`, `blocked`, `sender_limit`, `total_limit`, `admin_limit`, `too_many_pending`. `admin_limit` also carries `retry_at`, the end of the 10-minute window; the page whose code it was shows that time and the code lives until 5 minutes after it. `device` is the device that asked for the code. Bad key: 401. The key opens these two routes and nothing else.

```
GET /robo/login/unpicked
X-A5-Robot-Key: <ROBOT_LOGIN_KEY>
```

Answers `{"unpicked": n, "newest": "<ISO time or null>"}`: codes the robot confirmed in the last day that no page picked up within 3 minutes. The reader's watchdog uses it to notice a page that stopped waiting.

Limits in the Worker, on top of whatever the reader does: 3 accepted calls per sender per hour and one sign-in every 10 minutes for admin numbers. A shared total of 30 per hour counts every other call; the one it never holds back is a live code sent from the number typed by a person who is already registered (or the owner) and not blocked. A number the portal does not know yet counts toward it.

### Robot filter

Anyone can type anyone's number, so the public sign-in routes never refuse by number.

- A Workers `ratelimits` binding per address runs before any database work and is the only rate refusal of the starts (`429 too_fast` with `Retry-After: 60`): 60 starts, 300 polls and 30 ticket claims a minute. Polls and claims also keep an hourly ceiling per address.
- `POST /api/login/start` and `POST /api/pair/start` need a Turnstile token, checked on the server (`success`, hostname, action; one use). Missing or refused: `403 challenge_failed`. No secret: `503 not_configured`. Cloudflare unreachable: `503 challenge_unavailable`.
- Past 5 starts an hour for a number, 20 for an address (10 for pairing), the answer only takes longer: half a second more each time, at most 4 seconds.
- Rate refusals, failed checks and attempts that reach an end (code or session issued, ticket claimed, code not found, used, refused, expired) log one `login_attempt` line with fixed words only (method, result, risk, reason). A poll still waiting or pending, a poll without a secret and a Worker without the owner number log nothing.
- The widget loads on `/` alone, the one page whose policy allows `challenges.cloudflare.com`. That origin is there for the widget only: no other script or frame may use it. `GET /api/challenge` serves the public site key.

The policy is declared in `.quality/auth.json`.

## Sessions: weak and strong

A WhatsApp sign-in gives a weak session: it can read everything its groups allow and disconnect its own devices. Admin writes (people, groups, pending requests, other people's devices) need a passkey check from the last 5 minutes on that session. A weak session can add a passkey only while the portal has none at all (the very first one, done with the owner in front of the screen), or with an invite a strong admin created for that person, valid 24 hours. Non-admins (residents) register their own: the first one from any of their sessions, another only after their own passkey check on the portal (or with an invite), at most three each; every registration and every new resident sign-in is an alert to the admins, and a key is removed in one tap (one's own after a passkey check, anyone's by a strong admin). A resident's passkey only serves the actions that ask for one (`passkey` in a tab's catalog, docs/COMMANDS.md) and never makes a session strong. Weak admin sessions also see phone numbers masked, and disconnecting any device other than the current one needs a passkey check. A pending request whose sender is an admin can never be approved: admins only sign in by typing and sending from their own number.

If the owner loses every passkey, delete the rows from `passkeys` in D1 with wrangler and register again.

Session cookie: `__Host-a5s`, `HttpOnly; Secure; SameSite=Lax`, 180 days, renewed on use. Lax and not Strict so a link opened from WhatsApp arrives signed in. Every non-GET request must carry `Origin` equal to the portal origin and `X-Portal: 1`; GET never changes state.

Every new device of an admin shows a banner on all their devices until it is confirmed with a passkey. The warning lives in its own table, so revoking that session does not make it go away.

## Groups and tabs

Two groups to start: `owner` (every tab, admin) and `residents` (the tabs the owner gives them, none at first). Which tabs exist and each one's policy are deploy configuration kept out of git (`tabs.example.json` shows the format). The owner's number lives in the `OWNER_PHONE` secret and joins `owner` on first sign-in.

A tab is a private Worker (no public address) that the portal calls over a service binding: `handle(request, identity)` over RPC for plain requests, `fetch` for WebSocket upgrades, `revoke(ref)` when a credential goes away. The portal checks the group and the tab's policy, strips cookies and portal headers on the way in, and on the way out drops cookies and puts its own CSP and per-tab `Permissions-Policy` on the answer, since the tab shares the portal's origin. Tabs can ask Face ID on every entry, write to the portal's audit with an `X-Tab-Audit` header, and receive house bridges at `/_bridge/<tab>` authenticated by a per-machine key. Fixed screens (TV, monitors) get their own accounts, paired by a code the owner approves. There is no home page: `/` opens the last tab used on that device, and every tab's title doubles as the tab selector (a shared script at `/_shell/tabs.js` fed by `GET /api/tabs`, with an optional pending count from each tab's `badge(identity)`). The account pages (devices, people and groups, audit, sign out) live at `/conta/`, listed as the last tab. The full contract is in [docs/TABS.md](docs/TABS.md).

A house agent with a `pa5_adm_` key can list, rename and disconnect screens, devices and machine keys, and prepare screen pairings, group changes and unblocks that an admin then approves with one Face ID: [docs/AGENT_KEYS.md](docs/AGENT_KEYS.md).

## Running locally

```
npm install
npm test          # migrations on a throwaway D1, wrangler dev on 127.0.0.1:8941, full flow, index check
```

Sign-in needs the robot check: `npm test` runs a stand-in siteverify on this machine (port 8951). With `npm run dev`, `.dev.vars` needs `TURNSTILE_SECRET`, `TURNSTILE_SITEKEY` and, for a stand-in, `TURNSTILE_VERIFY_URL` (accepted only for `127.0.0.1` or `localhost`); Cloudflare's public test keys answer another hostname and no action, so the portal refuses them.

Every query on a hot path must use an index; the test runs `EXPLAIN QUERY PLAN` on them and fails on a full scan. The free D1 plan caps rows read per day, so a scan on a busy table takes the site down until midnight UTC.

## Deploying

Create a Turnstile widget for the portal's hostname and store its keys once with `bash scripts/turnstile_keys.sh`. The deploy also needs `AGE_RECIPIENT_FILE=<path>` (age public key; the D1 backup taken before each deploy is encrypted with it and never written to disk in clear; restore with `age -d -i <private key> <file>.sql.age`, the private key is not kept in the repository) and `AUTH_CHECK_KIT=<path>` in `.deploy.local`. The latter is a local clone of the kit holding the login check, run at the commit pinned in `scripts/deploy.sh`. It refuses to publish when that check fails, when the keys are missing or look like test keys, or when `TURNSTILE_VERIFY_URL` (the local stand-in for tests) shows up in the config or among the Worker's secrets.

`npm run deploy` refuses a dirty working tree, logs the published commit in the git-ignored `.deploy/deployed.log`, reads the token, the account id, the reader key and the owner's number from the Keychain, checks that the token sees only the portal account, creates the D1 database on first run, applies migrations, deploys and sets the secrets through stdin. Account and database ids go into a git-ignored config, never into this repository.

## License

MIT
