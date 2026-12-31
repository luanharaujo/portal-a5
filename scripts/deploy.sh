#!/usr/bin/env bash
# Deploys portal-a5 with an API token scoped to the portal's own Cloudflare account.
# Never uses `wrangler login`: the OAuth session on this machine may belong to another account.
#
# Keychain items (macOS, generic passwords; service names below):
#   portal-a5-cloudflare          API token (Workers Scripts: Edit + D1: Edit, this account only)
#   portal-a5-robot-key          ROBOT_LOGIN_KEY ("pa5_robo_" + 32 random bytes)
#   portal-a5-owner-phone       OWNER_PHONE (digits, country code first)
#   github-webhook-actions      GITHUB_WEBHOOK_SECRET (optional; GitHub App webhook)
#   portal-a5-turnstile-secret   TURNSTILE_SECRET (scripts/turnstile_keys.sh stores it)
# The account id (not a secret, but kept out of git) comes from CLOUDFLARE_ACCOUNT_ID or from
# the git-ignored file .deploy.local (a line CLOUDFLARE_ACCOUNT_ID=<id>). The same file holds
# TURNSTILE_SITEKEY=<site key>, AUTH_CHECK_KIT=<local clone of the kit with the login check> and
# AGE_RECIPIENT_FILE=<file with the age public key(s) for the D1 backup>.
# Secrets go to wrangler through stdin only: never arguments, never files.
set -euo pipefail
cd "$(dirname "$0")/.."

# Only committed code goes out: refuse a dirty tree, and remember which commit was published.
git diff --quiet && git diff --cached --quiet && [ -z "$(git status --porcelain --untracked-files=normal)" ] \
  || { echo "working tree is not clean; commit first" >&2; exit 1; }
COMMIT="$(git rev-parse HEAD)"

# Never roll back by accident: every checkout and worktree shares one record (outside the tree)
# of the commit now live, and a deploy whose HEAD does not contain it is refused. Going back on
# purpose: PORTAL_A5_ROLLBACK=<that HEAD commit>. Deploys run from the main checkout only.
[ "$(git rev-parse --git-dir)" = "$(git rev-parse --git-common-dir)" ] \
  || { echo "deploy from the main checkout, not from a worktree" >&2; exit 1; }
STATE_DIR="$HOME/Library/Application Support/portal-a5"
LIVE_FILE="$STATE_DIR/live_commit"
mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
if [ -s "$LIVE_FILE" ]; then
  LIVE="$(head -1 "$LIVE_FILE")"
  if ! git merge-base --is-ancestor "$LIVE" "$COMMIT" 2>/dev/null && [ "${PORTAL_A5_ROLLBACK:-}" != "$COMMIT" ]; then
    echo "refused: the live commit ${LIVE:0:7} is not part of HEAD ${COMMIT:0:7}; this would roll the portal back." >&2
    echo "rebase on it, or roll back on purpose with PORTAL_A5_ROLLBACK=$COMMIT" >&2
    exit 1
  fi
fi

# Deploy with exactly what the lockfile says, never with whatever node_modules holds; no
# dependency install script runs.
npm ci --include=dev --ignore-scripts --no-audit --no-fund >/dev/null || { echo "npm ci failed; nothing deployed" >&2; exit 1; }

# The tab config lives outside git, so the commit check does not cover it: compare it with the
# config now live and refuse when a tab or a command would disappear or get looser (a lower
# level, screens or shortcuts turned on, a higher hourly limit, a shorter gap, a new credential
# or permission, a lighter entry), unless that is meant (PORTAL_A5_CONFIG_REMOVE=1).
LIVE_TABS="$STATE_DIR/live_tabs.json"
if [ -s "$LIVE_TABS" ] && ! cmp -s "$LIVE_TABS" .tabs.local.json; then
  changes="$(python3 - "$LIVE_TABS" .tabs.local.json <<'PY'
import json, sys
old, new = (json.load(open(f)) for f in sys.argv[1:3])
LEVEL = {"common": 0, "admin": 1, "sensitive": 2}
import re
DEFAULT_PER_HOUR = int(re.search(r"DEFAULT_PER_HOUR = (\d+)", open("src/commands.ts").read()).group(1))
def eff(v, f):
    # the value the portal applies (src/commands.ts parseSpec), oriented so that bigger = looser
    if f == "screens": return int(v.get("screens") is True and v.get("level") == "common")
    if f == "shortcut": return int(v.get("shortcut") is not False and v.get("level") != "sensitive")
    if f == "perHour": return v.get("perHour") or DEFAULT_PER_HOUR
    if f == "gap": return -((v.get("gap") or {}).get("seconds") or 0)
out = []
for t, o in old.items():
    n = new.get(t)
    if n is None: out.append(f"{t} removed"); continue
    if set(n.get("credentials", [])) - set(o.get("credentials", [])): out.append(f"{t} credentials")
    if set(n.get("allow", [])) - set(o.get("allow", [])): out.append(f"{t} allow")
    if o.get("entry") == "passkey" and n.get("entry") != "passkey": out.append(f"{t} entry")
    if o.get("entry") == "passkey" and n.get("entryHours", 0) > o.get("entryHours", 0): out.append(f"{t} entryHours")
    oc, nc = o.get("commands") or {}, n.get("commands") or {}
    for c, x in oc.items():
        y = nc.get(c)
        if y is None: out.append(f"{t}/{c} removed"); continue
        if LEVEL.get(y.get("level"), -1) < LEVEL.get(x.get("level"), -1): out.append(f"{t}/{c} level")
        for f in ("screens", "shortcut", "perHour", "gap"):
            if eff(y, f) > eff(x, f): out.append(f"{t}/{c} {f}")
        if json.dumps(y.get("params"), sort_keys=True) != json.dumps(x.get("params"), sort_keys=True): out.append(f"{t}/{c} params")
    # read keys: a new path, a higher hourly limit or a higher daily warning threshold is looser (docs/READ_KEYS.md)
    orr, nr = o.get("readKey"), n.get("readKey")
    if nr and (not orr or set(nr.get("paths", [])) - set(orr.get("paths", [])) or nr.get("perHour", 0) > orr.get("perHour", 0) or nr.get("dayAlert", 30) > orr.get("dayAlert", 30)): out.append(f"{t} readKey")
    # free text in write-only actions: turning textParams on for a tab that already exists opens a door
    if n.get("textParams") is True and o.get("textParams") is not True: out.append(f"{t} textParams")
print(", ".join(out))
PY
)" || { echo "refused: the tab config check failed (is .tabs.local.json valid JSON?)" >&2; exit 1; }
  echo "tab config differs from the live one"
  if [ -n "$changes" ] && [ "${PORTAL_A5_CONFIG_REMOVE:-}" != 1 ]; then
    echo "refused: this config removes or loosens: $changes; if that is meant, run again with PORTAL_A5_CONFIG_REMOVE=1" >&2
    exit 1
  fi
fi

# Login policy (.quality/auth.json), static rules: the checker comes from the kit at a pinned
# commit, never from its working tree. Any finding outside the baseline refuses the deploy.
CHECKER_COMMIT=9ca1677bd7f2b5c90172c0db9d5038812b87e1d4
local_value() { [ -f .deploy.local ] && sed -n "s/^$1=//p" .deploy.local | head -1 || true; }
KIT="${AUTH_CHECK_KIT:-$(local_value AUTH_CHECK_KIT)}"
[ -n "$KIT" ] || { echo "set AUTH_CHECK_KIT (env or .deploy.local)" >&2; exit 1; }
CHECK_DIR="$(mktemp -d)"
git -C "$KIT" show "$CHECKER_COMMIT:scripts/auth_check.py" > "$CHECK_DIR/auth_check.py" \
  || { echo "login check: commit ${CHECKER_COMMIT:0:7} not found in the kit" >&2; exit 1; }
python3 -I "$CHECK_DIR/auth_check.py" check --no-dynamic --repo luanharaujo/portal-a5 --root . > "$CHECK_DIR/auth.json" \
  || { echo "login check did not run; nothing deployed" >&2; exit 1; }
python3 -I - "$CHECK_DIR/auth.json" <<'PY' || { echo "refused: the login check failed" >&2; exit 1; }
import json, sys
r = json.load(open(sys.argv[1]))
for e in r["errors"]: print("login check error:", e, file=sys.stderr)
for f in r["findings"]: print("login check:", f["id"], f["where"], f["msg"], file=sys.stderr)
sys.exit(0 if r["declared"] is True and r["login"] is True and not r["errors"] and not r["findings"] else 1)
PY
rm -r "$CHECK_DIR"

kc() { security find-generic-password -s "$1" -w 2>/dev/null || { echo "missing Keychain item: $1" >&2; exit 1; }; }

export CLOUDFLARE_API_TOKEN="$(kc portal-a5-cloudflare)"
if [ -z "${CLOUDFLARE_ACCOUNT_ID:-}" ] && [ -f .deploy.local ]; then
  CLOUDFLARE_ACCOUNT_ID="$(sed -n 's/^CLOUDFLARE_ACCOUNT_ID=//p' .deploy.local)"
fi
[[ "${CLOUDFLARE_ACCOUNT_ID:-}" =~ ^[0-9a-f]{32}$ ]] || { echo "set CLOUDFLARE_ACCOUNT_ID (env or .deploy.local)" >&2; exit 1; }
export CLOUDFLARE_ACCOUNT_ID
TURNSTILE_SITEKEY="$(local_value TURNSTILE_SITEKEY)"
# the public test keys accept anything: real keys start with 0x
[[ "$TURNSTILE_SITEKEY" =~ ^0x[A-Za-z0-9_-]{16,100}$ ]] || { echo "set TURNSTILE_SITEKEY in .deploy.local (scripts/turnstile_keys.sh)" >&2; exit 1; }
[[ "$(kc portal-a5-turnstile-secret)" =~ ^0x[A-Za-z0-9_-]{16,100}$ ]] || { echo "Keychain item portal-a5-turnstile-secret is not a real Turnstile secret" >&2; exit 1; }
# asked with a made-up token: a good secret complains about the token only
answer="$(kc portal-a5-turnstile-secret | tr -d '\n' | curl -sS --max-time 20 --data-urlencode secret@- --data-urlencode response=deploy-check https://challenges.cloudflare.com/turnstile/v0/siteverify)"
grep -q 'invalid-input-response' <<<"$answer" && ! grep -q 'invalid-input-secret' <<<"$answer" \
  || { echo "Turnstile does not accept the secret in the Keychain; nothing deployed" >&2; exit 1; }
# keep wrangler away from any OAuth login stored in the user's global config
export XDG_CONFIG_HOME="$(mktemp -d)"
trap 'rm -rf "$XDG_CONFIG_HOME"' EXIT

# 1. the token must be valid and see exactly this one account
api() { curl -fsS -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" "https://api.cloudflare.com/client/v4/$1"; }
# account-owned token: verified under the account, not under /user
api "accounts/$CLOUDFLARE_ACCOUNT_ID/tokens/verify" | grep -q '"status":"active"' || { echo "token not active for this account" >&2; exit 1; }
accounts="$(api 'accounts?per_page=50' | python3 -c 'import json,sys; print(" ".join(a["id"] for a in json.load(sys.stdin)["result"]))')"
[ "$accounts" = "$CLOUDFLARE_ACCOUNT_ID" ] || { echo "token sees accounts [$accounts], expected only the portal account" >&2; exit 1; }

# 2. D1 database (created on first run); its id never goes into git
db_id() { npx wrangler d1 list --json | python3 -c 'import json,sys; print(next((d["uuid"] for d in json.load(sys.stdin) if d["name"]=="portal_a5"), ""))'; }
DB_ID="$(db_id)"
if [ -z "$DB_ID" ]; then npx wrangler d1 create portal_a5 >/dev/null; DB_ID="$(db_id)"; fi
[ -n "$DB_ID" ] || { echo "could not find or create D1 portal_a5" >&2; exit 1; }

# 3. deploy config = wrangler.toml + real ids + the tabs (all git-ignored). Tabs come from
# .tabs.local.json (see tabs.example.json): one service binding each, and the TABS variable the
# worker validates. No file = no tabs.
CFG=.wrangler.deploy.toml
python3 scripts/make_config.py .tabs.local.json "$DB_ID" "$CLOUDFLARE_ACCOUNT_ID" > "$CFG"

npx tsc --noEmit

# TURNSTILE_VERIFY_URL points the robot check at a stand-in and exists for local tests only:
# refused as a var in the config and as a Worker secret (a list that cannot be read also refuses).
! grep -q 'TURNSTILE_VERIFY_URL' "$CFG" || { echo "refused: TURNSTILE_VERIFY_URL in the deploy config" >&2; exit 1; }
npx wrangler secret list -c "$CFG" --format json \
  | python3 -I -c 'import json,sys; names=[s["name"] for s in json.load(sys.stdin)]; sys.exit(1 if not names or "TURNSTILE_VERIFY_URL" in names else 0)' \
  || { echo "refused: the Worker has a secret named TURNSTILE_VERIFY_URL, or its secrets could not be listed" >&2; exit 1; }

# 3b. pages: public/ copied to .deploy/public with a content version on every script and
# stylesheet URL in index.html, so the iOS Home Screen app never runs an old file kept under the
# same URL (scripts/build_assets.py). The list of versioned files is checked after the deploy.
mkdir -p .deploy
python3 scripts/build_assets.py public .deploy/public .deploy/assets_entry.txt > .deploy/assets.txt
sed -i '' 's|^directory = "./public"$|directory = "./.deploy/public"|' "$CFG"
grep -q '^directory = "./.deploy/public"$' "$CFG" || { echo "could not point assets to the build" >&2; exit 1; }

# 4. backup of the remote D1 before any migration. It holds personal data (names, numbers):
# exported straight into age (the plain SQL only passes through a FIFO, no bytes on disk),
# outside the repository, folder 700, file 600, out of Time Machine, never printed. The last 5
# are kept; older ones go to the macOS Trash. No recipient or no backup, no deploy.
command -v age >/dev/null || { echo "age is not installed (brew install age)" >&2; exit 1; }
AGE_RECIPIENT_FILE="${AGE_RECIPIENT_FILE:-$(local_value AGE_RECIPIENT_FILE)}"
AGE_RECIPIENT_FILE="${AGE_RECIPIENT_FILE/#\~/$HOME}"
[ -f "$AGE_RECIPIENT_FILE" ] && grep -q '^age1[0-9a-z]\{58\}$' "$AGE_RECIPIENT_FILE" \
  || { echo "set AGE_RECIPIENT_FILE in .deploy.local to a file with an age public key (age1...)" >&2; exit 1; }
BACKUPS="$HOME/Library/Application Support/portal-a5/backups"
mkdir -p "$BACKUPS" && chmod 700 "$BACKUPS"
tmutil addexclusion "$BACKUPS"
tmutil isexcluded "$BACKUPS" | grep -q '\[Excluded\]' || { echo "backup folder is not excluded from Time Machine" >&2; exit 1; }
BACKUP="$BACKUPS/portal_a5_$(date -u +%Y%m%dT%H%M%SZ)_${COMMIT:0:7}.sql.age"
PIPE_DIR="$(mktemp -d)"; chmod 700 "$PIPE_DIR"
mkfifo -m 600 "$PIPE_DIR/export.sql"
# an interrupted run leaves no FIFO and no partial copy to be counted among the 5
PARTIAL="$BACKUP"
READER=
trap '[ -z "$PARTIAL" ] || { [ -z "$READER" ] || { pkill -P "$READER"; kill "$READER"; wait "$READER"; } 2>/dev/null || true; rm -f "$PARTIAL"; }; rm -rf "$XDG_CONFIG_HOME" "$PIPE_DIR"' EXIT
backup_failed() { rm -f "$BACKUP"; rm -rf "$PIPE_DIR"; echo "$1; nothing deployed" >&2; exit 1; }
( umask 077
  perl -e 'while (<STDIN>) { $n++ if /CREATE TABLE/; print or die } close STDOUT or die; open F, ">", $ARGV[0] or die; print F $n + 0' \
    "$PIPE_DIR/count" < "$PIPE_DIR/export.sql" \
    | age -R "$AGE_RECIPIENT_FILE" -o "$BACKUP" ) &
READER=$!
if ! npx wrangler d1 export portal_a5 --remote --output "$PIPE_DIR/export.sql" -c "$CFG" >/dev/null 2>&1; then
  exec 3<>"$PIPE_DIR/export.sql"; exec 3>&- # unblock the reader if wrangler never opened the FIFO
  wait "$READER" || true
  backup_failed "D1 backup failed"
fi
wait "$READER" || backup_failed "D1 backup encryption failed"
created="$(cat "$PIPE_DIR/count" 2>/dev/null || echo 0)"
[ "$created" -gt 0 ] && [ -s "$BACKUP" ] || backup_failed "D1 backup is empty"
rm -rf "$PIPE_DIR"
chmod 600 "$BACKUP"
PARTIAL=
echo "D1 backup (age): $BACKUP"
ls -1t "$BACKUPS"/portal_a5_*.sql.age | tail -n +6 | while IFS= read -r old; do /usr/bin/trash "$old"; done

# Time Travel marker before the remote migration; holds destructive migrations until the owner OKs them
command -v d1_marco >/dev/null || { echo "d1_marco missing" >&2; exit 1; }
d1_marco antes portal_a5 --dir migrations -c "$CFG" --motivo "deploy $COMMIT" || exit 1
npx wrangler d1 migrations apply portal_a5 --remote -c "$CFG"
# before the code that needs them: without these two, sign-in and screen pairing answer 503
kc portal-a5-turnstile-secret | npx wrangler secret put TURNSTILE_SECRET -c "$CFG" >/dev/null
printf '%s' "$TURNSTILE_SITEKEY" | npx wrangler secret put TURNSTILE_SITEKEY -c "$CFG" >/dev/null
npx wrangler deploy -c "$CFG" | tee .deploy/last_deploy.txt
# the Worker changed: record what is live now, before anything else can fail
( umask 077; echo "$COMMIT" > "$LIVE_FILE"; cp .tabs.local.json "$LIVE_TABS" )
URL="$(grep -oE 'https://[a-z0-9.-]+\.workers\.dev' .deploy/last_deploy.txt | head -1)"
VERSION="$(sed -n 's/.*Current Version ID: *//p' .deploy/last_deploy.txt | head -1)"
[ -n "$URL" ] && [ -n "$VERSION" ] || { echo "deploy output without URL or version" >&2; exit 1; }

# 4b. proof that this deploy is the one being served. It runs before step 5 because every
# `secret put` creates and deploys another version.
# P1: the active deployment is the version this `wrangler deploy` printed, at 100%.
active() {
  npx wrangler deployments status --json -c "$CFG" | python3 -I -c '
import json, sys
v = json.load(sys.stdin)["versions"]
sys.exit(0 if len(v) == 1 and v[0]["version_id"] == sys.argv[1] and v[0]["percentage"] == 100 else 1)
' "$VERSION"
}
# P2: the public page, fetched without cache, names the new files and each one served is byte
# for byte the new one.
live() {
  local html path v got csp
  # the sign-in page carries exactly one Content-Security-Policy, the one that allows the widget
  csp="$(curl -fsS --max-time 20 -D - -o /dev/null -H 'Cache-Control: no-cache' "$URL/?fresh=$RANDOM" | grep -i '^content-security-policy:')" || return 1
  [ "$(grep -o 'default-src' <<<"$csp" | wc -l)" -eq 1 ] && grep -qF 'https://challenges.cloudflare.com' <<<"$csp" || return 1
  html="$(curl -fsS --max-time 20 -H 'Cache-Control: no-cache' "$URL/?fresh=$RANDOM")" || return 1
  while read -r path v; do
    grep -qF "$path?v=$v" <<<"$html" || return 1
    got="$(curl -fsS --max-time 20 -H 'Cache-Control: no-cache' "$URL$path?v=$v" | shasum -a 256 | cut -c1-12)" || return 1
    [ "$got" = "$v" ] || return 1
  done < .deploy/assets.txt
  # the Face ID page served in place at a tab's address (signed-in only): its files, byte for byte
  while read -r path v; do
    got="$(curl -fsS --max-time 20 -H 'Cache-Control: no-cache' "$URL$path?v=$v" | shasum -a 256 | cut -c1-12)" || return 1
    [ "$got" = "$v" ] || return 1
  done < .deploy/assets_entry.txt
}
# retried for about a minute (the edge may take a few seconds)
prove() {
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do "$1" && return 0; sleep 5; done
  "$1"
}
not_proven() {
  printf 'FAILED %s %s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$COMMIT" "$VERSION" "$1" >> .deploy/deployed.log
  echo "DEPLOYED BUT NOT CONFIRMED ($1): $2 ($VERSION at $COMMIT)." >&2
  echo "The version is already published and live_commit records it; roll back by hand if needed." >&2
  exit 1
}
prove_live() {
  prove active || not_proven P1 "the active deployment is not the version just published"
  prove live || not_proven P2 "the public page does not serve the new files"
}
prove_live

# 5. secrets through stdin
kc portal-a5-robot-key | grep -q '^pa5_robo_' || { echo "robot key must start with pa5_robo_" >&2; exit 1; }
kc portal-a5-robot-key | npx wrangler secret put ROBOT_LOGIN_KEY -c "$CFG" >/dev/null
kc portal-a5-owner-phone | npx wrangler secret put OWNER_PHONE -c "$CFG" >/dev/null
# GitHub App webhook secret (POST /_hooks/github); the route answers 503 until it is set
if security find-generic-password -s github-webhook-actions -w >/dev/null 2>&1; then
  kc github-webhook-actions | npx wrangler secret put GITHUB_WEBHOOK_SECRET -c "$CFG" >/dev/null
else
  echo "note: no Keychain item github-webhook-actions; /_hooks/github stays off" >&2
fi
# the secrets created newer versions: the public page must still serve the new files
prove live || not_proven P2 "the public page stopped serving the new files after the secrets"
printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$COMMIT" "$VERSION" >> .deploy/deployed.log

echo "live: portal-a5 at $COMMIT, version $VERSION; page and $(wc -l < .deploy/assets.txt | tr -d ' ') scripts/stylesheets checked without cache"
echo "if a phone still shows the old page: close the Home Screen app (swipe it away) and open it again"
