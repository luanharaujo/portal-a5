#!/usr/bin/env bash
# Black-box end-to-end test of sign-in and database writes, over HTTP, against the real
# Worker in `wrangler dev --local` with a throwaway D1.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT="${PORT:-8945}"
BASE="http://127.0.0.1:$PORT"
VERIFY_PORT="${VERIFY_PORT:-$((PORT + 10))}"
WRANGLER=node_modules/.bin/wrangler
export CI=true WRANGLER_SEND_METRICS=false

if curl -s -o /dev/null --max-time 2 "$BASE/"; then
  echo "FAIL port $PORT is already in use" >&2
  exit 1
fi

TMP="$(mktemp -d)"
SERVER=""
cleanup() {
  if [ -n "$SERVER" ]; then
    # The server has its own process group, so workerd goes down with wrangler.
    kill -TERM -- "-$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Made-up secrets, valid only for this run.
OWNER_PHONE=5561900000001
ROBOT_LOGIN_KEY="pa5_robo_$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')"
printf 'ROBOT_LOGIN_KEY=%s\nOWNER_PHONE=%s\n' "$ROBOT_LOGIN_KEY" "$OWNER_PHONE" > "$TMP/env"
# The robot check asks a stand-in siteverify run by test_blind.mjs on this machine.
printf 'TURNSTILE_SECRET=test_secret\nTURNSTILE_SITEKEY=test_sitekey\nTURNSTILE_VERIFY_URL=http://127.0.0.1:%s/siteverify\n' "$VERIFY_PORT" >> "$TMP/env"

if ! "$WRANGLER" d1 migrations apply portal_a5 -c wrangler.toml --local --persist-to "$TMP/state" > "$TMP/migrate.log" 2>&1; then
  cat "$TMP/migrate.log" >&2
  echo "FAIL migrations" >&2
  exit 1
fi

set -m
"$WRANGLER" dev -c wrangler.toml --local --ip 127.0.0.1 --port "$PORT" \
  --persist-to "$TMP/state" --env-file "$TMP/env" > "$TMP/dev.log" 2>&1 < /dev/null &
SERVER=$!
set +m

ready=""
for _ in $(seq 1 120); do
  if ! kill -0 "$SERVER" 2>/dev/null; then break; fi
  if [ "$(curl -s -o /dev/null --max-time 2 -w '%{http_code}' "$BASE/api/me" || true)" = "401" ]; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ -z "$ready" ]; then
  cat "$TMP/dev.log" >&2
  echo "FAIL the worker did not start" >&2
  exit 1
fi

status=0
VERIFY_PORT="$VERIFY_PORT" BASE="$BASE" OWNER_PHONE="$OWNER_PHONE" ROBOT_LOGIN_KEY="$ROBOT_LOGIN_KEY" node scripts/test_blind.mjs || status=$?
if [ "$status" -ne 0 ]; then
  echo "--- wrangler dev log (tail) ---" >&2
  tail -n 60 "$TMP/dev.log" >&2
fi
exit "$status"
