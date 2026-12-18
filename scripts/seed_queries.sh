#!/bin/bash
# Leaves exactly N rows in every list of the local dev database (server-queries check of the web-quality-kit).
# usage: seed_queries.sh <n> <tmp>   (the local D1 state lives in <tmp>/state, the same --persist-to as the server)
# The schema is applied straight into the local D1 file, in order, once.
set -euo pipefail
cd "$(dirname "$0")/.."
./node_modules/.bin/wrangler d1 execute DB --local --persist-to "$2/state" --command "SELECT 1" >/dev/null </dev/null
python3 -I scripts/seed_queries.py "$1" "$2/state/v3/d1/miniflare-D1DatabaseObject"
