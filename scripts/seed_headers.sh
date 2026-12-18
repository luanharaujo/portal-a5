#!/bin/bash
# Prints the request headers of the seeded admin session (server-queries check; local fake data only).
printf '{"Cookie": "__Host-a5s=seed-session-token-%s"}\n' "$(printf 'x%.0s' $(seq 40))"
