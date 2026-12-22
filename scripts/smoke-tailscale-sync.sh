#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:8080}"
echo "Checking sync-server health at ${BASE_URL}/healthz ..."
curl -fsS "${BASE_URL}/healthz"
echo
echo "OK: sync-server responded."
