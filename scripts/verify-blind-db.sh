#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${1:-sync-server.db}"
shift || true

if [[ ! -f "$DB_PATH" ]]; then
  echo "ERROR: database file not found: $DB_PATH" >&2
  exit 1
fi

MARKERS=("$@")
if [[ ${#MARKERS[@]} -eq 0 ]]; then
  MARKERS=("SECRET_NOTE_TITLE" "SECRET_NOTE_BODY" "title_plain" "body_plain")
fi

FAILED=0
for marker in "${MARKERS[@]}"; do
  if grep -aFq "$marker" "$DB_PATH"; then
    echo "FAIL: found plaintext marker '$marker' in $DB_PATH" >&2
    FAILED=1
  fi
done

if [[ $FAILED -eq 0 ]]; then
  echo "OK: no plaintext markers found in $DB_PATH"
fi
exit $FAILED
