#!/usr/bin/env bash
# Fail if scan data, databases, logs, reports or captures are tracked or staged.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

bad=$(git ls-files -co --exclude-standard | grep -E \
  '(^|/)(data|reports|captures)/|\.(db|sqlite|sqlite3|log|pcap|pcapng|har)$|(^|/)\.env($|\.)' \
  | grep -vE '(^|/)\.env\.example$' || true)

if [ -n "$bad" ]; then
  echo "check-data: files that look like scan data or secrets are present:" >&2
  echo "$bad" | sed 's/^/  /' >&2
  exit 1
fi
echo "check-data: ok"
