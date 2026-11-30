#!/usr/bin/env bash
# Scan tracked, staged and untracked (non-ignored) files for keys and tokens.
# Prints file and line only, never the matched value.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

patterns=(
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  'AKIA[0-9A-Z]{16}'
  'gh[pousr]_[A-Za-z0-9]{36,}'
  'github_pat_[A-Za-z0-9_]{50,}'
  'xox[baprs]-[A-Za-z0-9-]{10,}'
  'sk-[A-Za-z0-9_-]{32,}'
  'AIza[0-9A-Za-z_-]{35}'
  '(api[_-]?key|secret|token|passw(or)?d)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9/+_=-]{20,}["'"'"']'
)

status=0
while IFS= read -r -d '' f; do
  [ -f "$f" ] || continue
  # Skip this script: it contains the patterns themselves.
  [ "$f" = "scripts/check-secrets.sh" ] && continue
  for p in "${patterns[@]}"; do
    if hits=$(grep -InE -e "$p" -- "$f" | cut -d: -f1 | sort -u | paste -sd, -) && [ -n "$hits" ]; then
      echo "check-secrets: possible secret in $f (line $hits)" >&2
      status=1
    fi
  done
done < <(git ls-files -co --exclude-standard -z)

if [ "$status" -eq 0 ]; then echo "check-secrets: ok"; fi
exit "$status"
