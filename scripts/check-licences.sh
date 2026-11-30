#!/usr/bin/env bash
# Every third-party Go module must be listed in scripts/licences.allow with an
# SPDX identifier compatible with Apache-2.0. Format: "<module> <SPDX>".
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

allowed_spdx='^(MIT|BSD-2-Clause|BSD-3-Clause|ISC|Apache-2\.0|MPL-2\.0)$'
status=0

mods=$(go list -m -f '{{if not .Main}}{{.Path}}{{end}}' all)
for m in $mods; do
  line=$(grep -E "^${m//./\\.} " scripts/licences.allow 2>/dev/null || true)
  if [ -z "$line" ]; then
    echo "check-licences: $m is not listed in scripts/licences.allow" >&2
    status=1
    continue
  fi
  spdx=${line##* }
  if ! [[ $spdx =~ $allowed_spdx ]]; then
    echo "check-licences: $m has licence $spdx, which is not compatible with Apache-2.0" >&2
    status=1
  fi
done

if [ -n "$mods" ]; then
  echo "Go modules:"; for m in $mods; do echo "  $m"; done
fi
if [ -d frontend ] && [ -f frontend/package.json ]; then
  echo "check-licences: frontend dependencies are checked by 'task check-licences' once the dashboard exists" >&2
fi
[ "$status" -eq 0 ] && echo "check-licences: ok"
exit "$status"
