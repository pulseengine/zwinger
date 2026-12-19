#!/usr/bin/env bash
# check-skips.sh SKIPPED_DIR ALLOWED_LIST: every test that recorded a skip (tests/linux.rs skipped())
# must be in the list, one per line with a reason: `test_name: reason`. Part of a test may follow the
# name in brackets. A listed test may also run.
set -euo pipefail
dir=$1 list=$2 bad=0
[ -s "$list" ] || { echo "::error::$list is missing or empty"; exit 1; }
if grep -vE '^(#.*|[a-z0-9_]+( \([a-z -]+\))?: .+)?$' "$list"; then
  echo "::error::$list: each line must be 'test_name: reason'"
  exit 1
fi
shopt -s nullglob
for f in "$dir"/*; do
  name=${f##*/}
  if grep -q "^$name: " "$list"; then
    echo "::notice title=Test skipped on this kernel::$(cat "$f")"
  else
    echo "::error title=Test skipped, not in $list::$(cat "$f")"
    bad=1
  fi
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- skipped: $(cat "$f")" >> "$GITHUB_STEP_SUMMARY"
done
exit "$bad"
