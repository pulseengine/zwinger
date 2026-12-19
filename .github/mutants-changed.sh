#!/usr/bin/env bash
# Usage: mutants-changed.sh BASE HEAD FILE...
# Runs cargo-mutants on the lines that changed between two commits in the named files. Fails on a
# missed or timed-out mutant, and when the number tested is not the number listed. With nothing to
# mutate it says "nothing to test", so that a green result is not read as a tested one.
set -euo pipefail
base="$1" head="$2"
shift 2
files=()
for f in "$@"; do files+=(-f "$f"); done
diff="$(mktemp "${TMPDIR:-/tmp}/mutants.XXXXXX")"
git diff --no-ext-diff --no-color --no-renames --src-prefix=a/ --dst-prefix=b/ "$base" "$head" > "$diff"
list="$(cargo mutants --list --in-diff "$diff" "${files[@]}")"
n="$(grep -c . <<< "$list" || true)"
if [ "$n" = 0 ]; then
  echo "::notice title=Mutants::nothing to test: no changed line in $* can be mutated"
  echo "**Mutants: nothing to test.** No changed line in $* can be mutated." >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 0
fi
cargo mutants --no-shuffle -j 2 --in-diff "$diff" "${files[@]}" | tee mutants.log
grep -Eq "^$n mutants? tested" mutants.log
echo "**Mutants: $n on changed lines, none missed.**" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
