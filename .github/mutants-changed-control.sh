#!/usr/bin/env bash
# Shows that mutants-changed.sh can fail: in a small crate, a change with a test that checks
# nothing must be refused, the same change with a real test must pass, and a change to a document
# must say that there was nothing to test.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/mutants-changed.sh"
dir="$(mktemp -d "${TMPDIR:-/tmp}/mutants-control.XXXXXX")"
cd "$dir"
export GIT_AUTHOR_NAME=control GIT_AUTHOR_EMAIL=control@invalid
export GIT_COMMITTER_NAME=control GIT_COMMITTER_EMAIL=control@invalid GITHUB_STEP_SUMMARY=/dev/null
commit() { git add -A && git commit -q -m "$1"; }
crate() {
  printf 'pub fn over(a: u32) -> bool {\n    a > 10\n}\n\n#[test]\nfn t() {\n    %s\n}\n' "$1" > src/lib.rs
}
# Runs the script on the last commit; want: its exit status, and a text its output must hold.
try() {
  local rc=0
  "$script" HEAD^ HEAD src/lib.rs > out 2>&1 || rc=$?
  if [ "$rc" != "$1" ] || ! grep -Eq "$2" out; then
    cat out
    echo "control failed: $3: exit $rc, expected $1 and /$2/"
    exit 1
  fi
  echo "control ok: $3"
}
git init -q .
printf 'target\nmutants.*\nout\n' > .gitignore
printf '[package]\nname = "control"\nversion = "0.0.0"\nedition = "2021"\n' > Cargo.toml
mkdir src
echo '// empty' > src/lib.rs
commit base
crate 'over(20);'
commit weak
try 2 '[1-9][0-9]* missed' "a test that checks nothing is refused"
git reset -q --hard HEAD^
crate 'assert!(over(11) && !over(10) && !over(9));'
commit real
try 0 '[1-9][0-9]* caught' "a real test passes"
echo text > README.md
commit document
try 0 'nothing to test' "a document says nothing to test"
