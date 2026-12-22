#!/usr/bin/env bash
# Prints needed=false only when a pull request changes nothing the mutants job can see: every changed
# path is on the list below. Anything else, an unknown path included, prints needed=true. Run on the
# pull request's merge commit, whose first parent is the target branch.
set -euo pipefail
needed() { echo "needed=$1"; echo "$2" >&2; exit 0; }
[ "${GITHUB_EVENT_NAME:-}" = pull_request ] || needed true "not a pull request"
git rev-parse -q --verify 'HEAD^2' >/dev/null || needed true "not a merge commit"
n=0
# --no-renames lists a moved file under its old and its new path.
while IFS= read -r -d '' path; do
  n=$((n + 1))
  case "$path" in
    # Tests read these two.
    docs/es-auth-events.md | docs/trusted-base.md) needed true "$path" ;;
    docs/*.md | artifacts/*.yaml | safety/*.yaml | README.md | LICENSE) ;;
    *) needed true "$path" ;;
  esac
done < <(git diff --no-renames --name-only -z 'HEAD^1' HEAD)
[ "$n" -gt 0 ] || needed true "no changed path found"
needed false "$n changed paths, none visible to the mutants job"
