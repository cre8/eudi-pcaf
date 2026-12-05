#!/usr/bin/env bash
# Checks that every commit in a range carries a Developer Certificate of Origin sign-off (CONTRIBUTING.md#licence): a
# `Signed-off-by` trailer with the commit author's email address. Merge commits and commits by GitHub bots
# (`...[bot]@users.noreply.github.com`) are skipped.
#
#   scripts/dco-check.sh [<base>] [<head>]      default: origin/main HEAD
#
# With DCO_FORMAT=github, each failing commit is also reported as a GitHub Actions error annotation.
set -euo pipefail

base=${1:-origin/main}
head=${2:-HEAD}
failed=0
checked=0

while IFS= read -r sha; do
  author_email=$(git log -1 --format='%ae' "$sha")
  subject=$(git log -1 --format='%s' "$sha")
  case "$author_email" in
    *'[bot]@users.noreply.github.com') continue ;;
  esac
  checked=$((checked + 1))
  signoffs=$(git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$sha")
  if grep -qiF "<$author_email>" <<<"$signoffs"; then
    continue
  fi
  failed=$((failed + 1))
  if [ -z "$signoffs" ]; then
    reason='no Signed-off-by line'
  else
    reason="no Signed-off-by line with the author's email address <$author_email>"
  fi
  echo "${sha:0:7} $subject: $reason"
  if [ "${DCO_FORMAT:-}" = github ]; then
    echo "::error title=DCO sign-off missing::${sha:0:7} \"$subject\": $reason"
  fi
done < <(git rev-list --no-merges "$base..$head")

if [ "$failed" -gt 0 ]; then
  echo
  echo "$failed of $checked commits are not signed off. Sign them off with"
  echo "  git rebase --signoff $base"
  echo "and push the branch again with git push --force-with-lease (CONTRIBUTING.md#licence)."
  exit 1
fi
echo "All $checked commits are signed off."
