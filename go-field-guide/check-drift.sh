#!/usr/bin/env bash
# Run from go-field-guide. Keep the Go branch's older src tree out of
# comparisons unless this change actually touched the reference or drafts.
set -euo pipefail
export GOWORK=off
base=${1:-}
reference=origin/main
drafts=origin/main
review=no
# First pushes, scheduled runs, and manual dispatches have no event base.
if [[ -z "$base" || "$base" =~ ^0+$ ]]; then
  base=$(git merge-base HEAD origin/main)
fi
for base in "$base" "$(git merge-base HEAD origin/main)"; do
  git rev-parse --verify --end-of-options "$base^{commit}" >/dev/null
  if ! git diff --quiet "$base" HEAD -- . ../go-impl ../src ':(top,glob)draft-*.md' ../conformance-manifest.json ../family-manifest.json ../candidate-gate.json; then review=yes; fi
  if ! git diff --quiet "$base" HEAD -- ../src; then reference=HEAD; fi
  if ! git diff --quiet "$base" HEAD -- ':(top,glob)draft-*.md' ../conformance-manifest.json ../family-manifest.json ../candidate-gate.json; then drafts=HEAD; fi
done
report=${RUNNER_TEMP:-${TMPDIR:-/tmp}}/guide-drift.json
go run . -drift -reference "$reference" -drafts "$drafts" > "$report"
node review-summary.cjs "$report" "$review"
