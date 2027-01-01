#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
fixtures="$PWD/go-impl/interop"
# PORT_PLAN.md pins 0788b4dc:src. The identical tree is reachable from
# origin/main via 85a5ed2d2, even in clones without the local Go donor.
frozen_tree=27fb0be7ae9a51d74a3d598a3e77dc5992e1820e
baseline=d6ba390c848e77091c9781eb44a5d47a00c62105
if [[ $# == 0 ]]; then
  git fetch origin main
  candidate=$(git rev-parse origin/main)
else
  candidate=$(git rev-parse --verify --end-of-options "$1^{commit}")
fi

export GOEXPERIMENT=jsonv2 GOWORK=off GOFLAGS=-mod=readonly
go -C go-impl test -count=1 ./kernel ./issuer ./interop
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check_ts() (
  echo "Checking $1 at $2"
  mkdir "$work/$2"
  git archive --prefix=src/ "$3" | tar -xf - -C "$work/$2"
  cd "$work/$2/src"
  pnpm install --frozen-lockfile --ignore-scripts --reporter=append-only
  for suite in submissions derivation regional-derivation transforms; do
    cp "$fixtures/$suite.mts" services/authorization-server/
    node_modules/.bin/tsx "services/authorization-server/$suite.mts" "$1" "$fixtures"
  done
)
check_ts frozen "$frozen_tree" "$frozen_tree"
check_ts current "$baseline" "$baseline:src"
if [[ "$candidate" != "$baseline" ]]; then
  check_ts current "$candidate" "$candidate:src"
fi
