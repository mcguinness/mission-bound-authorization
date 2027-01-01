#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
fixtures="$PWD/go-impl/interop"
if [[ $# == 0 ]]; then git fetch origin main; fi
current=$(git rev-parse --verify --end-of-options "${1:-origin/main}^{commit}")
frozen=27fb0be7ae9a51d74a3d598a3e77dc5992e1820e # 0788b4dc1:src
export GOEXPERIMENT=jsonv2 GOWORK=off GOFLAGS=-mod=readonly
go -C go-impl test -count=1 -v ./interop ./issuer -run '^TestRegional(Derivation|Submission)$'
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check_ts() (
  echo "Checking $1 at $2"
  mkdir "$work/$1"
  git archive --prefix=src/ "$2" | tar -xf - -C "$work/$1"
  cd "$work/$1/src"
  pnpm install --frozen-lockfile --ignore-scripts --reporter=append-only
  cp "$fixtures/derivation.mts" services/authorization-server/
  node --import tsx services/authorization-server/derivation.mts "$fixtures"
)
check_ts frozen "$frozen"
check_ts current "$current:src"
