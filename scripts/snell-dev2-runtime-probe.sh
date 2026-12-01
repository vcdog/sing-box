#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
bash scripts/snell-dev2-prepare-runtime.sh
go test -mod=mod -tags=xboard_snell_preview -race -count=1 -timeout=120s -v ./protocol/snell
go test -mod=mod -tags=xboard_snell_preview -run '^$' ./include ./adapter/... ./common/listener
