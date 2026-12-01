#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
bash scripts/snell-dev2-prepare-psk.sh
go version
nproc
go test -mod=mod -tags=xboard_snell_preview -c -o "$tmp/m4.test" ./protocol/snell
/usr/bin/time -v "$tmp/m4.test" -test.v -test.run '^TestM4PSK(Handshake|Parallel)Matrix$' -test.timeout=8m
