#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
binary=$(realpath "${1:?verified Mihomo binary required}")
test -x "$binary"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
bash scripts/snell-dev2-prepare-psk.sh
"$binary" -v
XB_MIHOMO_BINARY="$binary" go test -mod=mod -tags=xboard_snell_preview -count=1 -timeout=120s -v -run '^TestM4RealMihomoClient$' ./protocol/snell
