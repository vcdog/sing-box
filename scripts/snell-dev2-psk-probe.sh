#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
bash scripts/snell-dev2-prepare-psk.sh
go test -mod=mod -race -count=1 -timeout=90s -v -run '^TestXboardLegacyBatchFallback$' github.com/sagernet/sing/common/bufio
go test -mod=mod -race -count=1 -timeout=90s -v github.com/sagernet/sing-snell/internal/multiuser
go test -mod=mod -race -count=1 -timeout=90s -v -run '^TestXboardReplay' github.com/sagernet/sing-snell/snellv6
go test -mod=mod -tags=xboard_snell_preview -race -short -count=1 -timeout=120s -v ./protocol/snell
go test -mod=mod -tags=xboard_snell_preview -run '^$' ./include ./adapter/... ./common/listener ./protocol/anytls ./protocol/shadowsocks ./protocol/trojan
