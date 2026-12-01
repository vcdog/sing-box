#!/usr/bin/env bash
set -euo pipefail

# Backport only the missing upstream network error constant. Do not patch
# the global module cache, or replace the committed cedar go.mod/go.sum.
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
export GOWORK=off

sing_version=v0.8.2
snell_version=v0.0.0-20261125120456-6dfe590430a8

sing_dir=$(go mod download -json "github.com/sagernet/sing@$sing_version" |
    python3 -c 'import json, sys; d=json.load(sys.stdin); assert not d.get("Error"), d.get("Error"); print(d["Dir"])')
test -d "$sing_dir/common/network"
compat_dir="$tmp/.snell-compat/sing"
mkdir -p "$compat_dir"
cp -a "$sing_dir/." "$compat_dir/"
chmod -R u+w "$compat_dir"
for file in packet_errno_posix.go packet_errno_windows.go; do
    test ! -e "$compat_dir/common/network/$file"
    cp "compat/sing-v0.8.2/$file" "$compat_dir/common/network/$file"
done

go mod edit -require="github.com/sagernet/sing-snell@$snell_version"
go mod edit -replace="github.com/sagernet/sing=$compat_dir"
go version
go list -mod=mod -m github.com/sagernet/sing github.com/sagernet/sing-tun github.com/sagernet/sing-snell
cp scripts/testdata/snell_wire_test.go protocol/snell/wire_compat_test.go

# Verify actual v4-client/v5-server and v6-client/v6-server UserKey traffic
# over TCP loopback, including missing and invalid credentials.
go test -mod=mod -race -count=1 -timeout=90s -v ./protocol/snell

# Check cedar adapter/protocol compilation with the same module graph.
go test -mod=mod -count=1 -run '^$' ./adapter/... ./common/uot ./common/listener ./protocol/anytls ./protocol/shadowsocks ./protocol/trojan
printf 'Legacy sing backport passed wire and selected compile checks.\n'
