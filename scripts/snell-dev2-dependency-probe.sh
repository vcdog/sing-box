#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"
go mod edit -require=github.com/sagernet/sing-snell@v0.0.0-20261125120456-6dfe590430a8
cat > protocol/snell/dependency_probe_test.go <<'GO'
package snell

import (
    "testing"
    snellv5 "github.com/sagernet/sing-snell/snellv5"
    snellv6 "github.com/sagernet/sing-snell/snellv6"
)

func TestDependencyProbe(t *testing.T) {
    _ = snellv5.NewMultiService[string]
    _ = snellv6.NewMultiService[string]
}
GO
# Compile selected cedar adapter packages against the candidate module graph.
# This is a compatibility probe, not a runtime or full regression test.
go test -mod=mod -run '^TestDependencyProbe$' ./protocol/snell ./adapter/... ./common/uot ./common/listener ./protocol/anytls ./protocol/shadowsocks ./protocol/trojan
go list -m github.com/sagernet/sing github.com/sagernet/sing-snell
