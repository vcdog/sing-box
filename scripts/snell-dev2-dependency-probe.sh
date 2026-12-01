#!/usr/bin/env bash
set -euo pipefail

profile=${1:-legacy-sing}
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$root" archive HEAD | tar -x -C "$tmp"
cd "$tmp"

# Each profile has its own disposable module graph. Never write go.mod or
# go.sum in the working tree or use a floating/latest dependency.
export GOWORK=off
snell_version=v0.0.0-20261125120456-6dfe590430a8
go mod edit -require="github.com/sagernet/sing-snell@$snell_version"

case "$profile" in
  legacy-sing)
    # Test whether the Snell library actually compiles on the cedar API.
    # A replace is required: a lower require alone does not override Go MVS.
    go mod edit -replace=github.com/sagernet/sing=github.com/sagernet/sing@v0.8.2
    ;;
  aligned-tun)
    # Test the minimum known conflicting companion together with the exact
    # sing version selected by sing-snell. The rest of cedar stays unchanged.
    go mod edit \
      -require=github.com/sagernet/sing@v0.9.7-0.20261124055526-8badbba80825 \
      -require=github.com/sagernet/sing-tun@v0.9.7-0.20261126024553-adc31e26d330
    ;;
  aligned-core)
    # Candidate protocol-family versions from SagerNet/sing-box v1.14.6.
    # This is a compatibility experiment, NOT a proposed production upgrade.
    go mod edit \
      -require=github.com/sagernet/sing@v0.9.7-0.20261127131305-db09250ecaed \
      -require=github.com/sagernet/sing-tun@v0.9.7-0.20261126024553-adc31e26d330 \
      -require=github.com/sagernet/sing-mux@v0.3.10-0.20261125130604-6c5b46f55eeb \
      -require=github.com/sagernet/sing-quic@v0.7.2-0.20261126024618-6fa4bb84d0bd \
      -require=github.com/sagernet/sing-shadowsocks@v0.2.9-0.20260929204512-65740e0f0e3e \
      -require=github.com/sagernet/sing-shadowsocks2@v0.2.2-0.20261110092058-52ade8ab7e95 \
      -require=github.com/sagernet/sing-shadowtls@v0.2.2-0.20261125124310-5028b2558ebf \
      -require=github.com/sagernet/sing-vmess@v0.2.9-0.20261124075649-4acc92a6f6c6 \
      -require=github.com/sagernet/quic-go@v0.61.0-sing-box-mod.15
    ;;
  *)
    echo "Unknown compatibility profile: $profile" >&2
    exit 2
    ;;
esac

printf 'Compatibility profile: %s\n' "$profile"
go version
# Print the selected graph before compiling so failed candidates are diagnosable.
go list -mod=mod -m github.com/sagernet/sing github.com/sagernet/sing-snell github.com/sagernet/sing-tun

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

# Run the Snell compile test separately, then compile the selected cedar
# adapter and protocol packages. No candidate passes if either stage fails.
go test -mod=mod -count=1 -run '^TestDependencyProbe$' ./protocol/snell
go test -mod=mod -count=1 -run '^$' ./adapter/... ./common/uot ./common/listener ./protocol/anytls ./protocol/shadowsocks ./protocol/trojan
printf 'Compatibility profile %s passed selected compile checks.\n' "$profile"
