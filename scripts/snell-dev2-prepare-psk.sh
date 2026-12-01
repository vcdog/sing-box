#!/usr/bin/env bash
set -euo pipefail
# Prepare a disposable checkout only. The caller must create it from a
# pinned Git archive; never invoke in the source repository or production.
test -f go.mod
test -f compat/sing-v0.8.2/patch-sing.py
test ! -e .git
test ! -e .snell-compat
export GOWORK=off
mkdir .snell-compat
copy_module() {
    local spec=$1 target=$2 source
    source=$(go mod download -json "$spec" |
        python3 -c 'import json,sys; d=json.load(sys.stdin); assert not d.get("Error"), d.get("Error"); print(d["Dir"])')
    mkdir "$target"
    cp -a "$source/." "$target/"
    chmod -R u+w "$target"
}
copy_module github.com/sagernet/sing@v0.8.2 .snell-compat/sing
copy_module github.com/reF1nd/sing-snell@v0.0.0-20260927103919-96ee7c6bc2e1 .snell-compat/sing-snell
python3 compat/sing-v0.8.2/patch-sing.py compat/sing-v0.8.2 .snell-compat/sing
test ! -e .snell-compat/sing/common/bufio/snell_packet_batch.go
cp compat/sing-v0.8.2/snell_packet_batch.go .snell-compat/sing/common/bufio/
cp scripts/testdata/psk_batch_fallback_test.go .snell-compat/sing/common/bufio/xboard_batch_fallback_test.go
python3 compat/patch-snell-psk.py .snell-compat/sing-snell
cp compat/snell-psk/xboard_replay.go .snell-compat/sing-snell/snellv6/
cp scripts/testdata/psk_replay_guard_test.go .snell-compat/sing-snell/snellv6/xboard_replay_test.go
cp scripts/testdata/psk_scan_bound_test.go .snell-compat/sing-snell/internal/multiuser/xboard_scan_bound_test.go
go mod edit -require=github.com/sagernet/sing-snell@v0.0.0-20260904135315-bc5a12ac736f
go mod edit -replace="github.com/sagernet/sing=$PWD/.snell-compat/sing"
go mod edit -replace="github.com/sagernet/sing-snell=$PWD/.snell-compat/sing-snell"
go list -mod=mod -m github.com/sagernet/sing github.com/sagernet/sing-tun github.com/sagernet/sing-snell
