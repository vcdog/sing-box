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
copy_module github.com/sagernet/sing-snell@v0.0.0-20261125120456-6dfe590430a8 .snell-compat/sing-snell
python3 compat/sing-v0.8.2/patch-sing.py compat/sing-v0.8.2 .snell-compat/sing
python3 compat/patch-sing-snell.py .snell-compat/sing-snell
go mod edit -require=github.com/sagernet/sing-snell@v0.0.0-20261125120456-6dfe590430a8
go mod edit -replace="github.com/sagernet/sing=$PWD/.snell-compat/sing"
go mod edit -replace="github.com/sagernet/sing-snell=$PWD/.snell-compat/sing-snell"
go list -mod=mod -m github.com/sagernet/sing github.com/sagernet/sing-tun github.com/sagernet/sing-snell
