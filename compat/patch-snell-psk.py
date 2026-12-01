#!/usr/bin/env python3
"""Lifecycle and resource bounds for the exact pinned reF1nd/sing-snell."""
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
for version in ("snellv5", "snellv6"):
    path = root / version / "server.go"
    old = path.read_text()
    anchor = "\tif len(users) == 0 {\n\t\treturn snell.ErrNoUsers\n\t}\n"
    if old.count(anchor) != 1:
        raise SystemExit(f"unexpected empty-update anchor: {version}")
    path.write_text(old.replace(anchor, "\tif len(users) == 0 {\n\t\ts.state.Store(nil)\n\t\treturn nil\n\t}\n", 1))

# Hold the process-wide scan slot until actual KDF work finishes, even if
# a transport closes. Do not change the KDF, cipher, or protocol framing.
path = root / "internal" / "multiuser" / "authenticator.go"
old = path.read_text()
anchor = "var errNoMatchingPSK = "
if old.count(anchor) != 1:
    raise SystemExit("unexpected authenticator anchor")
old = old.replace(anchor, "var scanSlots = make(chan struct{}, 4)\nvar errScanBusy = errors.New(\"snell: authentication capacity exhausted\")\n\n" + anchor, 1)
anchor = "\tvar zero T\n\n\tsnapshot := a.ranking.Load()"
if old.count(anchor) != 1:
    raise SystemExit("unexpected scan anchor")
old = old.replace(anchor, "\tvar zero T\n\tselect {\n\tcase scanSlots <- struct{}{}:\n\t\tdefer func() { <-scanSlots }()\n\tdefault:\n\t\treturn nil, -1, zero, errScanBusy\n\t}\n\n\tsnapshot := a.ranking.Load()", 1)
path.write_text(old)
