#!/usr/bin/env python3
"""Apply only the reviewed additions to a disposable sing v0.8.2 copy."""
import pathlib
import shutil
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: patch-sing.py COMPAT_SOURCE MODULE_COPY")
source = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2])
if not (dest / "go.mod").is_file():
    raise SystemExit("missing module copy")
for name in ("packet_errno_posix.go", "packet_errno_windows.go", "snell_vectorised.go", "snell_read_wait.go"):
    target = dest / "common" / "network" / name
    if target.exists():
        raise SystemExit(f"refusing to overwrite {target}")
    shutil.copyfile(source / name, target)
vectorised = dest / "common" / "bufio" / "vectorised.go"
old = vectorised.read_text()
anchor = "func CreateVectorisedWriter(writer any) (N.VectorisedWriter, bool) {\n"
dispatch = (
    "\tif vectorisedCreator, isVectorisedCreator := writer.(N.VectorisedWriteCreator); isVectorisedCreator {\n"
    "\t\treturn vectorisedCreator.CreateVectorisedWriter()\n"
    "\t}\n"
)
if old.count(anchor) != 1 or "N.VectorisedWriteCreator" in old:
    raise SystemExit("unexpected v0.8.2 vectorised writer implementation")
vectorised.write_text(old.replace(anchor, anchor + dispatch, 1))
# Do not copy the newer recursive upstream unwrapping path. It is not needed
# for this probe and could change accounting wrapper behavior in cedar.
