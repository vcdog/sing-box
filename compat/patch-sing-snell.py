#!/usr/bin/env python3
"""Patch exactly the pinned sing-snell revision in a disposable module copy."""
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
for version in ("snellv5", "snellv6"):
    path = root / version / "server.go"
    source = path.read_text()
    changes = [
        ('"sync"\n', '"sync"\n\t"sync/atomic"\n'),
        ('users map[string]U', 'users atomic.Pointer[map[string]U]'),
        ('Service: service, users: make(map[string]U)', 'Service: service'),
        ('\tif len(users) == 0 {\n\t\treturn snell.ErrNoUsers\n\t}\n', ''),
        ('s.users = userMap', 's.users.Store(&userMap)'),
        ('user, loaded := s.users[string(request.ClientID)]',
         'snapshot := s.users.Load()\n\tif snapshot == nil {\n\t\treturn nil, snell.ErrBadUserKey\n\t}\n\tuser, loaded := (*snapshot)[string(request.ClientID)]'),
    ]
    for old, new in changes:
        if source.count(old) != 1:
            raise SystemExit(f"unexpected upstream anchor in {version}: {old}")
        source = source.replace(old, new, 1)
    path.write_text(source)
