# dev.2 cedar-compatible kernel foundation

Base: cedar2025/sing-box testing, 2e665cb7e295949ba7c5536f9b7754f94ab78cee.
The immutable cedar-base branch retains that exact revision.
The deleted official-fork preview has been superseded. Its strict managed-user validation is reconstructed here independently of the wire protocol.

## Implemented

- Explicit managed mode, reject empty startup and invalid/duplicate identities or keys.
- Concurrent immutable user snapshots with stable identity mapping, atomic replacement and deny-all empty updates.
- No fallback to the shared PSK in managed lookups.
- Race and 2000-user authorization-map tests.
- Isolated dependency compatibility probe; committed go.mod/go.sum remain unchanged.

## Important boundaries

This package is an authorization foundation, not a registered Snell inbound. No network listeners, no protocol handshake, no live TCP/UDP revocation, no Xboard integration or billing. A successful lookup is not proof of wire authentication. The shared-PSK + UserKey scheme requires security review and independent client tests. The 2000-user test is only a map/identity test, not concurrent proxy throughput.

The cedar baseline requires sing v0.8.2. The candidate sing-snell revision 6dfe590430a8 requires a newer sing v0.9.7 pseudo-version; it may change transitive APIs. The probe is in a temporary checkout and does not update either committed dependency file. A pass is necessary but not sufficient. A failure must block runtime integration; review compiler errors and choose a compatible port or reconcile the cedar API changes on a newer base.

Preserve cedar's UpdatableInbound interface, connection tracking, and native protocol behavior. Do not release or deploy this branch. No runtime capability is advertised until integration and revocation tests pass.

## Dependency compatibility incident (2026-12-01)

Initial CI run 46590070636: managed-users passed, dependency-probe failed. Adding sing-snell selected sing v0.9.7 through Go MVS, while cedar kept sing-tun v0.8.3. In the older sing, freelru.Cache is an interface and NewSharded exists. In the newer sing, Cache is a struct with a New(capacity, hash, sharded) constructor. The old sing-tun route_direct.go therefore fails to compile.

The revised CI separately checks the unchanged cedar module graph and three isolated profiles: legacy-sing (force the old sing API), aligned-tun (update the known conflicting companion), and aligned-core (test the matched protocol-family dependency versions from official sing-box v1.14.6). The profiles are experiments, not approved dependencies. Every job remains strict: failures are not ignored. An unsuccessful candidate is useful evidence against that dependency route. A successful candidate only clears the selected compile gate, not runtime, security, or full protocol regression.

The committed go.mod/go.sum remain untouched. No runtime integration or release is authorized by a successful probe.

## Follow-up: all unpatched profiles rejected

Run 46591015936 passed managed-users and cedar-baseline, but all three dependency profiles failed. legacy-sing lacks N.ErrPacketTooBig; aligned-tun and aligned-core removed tun.DirectRouteContext and tun.DirectRouteDestination required by cedar. Do not treat these profiles as viable. Their script remains for historical reproduction; they are not rerun on every push.

The next strict CI candidate is legacy-backport: add the two exact upstream platform errno constants to a temporary copy of sing v0.8.2 and retain the original sing-tun. In addition to selected cedar package compilation, test actual Snell v4-client/v5-server and v6 TCP loopback with two authorized UserKeys on the same listener and missing/invalid credentials. No production module graph or listeners are changed. This is a compatibility candidate; runtime registration, safe updates, UDP, authenticated accounting, connection revocation, standard PSK authentication, real Surge/Mihomo clients and full builds are still outstanding.

## Deployment boundary

The intended product is Xboard-Node Snell Edition, running independently of cedar's official service: xboard-node-snell, /etc/xboard-node-snell/, xboard-node-snell.service, xbctl-snell, and version-pinned vcdog releases. Native protocol support does not imply replacing the 33 existing production nodes. Use separate bindings, ports, health endpoints, credentials and runtime state; no duplicate management of the same node or Machine. The standalone service/CLI and release pipeline are not implemented yet.

## Vectorised compatibility follow-up

Run 46592158453: cedar-baseline and managed-users passed; legacy-backport failed on N.VectorisedWriteCreator. Audited Snell v4/v5/v6 record, client, reuse and packet source; the packet paths additionally reference PacketBatchWriter and PacketBatchWriteCreator. Backport those three upstream interfaces and the minimal creator-dispatch implementation into a disposable sing v0.8.2 copy. Preserve the original fallback code and avoid newer recursive unwrapping. Add a dispatch behavior test and correct the loopback fixture's logical EOF and completion callback. This remains a candidate, not a successful production port. No changes to the tracked module graph, no release.
