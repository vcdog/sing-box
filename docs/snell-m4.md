# M4 initial safety and performance candidate

Pinned green PSK baseline: 6328da7. Separate feature/snell-m4-dev2 branch. No release or production bind.

v6 independent PSK adds an authenticated first-record salt digest cache, shared across user updates. Two five-minute generations, max 65,536 entries per generation, fail closed at capacity. No cipher, KDF or framing changes. History is lost on restart and expires after one to two windows; distributed replay prevention and production sizing are not solved. Reject duplicates after authentication and before routing, including after ACL changes. The test also attempts a fresh short fragmented v6 request. Any failure is a blocker, not ignored.

The handshake admission test holds 32 incomplete local transports, checks overflow refusal and checks that deny-all closes pending transports. Existing expensive scan cap remains. A separate pilot performs 24 valid and 24 invalid fresh TCP handshake samples per v5/v6-default/v6-unshaped and 500/1000/2000 credential population. Reports p50/p95/max, sequential throughput, allocated bytes, heap snapshot and overall process CPU/RSS via time -v. Includes client/echo work, not server-only CPU. Not sustained concurrency, not p99 SLA evidence, no real client proof. No load is sent to public hosts. Next gate: repeat high-concurrency and long-duration tests on representative hardware, reuse lifecycle, real client tests, and panel entitlement/billing.

Do not use the preview as a service. CI failure must remain visible.
