# M2.4 independent PSK native integration

Separate feature/snell-psk-dev2 branch from verified UserKey commit 47ed98379c3f11706f26bffe30a808f6ef03560a. Candidate: GPL-3.0-or-later reF1nd/sing-snell 96ee7c6bc2e172915030a504af06942f117d4b51, pinned module overlay; reference adapter michongs/sing-box f88982450a13a818f680de884663fa914798e84a. Preserve corresponding source and licenses for future distributions.

The managed inbound requires multi_user_authentication=psk, one distinct strong PSK per user, no shared PSK or UserKey, no unsafe-raw. Retain physical revocation and authenticated identity metadata. Candidate's atomic snapshots and v5 replay cache are preserved; empty update publishes nil and closes pending/active transports, unchanged snapshots do not reset ranking.

Development bounds: 2000 credentials/inbound, 32 pending handshakes/inbound, 4 expensive PSK scans/process (candidate may use up to 8 workers/scan), 15s read deadline. Excess work is refused. Scan gate holds until actual work finishes. These are provisional limits, not proof of production capacity or DoS resistance. No changes to cipher, KDF, framing or profile math.

CI tests standard PSK-only protocol library clients on real native listener: v5, v6 default/unshaped, rejection, rotation/removal, empty ACL, same-port continuity. 2000-user configuration validation is not load testing. Pending gates: actual Surge/Mihomo, old/new wire compatibility, v6 replay review, fragmented/short handshakes, benchmarks, UDP, panel dispatch and billing, full binary and isolated installer. No release or deployment. Ordinary builds and original feature/snell-dev2 are unchanged.

CI 46600810068: baseline and process-wide scan-bound test passed; candidate compilation stopped at bufio.NewPacketBatchWriter. Backport the sequential fallback from sing d096a164bc7f, with creator/direct dispatch only and no syscall/recursive unwrapping. Test payload order, invalid length and failure buffer ownership. The Node UDP path remains disabled. This is a compile compatibility patch, not a claim of UDP readiness.

CI 46601203478: legacy batch fallback and scan-bound tests passed, native tests reached the empty ACL fresh-connection rejection. The fixture treated the expected TCP reset during request write as a positive-connect failure. Keep the deny-all behavior; accept only explicit close/reset errors in rejection paths, not timeout, arbitrary errors or forwarded bytes. Positive paths still require successful authenticated echo and metadata.
