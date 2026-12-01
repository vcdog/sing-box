# Minimal sing v0.8.2 compatibility backport

These two files are copied from SagerNet/sing at commit 8badbba80825f4f68a54218fe36fe9df3ae1d68e, common/network/packet_errno_{posix,windows}.go. Preserve the upstream license (see the source module's LICENSE). They add only the platform-specific ErrPacketTooBig constant missing from v0.8.2.

The isolated probe copies the verified versioned Go module from the module cache and adds these files in a disposable checkout. It does not patch the cache or modify the tracked go.mod/go.sum. This is not a production dependency replacement. No cryptographic behavior is modified. The actual Snell library must still pass compilation, wire tests and the cedar adapter checks before any integration decision.

## Vectorised API follow-up

Run 46592158453 failed in sing-snell/internal/reuse because v0.8.2 lacks VectorisedWriteCreator. A source audit also found PacketBatchWriter and PacketBatchWriteCreator used by the v4/v5/v6 packet implementations. The three declarations are backported from the same pinned upstream commit. patch-sing.py also inserts the exact creator-dispatch block at the beginning of bufio.CreateVectorisedWriter. It deliberately does not copy newer upstream unwrapping or other I/O changes. The probe tests that creator dispatch preserves payload and honors explicit refusal, and exercises TCP authentication with the required logical EOF/onClose lifecycle. Packet batching interfaces do not imply packet batching is enabled in cedar's data path. No production release is authorized.

Run 46592902524 failed on a generated shell quoting error, corrected in 958a15e. Run 46593028140 passed syntax checks, then revealed a missing ReadWaitOptions.NewBufferSize method in all three Snell record paths. snell_read_wait.go copies the exact upstream method only; old NewBuffer/NewPacketBuffer and sizing policy are unchanged. The fixture verifies explicit record size and reserved headroom for sizes exceeding the configured MTU. Full compatibility is still unverified.
