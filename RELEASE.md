# Version 1.0.0-pre1

**Pre-release — breaking changes.** TCPCL v3 and v4 wire formats rewritten to the RFCs; `TCPCL` removed; BPSec `security_source` default changed.

## Added

- `TCPCLv3ContactHeader`, `TCPCLv4ContactHeader`
- `TCPCLv3RefuseBundle`, `TCPCLv3Length`, `TCPCLv4MsgReject`, `TCPCLv4XferRefuse`, `TCPCLv4SessionExtensionItem`, `TCPCLv4TransferExtensionItem`

## Changed

- TCPCL v3 wire format rewritten to RFC 7242: v3 auto-detected, `TCPCLStreamParser.feed()` returns `list[TCPCLv4 | TCPCLMessage | TCPCLv3ContactHeader]`, `TCPCLv3MessageType` renumbered, `TCPCLv3DataSegment`/`DataAck` field changes, `TCPCLv3Shutdown` gains `reason`/`reconnection_delay`, v3 parse errors are fatal.
- TCPCL v4 wire format rewritten to RFC 9174: `TCPCL` removed in favor of `TCPCLv4`, `TCPCLv4MessageType` renumbered, `SessInit`/`SessTerm`/`Keepalive` rewritten, fail-fast parsing, v4 contact header emitted first, v4 messages not self-delimiting.
- BPSec `security_source` default encodes as `[1, 0]` (`dtn:none`) instead of `[1, "none"]`, and `ipn:2.1` encodes as `[2, [2, 1]]`. Fixes #90.
- BPSec decode: CBOR text security sources kept verbatim, non-URI text decodes as raw passthrough, scope params 3/4 read as flags only under contexts 1/2.
- `EndpointID` exported from `bespokebpv7`; `CTBundleSequence.dest_seq` is an `EndpointID`; EID setters on `BundleRoute`, `BaseStatusReport`, `CRBundleSequence`, and extension classes accept `EndpointID` input.
- `TCPCLv4XferSegment` serialization clears reserved flag bits by default; new `reserved_flags_override` hook re-emits them.
- `calculate_crc` replaces the CRC field with its null fill before hashing. Refs #44.
- Removed: `TCPCL`, `TCPCLv3Contact`, `TCPCLV3_DATA_SEG_HEADER_SIZE`, `TCPCLV3_DATA_ACK_SIZE`, `TCPCL_DATA_SEG_FLAGS_S`/`E`, V3 entries in `MESSAGE_MAP`.
- `parse_eid_string` and canonical block item input raise `TypeError` (was `ValueError`) for wrong-type input; `BPv7(...)` boundary still wraps as `ValueError`.
- `TCPCLv4XferSegment.unpack` clears stale `bpv7`; `TCPCLv4XferAck.unpack` rejects trailing bytes; `BPv7.unpack` errors name the canonical-block array index (Refs #45); `DataSegment` and `TCPCLv4.unpack` raise `ValueError` on short/zero payloads (Refs #44).
