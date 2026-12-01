# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- `TCPCLv4XferSegment` serialization now clears reserved flag bits by
  default (RFC 9174 Sec 5.2.2). Decoded reserved bits are still retained on
  the instance; a new `reserved_flags_override` hook re-emits them
  deliberately for V&V testing.
- **TCPCL v3 wire format rewritten to RFC 7242.** The previous v3 framing was
  not wire-compatible with RFC 7242 or with ION. This is a breaking change:
  - `TCPCLStreamParser` now auto-detects v3 vs v4 from the leading bytes.
    v3 streams start with the contact header (`dtn!` + `0x03`) and are parsed
    as RFC 7242 framing (one-byte type-nibble header, SDNV length fields, no
    per-message magic, no length prefix). v4 framing is replaced by the
    RFC 9174 rework described below.
  - `TCPCLStreamParser.feed()` now returns
    `list[TCPCLv4 | TCPCLMessage | TCPCLv3ContactHeader]`. v4 streams yield
    `TCPCLv4` instances; v3 streams yield the `TCPCLv3ContactHeader`
    once, followed by bare v3 message instances.
  - `TCPCLv3MessageType` renumbered to the RFC 7242 type nibbles
    (`DATA_SEGMENT` 1, `ACK_SEGMENT` 2, `REFUSE_BUNDLE` 3, `KEEPALIVE` 4,
    `SHUTDOWN` 5, `LENGTH` 6). `CONTACT` was removed.
  - `TCPCLv3DataSegment`: dropped `sequence_number`; the header is now
    `0x10 | (S<<1) | E` followed by an SDNV data length.
  - `TCPCLv3DataAck`: `sequence_number` replaced by `acknowledged_length`
    (cumulative bytes, SDNV-encoded).
  - `TCPCLv3Shutdown`: now carries `reason: int | None` and
    `reconnection_delay: int | None` per the `0x50 | (R<<1) | D` format.
  - V3 parse errors out of `TCPCLStreamParser.feed()` are fatal: the parser
    raises `ValueError` (with byte offset and offending byte) and does not
    resynchronize; v4 retains its previous skip-on-error behavior.
- **Breaking change (wire format):** The default BPSec `security_source` now encodes as `[1, 0]` (`dtn:none`) instead of `[1, "none"]`, and `ipn:2.1` encodes as `[2, [2, 1]]`. Legacy decoded `[1, "none"]` values are kept and re-encoded unchanged. Fixes #90.
- **BPSec decode (behavior change):**
  - A decoded CBOR text security source is kept verbatim instead of being
    parsed as a URI, so `"dtn:node"` re-encodes as text.
  - Text that is not a valid URI (for example `"foo"`) decodes as raw
    passthrough instead of raising `ValueError`.
  - Scope parameters 3 (BIB) and 4 (BCB) are read as scope flags only under
    the security context that defines them (1 and 2). Under another context
    they stay ordinary parameters and no longer cause a decode error.
- **TCPCLv4 wire format rewritten to RFC 9174.** The previous v4 framing
  (`dtn!` + `0x04` + 4-byte BE length + one-byte type) was not RFC 9174 —
  it does not exist in any RFC. This is a breaking change:
  - `TCPCL` is removed in favor of `TCPCLv4`, an RFC 9174-only envelope
    packet holding exactly one v4 element (the 6-byte contact header, or
    exactly one complete message). Legacy v4 framing is gone; non-conformant
    packets remain constructible only via the explicit V&V override hooks
    (`data_length_override`, `ext_items_length_override`) and raw bytes.
  - `TCPCLv4MessageType` renumbered to the RFC 9174 codes
    (`XFER_SEGMENT 0x01`, `XFER_ACK 0x02`, `XFER_REFUSE 0x03`,
    `KEEPALIVE 0x04`, `SESS_TERM 0x05`, `MSG_REJECT 0x06`,
    `SESS_INIT 0x07`).
  - `TCPCLv4SessInit`, `TCPCLv4SessTerm`, `TCPCLv4Keepalive` rewritten to
    the RFC layouts; new classes `TCPCLv4ContactHeader`,
    `TCPCLv4MsgReject`, `TCPCLv4XferRefuse`, `TCPCLv4SessionExtensionItem`,
    `TCPCLv4TransferExtensionItem`. `TCPCLv4XferSegment` / `TCPCLv4XferAck`
    bodies unchanged.
  - `TCPCLStreamParser` v4 path is fail-fast: an unknown message type
    raises `ValueError` naming the offset; no resynchronization, no silent
    skipping. The v4 contact header is emitted as the first output on v4
    streams. v4 messages are not self-delimiting; parse v4 streams through
    `TCPCLStreamParser` only.
  - Exports changed: `TCPCL` dropped; `TCPCLv4` added together with the new
    v4 classes. Breaking for any external user of the v4 codec.
- **Public API:** `EndpointID` (in `bundle_params`) is exported from `bespokebpv7`. `CTBundleSequence.dest_seq` is an `EndpointID` (was `int | list[Any]`). Encoding is unchanged.
- **EID setters:** The EID setters on `BundleRoute`, `BaseStatusReport`, `CRBundleSequence`, and the extension classes (`PreviousNodeExt`, `CustodyTransferExt`, `CompressedReportingExt`) accept `EndpointID` as well as `str` and list input. Getters still return `str`.
- **`calculate_crc`:** Replaces the CRC field with its null fill (`CRCType.fill_value`) before hashing, as its docstring stated. Callers in `bpv7.py` already passed the fill, so their output is unchanged. `blocks.py` `update_crc` output changes only when the stored CRC was not the null fill. Refs #44.

### Removed

- `TCPCL` (renamed to `TCPCLv4`; see the v4 entry above).
- `TCPCLv3Contact` (superseded by `TCPCLv3ContactHeader`).
- `TCPCLV3_DATA_SEG_HEADER_SIZE`, `TCPCLV3_DATA_ACK_SIZE`, and the
  `TCPCL_DATA_SEG_FLAGS_S` / `TCPCL_DATA_SEG_FLAGS_E` constants.
- V3 entries in `MESSAGE_MAP` (now v4-only).

### Added

- `TCPCLv3ContactHeader`: standalone `dpkt.Packet` for the RFC 7242 §4.1
  contact header, plus `TCPCLv3ContactFlags` (`ACK_REQUEST`,
  `REACTIVE_FRAGMENTATION`, `REFUSAL_SUPPORT`, `LENGTH_REQUEST`).
- `TCPCLv3RefuseBundle`, `TCPCLv3Length`, and spec-compliant
  `TCPCLv3Keepalive` wire encoding.
- `TCPCLv4ContactHeader`: standalone `dpkt.Packet` for the RFC 9174 §4.2
  contact header, plus `TCPCLv4ContactFlags` (`CAN_TLS`).
- `TCPCLv4MsgReject`, `TCPCLv4XferRefuse`, `TCPCLv4SessionExtensionItem`,
  `TCPCLv4TransferExtensionItem`.

### Fixed

- `TCPCLv4XferSegment.unpack` clears a stale `bpv7` bundle before parsing,
  so reusing one instance across unpacks cannot serialize an old bundle
  for a non-final segment.
- `TCPCLv4XferAck.unpack` rejects trailing bytes after the header
  (and a short buffer) via `_raise_v4`, matching the strict length
  checks of the other v4 message classes.
- `BPv7.unpack` errors for a malformed canonical block name its bundle array index. Refs #45.
- `DataSegment` raises `ValueError` when the payload is shorter than declared. Refs #44.
- `TCPCLv4.unpack` raises `ValueError` for a zero length. Refs #44.
- Wrong-type input to a canonical block item now raises `TypeError` instead of `ValueError`; at the `BPv7(...)` boundary this is wrapped as `ValueError` with the bundle-index context, so the public malformed-bundle contract is unchanged.
- `parse_eid_string` raises `TypeError` instead of `ValueError` when the input is not a string or list.

## [0.6.0] 2026-09-28

### Added

- Add TCPCL v3 & v4 support
- Add LTP report segment support
- Add allocator support

### Changed

- Update imports to allow for simplified imports for BP, LTP, & TCP
- Typing & formatting updates
- Dependency version updates

## [0.5.0] 2026-07-09

### Added

- ION QoS Extension block support
- Native bundle & Segment mangling/modification

### Changed

- Update cbor2 version requirement
- Fix timing issue on status-rpt example

### Added

- Support LTP Data segments
- Support parsing of bundles within Data Segments

## [0.4.1] 2026-04-01

### Added

- Support LTP Data segments
- Support parsing of bundles within Data Segments

## [0.4.0] 2026-03-26

### Added

- Minimal BCB support, all security operations are up to user
- Minimal LTP support, report, cancel, and their respective ACKs
- Documents for Claude and ed3d-plugins

## [0.3.1] 2026-01-30

Repo now has examples of *bespokebpv7* in action

### Changed

- Fix de/serialization of BIB security results
- Fix deliv & recv status bits being flipped

## [0.3.0] 2026-01-27

### Added

- Add support for Adminstrative Records
- Add Bundle Status Report admin record
- Add Custody Transfer Extension Block & its associated admin record
- Add Compressed Reporting Extension Block & its associated admin record

### Changed

- Move CreationTime to separate class to support reuse
- Fix issue populating primary block fragmentation fields
- Change de/serialization to single converter
- Improve endpoint fields handling
- Block & Admin type values now set post init
- Fix typing support under Python 3.10

## [0.2.1] 2026-01-16

Verify GitHub connection update

### Changed

- Cleanup imports

## [0.2.0] 2026-01-16

First formal release

### Changed

- Refactor code to better support data de/serialization
- Change non-BPSec extension blocks to classes
- Fix flag setting in BIB
- Correct security parameter value for BIB

## [0.1.0] 2025-01-08

Initial full working version, not actually released
