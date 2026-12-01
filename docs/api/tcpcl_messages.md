# TCP Convergence Layer (TCPCLv3/TCPCLv4) Messages

This page documents the message classes in `bespokebpv7.tcpcl_messages`,
the layer beneath `bespokebpv7.tcpcl`. It covers both version 3 (RFC 7242)
and version 4 (RFC 9174) of the protocol.

Class hierarchy:

- `TCPCLMessage` (Base)
  - `TCPCLv3Message`
    - `TCPCLv3DataSegment`
    - `TCPCLv3DataAck`
    - `TCPCLv3RefuseBundle`
    - `TCPCLv3Keepalive`
    - `TCPCLv3Shutdown`
    - `TCPCLv3Length`
  - `TCPCLv4Message`
    - `TCPCLv4SessInit`
    - `TCPCLv4Keepalive`
    - `TCPCLv4SessTerm`
    - `TCPCLv4XferSegment`
    - `TCPCLv4XferAck`
    - `TCPCLv4XferRefuse`
    - `TCPCLv4MsgReject`
- `TCPCLv4SessionExtensionItem` / `TCPCLv4TransferExtensionItem` (standalone
  TLV packets, not `TCPCLMessage`)
- `TCPCLv3ContactHeader` (standalone, not a `TCPCLMessage`)
- `TCPCLv4ContactHeader` (standalone, not a `TCPCLMessage`)

---

## Base Classes

### `TCPCLMessage`

Base class for all TCPCLv3/TCPCLv4 messages. Inherits from `dpkt.Packet`.

**Methods:**

- `update_length()`: Updates the message length field before serialization.

### `TCPCLv3Message`

Base class for TCPCLv3 messages.

- **Attributes:**
  - `version`: Set to `TCPCLVersion.V3`.

### `TCPCLv4Message`

Base class for TCPCLv4 messages.

- **Attributes:**
  - `version`: Set to `TCPCLVersion.V4`.

---

## TCPCLv3 Contact Header

### `TCPCLv3ContactHeader`

TCPCLv3 contact header (RFC 7242, Section 4.1, Figure 3). Both peers send
one at the start of a v3 session. Wire format:

```text
"dtn!" | 0x03 | flags(1) | keepalive_interval(2, big-endian) |
SDNV eid_len | eid bytes (UTF-8)
```

This is a standalone `dpkt.Packet` subclass, **not** a `TCPCLMessage`.
`TCPCLStreamParser` yields it once, as the first element of `feed()`'s
return list, before any v3 message instances.

The SDNV length is the UTF-8 *byte* length of the EID, not the character
count. The high nibble of `flags` is reserved and is ignored on receipt;
senders should transmit it as zero.

- **Constants:** `MAGIC` (`b"dtn!"`), `VERSION` (`0x03`), `FIXED_LEN` (`8`).
- **Attributes:**
  - `flags` (`int`): Contact-header flags (see `TCPCLv3ContactFlags`).
  - `keepalive_interval` (`int`): Keepalive interval in seconds (0-65535;
    `0` disables keepalives).
  - `local_eid` (`str`): The sender's endpoint ID (e.g. `"ipn:3.0"`).

---

## TCPCLv3 Concrete Messages

All v3 messages carry a one-byte header whose high nibble is the message
type and whose low nibble carries per-message flags. There is no
per-message magic and no length prefix; total message length is derived
from the body (SDNV length fields). Serializing a v3 message is done
directly with `bytes(msg)` — v3 messages are never wrapped in an envelope packet.

### `TCPCLv3DataSegment`

TCPCLv3 Data Segment message (RFC 7242, Section 5.2). Handles the Start
(S) and End (E) flags and encapsulates BPv7 bundles.

Wire format: `0x10 | (S << 1) | E` followed by an SDNV data length and the
data bytes. Single-segment bundles use `0x13`.

- **Attributes:**
  - `s_flag` (`bool`): Start flag (wire bit `0x02`).
  - `e_flag` (`bool`): End flag (wire bit `0x01`).
  - `payload` (`bytes`): The raw data payload.
  - `bpv7` (`BPv7 | None`): Extracted BPv7 bundle. Automatically populated during
    `unpack()` if both `s_flag` and `e_flag` are True (single-segment bundle).
    `TCPCLStreamParser.feed()` additionally sets `bpv7` on the terminal
    segment of a multi-segment transfer; see
    [`docs/guides/tcpcl_parsing.md#bpv7-bundle-extraction`](../guides/tcpcl_parsing.md#bpv7-bundle-extraction).

### `TCPCLv3DataAck`

TCPCLv3 Ack Segment message (RFC 7242, Section 5.3).

Wire format: `0x20` followed by the SDNV-encoded cumulative number of bytes
acknowledged. The cumulative length is expected to fall on a segment
boundary, but this codec does not check that. It only encodes and decodes
the field, as the v4 codec does.

- **Attributes:**
  - `acknowledged_length` (`int`): Cumulative count of bytes acknowledged.

### `TCPCLv3RefuseBundle`

TCPCLv3 Refuse Bundle message (RFC 7242, Section 5.4).

Wire format: `0x30 | reason_code`, where the reason code occupies the low
nibble. Codes: `0x0` unknown, `0x1` complete, `0x2` resources exhausted,
`0x3` retransmit-all, `0x4`-`0x7` unassigned, `0x8`-`0xf` reserved.

- **Attributes:**
  - `reason_code` (`int`): Refusal reason (0-15).

### `TCPCLv3Keepalive`

TCPCLv3 Keepalive message (RFC 7242, Section 5.6).

Wire format: single byte `0x40`.

### `TCPCLv3Shutdown`

TCPCLv3 Shutdown message (RFC 7242, Section 6.1).

Wire format: `0x50 | (R << 1) | D`, where an optional 1-byte reason code
follows when R (`0x02`) is set, and an optional SDNV reconnection delay
follows when D (`0x01`) is set. A delay of 0 means "do not reconnect"; an
absent delay field means "reconnect at will".

Reason codes: `0x00` unknown, `0x01` shutdown complete, `0x02` user
timeout. Other values are unassigned and ignored on receipt.

- **Attributes:**
  - `reason` (`int | None`): Reason code (0-255), or `None` if the R bit
    is clear.
  - `reconnection_delay` (`int | None`): Reconnection delay in seconds, or
    `None` if the D bit is clear.

### `TCPCLv3Length`

TCPCLv3 Length message (RFC 7242, Section 5.5).

Wire format: `0x60` followed by the SDNV-encoded total bundle length. Only
legal when the `LENGTH_REQUEST` flag was negotiated in the contact header,
and only immediately before the first segment of a bundle (an `S=1`
`TCPCLv3DataSegment`).

- **Attributes:**
  - `bundle_length` (`int`): Total bundle length in bytes.

---

## TCPCLv4 Concrete Messages

All v4 messages carry a one-octet message type; there is no per-message
magic and no length prefix. Total message length is derived from the type
and the type-specific body. Serializing a v4 message is done directly with
`bytes(msg)`; a v4 stream is parsed by `TCPCLStreamParser`.

### `TCPCLv4ContactHeader`

TCPCLv4 contact header (RFC 9174, Section 4.2, Figure 16). Wire format:

```text
"dtn!" | 0x04 | flags(1)
```

This is a standalone `dpkt.Packet` subclass, **not** a `TCPCLMessage`.
`TCPCLStreamParser` yields it once, as the first element of `feed()`'s
return list, before any v4 message instances.

- **Constants:** `MAGIC` (`b"dtn!"`), `VERSION` (`0x04`), `FIXED_LEN` (`6`).
- **Attributes:**
  - `flags` (`int`): Contact-header flags (see `TCPCLv4ContactFlags`).
    Bit `0x01` = CAN_TLS; other bits are reserved and are ignored on receipt.

### `TCPCLv4SessInit`

TCPCLv4 Session Initialization message (RFC 9174, Section 4.6,
Figure 19). Wire format:

```text
Keepalive Interval U16 | Segment MRU U64 | Transfer MRU U64 |
Node ID Length U16 | Node ID Data |
Session Extension Items Length U32 | Session Extension Items
```

- **Attributes:**
  - `keepalive_interval` (`int`): Keepalive interval in seconds.
  - `segment_mru` (`int`): Maximum segment size the sender can receive.
  - `transfer_mru` (`int`): Maximum transfer size the sender can receive.
  - `node_id` (`bytes`): Raw Node ID bytes.
  - `node_id_str` (`str`): Best-effort UTF-8 decode of `node_id` for display;
    never validated.
  - `session_extension_items` (`list[TCPCLv4SessionExtensionItem]`): Parsed
    session extension items; unknown item types round-trip byte-exact.

### `TCPCLv4Keepalive`

TCPCLv4 Keepalive message (RFC 9174, Section 5.1.1). One-octet type only,
zero body; `unpack()` raises on any trailing bytes.

### `TCPCLv4SessTerm`

TCPCLv4 Session Termination message (RFC 9174, Section 6.1, Figure 27).
Wire format: Message Flags U8 (`0x01` REPLY) + Reason Code U8
(`0x00` Unknown, `0x01` Idle timeout, `0x02` Version mismatch, `0x03` Busy,
`0x04` Contact Failure, `0x05` Resource Exhaustion).

- **Attributes:**
  - `flags` (`int`): Message flags (see `TCPCLv4SessTermFlags`).
  - `reason` (`int`): Reason code (see `TCPCLv4SessTermReason`).

### `TCPCLv4MsgReject`

TCPCLv4 Message Reject message (RFC 9174, Section 5.1.2, Figure 21).
Wire format: Reason Code U8 + Rejected Message Header (1 octet).

- **Attributes:**
  - `reason` (`int`): Reason code (see `TCPCLv4MsgRejectReason`).
  - `rejected_message_header` (`int`): The one-octet message type that was
    rejected.

### `TCPCLv4XferRefuse`

TCPCLv4 Transfer Refuse message (RFC 9174, Section 5.2.4, Figure 24).
Wire format: Reason Code U8 + Transfer ID U64.

- **Attributes:**
  - `reason` (`int`): Reason code (see `TCPCLv4XferRefuseReason`).
  - `transfer_id` (`int`): The 8-byte Transfer ID being refused.

### `TCPCLv4SessionExtensionItem` / `TCPCLv4TransferExtensionItem`

Extension-item TLVs (RFC 9174, Figures 20 and 25). Wire format: Item Flags
U8 (`CRITICAL=0x01`) + Item Type U16 + Item Length U16 + Item Value.
Unknown item types round-trip byte-exact; `CRITICAL` is exposed as a
predicate and is not acted on by the codec.

- **Attributes:**
  - `flags` (`int`): Item flags (`CRITICAL=0x01`).
  - `item_type` (`int`): Item type code point.
  - `item_value` (`bytes`): Item value bytes.
  - `critical` (`bool`): True when the CRITICAL flag is set.

### `TCPCLv4XferSegment`

TCPCLv4 Transfer Segment message (RFC 9174 Sec 5.2.2). Handles the Start (S)
and End (E) flags and encapsulates BPv7 bundles.

- **Attributes:**
  - `s_flag` (`bool`): Start flag (wire bit `0x02`).
  - `e_flag` (`bool`): End flag (wire bit `0x01`).
  - `transfer_id` (`int`): The 8-byte Transfer ID of the segment.
  - `reserved_flags` (`int`): Message Flags bits outside START/END (`0xFC`),
    kept verbatim from the wire. A transfer acknowledgment copies them so
    the ack echoes undecodable bits (RFC 9174 Sec 5.2.3). On normal
    serialization the reserved bits are cleared; the decoded attribute is
    retained on the instance.
  - `transfer_extension_items` (`bytes`): Opaque Transfer Extension Items
    blob. Only present/serialized when `s_flag` is True; `b""` otherwise.
  - `payload` (`bytes`): The raw data contents.
  - `bpv7` (`BPv7 | None`): Extracted BPv7 bundle. Automatically populated during
    `unpack()` if both `s_flag` and `e_flag` are True (single-segment bundle).
    `TCPCLStreamParser.feed()` additionally sets `bpv7` on the terminal
    segment of a multi-segment transfer; see
    [`docs/guides/tcpcl_parsing.md#bpv7-bundle-extraction`](../guides/tcpcl_parsing.md#bpv7-bundle-extraction).
    `unpack()` clears any stale `bpv7` before parsing, so a reused instance
    never serializes an old bundle.
  - `data_length_override` (`int | None`): When set, `__bytes__` emits this
    value as the declared Data length instead of the actual data length,
    letting callers construct wire-malformed segments for V&V testing.
  - `ext_items_length_override` (`int | None`): Same as above but for the
    declared Transfer Extension Items Length.
  - `reserved_flags_override` (`int | None`): When set, `__bytes__` ORs this
    value into the flag byte instead of clearing the reserved bits,
    letting callers deliberately re-emit reserved bits on the wire. Defaults
    to `None`, which clears them (RFC 9174 Sec 5.2.2).

### `TCPCLv4XferAck`

TCPCLv4 Transfer Acknowledgment message (RFC 9174 Sec 5.2.3).

- **Attributes:**
  - `s_flag` (`bool`): Start flag (wire bit `0x02`).
  - `e_flag` (`bool`): End flag (wire bit `0x01`).
  - `reserved_flags` (`int`): Message Flags bits outside START/END (`0xFC`).
    Set these from the acknowledged segment's `reserved_flags` so the ack
    echoes them (RFC 9174 Sec 5.2.3); they are emitted on serialization.
  - `transfer_id` (`int`): The 8-byte Transfer ID being acknowledged.
  - `acknowledged_length` (`int`): The 8-byte count of bytes acknowledged.
