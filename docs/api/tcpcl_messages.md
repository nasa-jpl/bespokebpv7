# TCPCL Messages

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
- `TCPCLv3ContactHeader` (standalone, not a `TCPCLMessage`)

---

## Base Classes

### `TCPCLMessage`

Base class for all TCPCL messages. Inherits from `dpkt.Packet`.

**Methods:**

- `update_length()`: Updates the message length field before serialization.

### `TCPCLv3Message`

Base class for TCPCL version 3 messages.

- **Attributes:**
  - `version`: Set to `TCPCLVersion.V3`.

### `TCPCLv4Message`

Base class for TCPCL version 4 messages.

- **Attributes:**
  - `version`: Set to `TCPCLVersion.V4`.

---

## TCPCL v3 Contact Header

### `TCPCLv3ContactHeader`

TCPCL v3 contact header (RFC 7242, Section 4.1, Figure 3). Both peers send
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

## TCPCL v3 Concrete Messages

All v3 messages carry a one-byte header whose high nibble is the message
type and whose low nibble carries per-message flags. There is no
per-message magic and no length prefix; total message length is derived
from the body (SDNV length fields). Serializing a v3 message is done
directly with `bytes(msg)` — v3 messages are never wrapped in `TCPCL`.

### `TCPCLv3DataSegment`

TCPCL v3 Data Segment message (RFC 7242, Section 5.2). Handles the Start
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

TCPCL v3 Ack Segment message (RFC 7242, Section 5.3).

Wire format: `0x20` followed by the SDNV-encoded cumulative number of bytes
acknowledged. The cumulative length is expected to fall on a segment
boundary, but this codec does not check that. It only encodes and decodes
the field, as the v4 codec does.

- **Attributes:**
  - `acknowledged_length` (`int`): Cumulative count of bytes acknowledged.

### `TCPCLv3RefuseBundle`

TCPCL v3 Refuse Bundle message (RFC 7242, Section 5.4).

Wire format: `0x30 | reason_code`, where the reason code occupies the low
nibble. Codes: `0x0` unknown, `0x1` complete, `0x2` resources exhausted,
`0x3` retransmit-all, `0x4`-`0x7` unassigned, `0x8`-`0xf` reserved.

- **Attributes:**
  - `reason_code` (`int`): Refusal reason (0-15).

### `TCPCLv3Keepalive`

TCPCL v3 Keepalive message (RFC 7242, Section 5.6).

Wire format: single byte `0x40`.

### `TCPCLv3Shutdown`

TCPCL v3 Shutdown message (RFC 7242, Section 6.1).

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

TCPCL v3 Length message (RFC 7242, Section 5.5).

Wire format: `0x60` followed by the SDNV-encoded total bundle length. Only
legal when the `LENGTH_REQUEST` flag was negotiated in the contact header,
and only immediately before the first segment of a bundle (an `S=1`
`TCPCLv3DataSegment`).

- **Attributes:**
  - `bundle_length` (`int`): Total bundle length in bytes.

---

## TCPCL v4 Concrete Messages

### `TCPCLv4SessInit`

TCPCL v4 Session Initialization message.

- **Attributes:**
  - `payload` (`bytes`): The raw payload of the session initialization message.

### `TCPCLv4Keepalive`

TCPCL v4 Keepalive message.

- **Attributes:**
  - `payload` (`bytes`): The raw payload of the keepalive message.

### `TCPCLv4SessTerm`

TCPCL v4 Session Termination message.

- **Attributes:**
  - `payload` (`bytes`): The raw payload of the session termination message.

### `TCPCLv4XferSegment`

TCPCL v4 Transfer Segment message (RFC 9174 Sec 5.2.2). Handles the Start (S)
and End (E) flags and encapsulates BPv7 bundles.

- **Attributes:**
  - `s_flag` (`bool`): Start flag (wire bit `0x02`).
  - `e_flag` (`bool`): End flag (wire bit `0x01`).
  - `transfer_id` (`int`): The 8-byte Transfer ID of the segment.
  - `transfer_extension_items` (`bytes`): Opaque Transfer Extension Items
    blob. Only present/serialized when `s_flag` is True; `b""` otherwise.
  - `payload` (`bytes`): The raw data contents.
  - `bpv7` (`BPv7 | None`): Extracted BPv7 bundle. Automatically populated during
    `unpack()` if both `s_flag` and `e_flag` are True (single-segment bundle).
    `TCPCLStreamParser.feed()` additionally sets `bpv7` on the terminal
    segment of a multi-segment transfer; see
    [`docs/guides/tcpcl_parsing.md#bpv7-bundle-extraction`](../guides/tcpcl_parsing.md#bpv7-bundle-extraction).
  - `data_length_override` (`int | None`): When set, `__bytes__` emits this
    value as the declared Data length instead of the actual data length,
    letting callers construct wire-malformed segments for V&V testing.
  - `ext_items_length_override` (`int | None`): Same as above but for the
    declared Transfer Extension Items Length.

### `TCPCLv4XferAck`

TCPCL v4 Transfer Acknowledgment message (RFC 9174 Sec 5.2.3).

- **Attributes:**
  - `s_flag` (`bool`): Start flag (wire bit `0x02`).
  - `e_flag` (`bool`): End flag (wire bit `0x01`).
  - `transfer_id` (`int`): The 8-byte Transfer ID being acknowledged.
  - `acknowledged_length` (`int`): The 8-byte count of bytes acknowledged.
