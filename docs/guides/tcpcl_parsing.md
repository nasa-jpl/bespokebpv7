# TCP Convergence Layer (TCPCL)

This document describes the TCPCL implementation in `bespokebpv7`, covering
the wire protocol framing, version/type dispatch, and BPv7 bundle extraction
invariants.

bespokebpv7 implements two TCPCL versions with deliberately different framing:

- **TCPCLv3** (RFC 7242): a `dtn!` + version-3 contact header opens the
  stream, then messages carry a one-byte header (high nibble = message type,
  low nibble = flags) with no per-message magic and no length prefix.
- **TCPCLv4** (RFC 9174): every packet — including the session-setup handshake —
  uses a fixed `dtn!` magic, a 4-byte big-endian length, and a 1-byte type.

## TCPCLv3 Framing (RFC 7242)

### Contact Header (RFC 7242 §4.1, Figure 3)

Every v3 stream **must begin** with a contact header. Both peers send one;
the formats are identical:

```text
+------+---------+-----------+-------------------+--------------+
| dtn! | 0x03    | flags(1)  | keepalive (2 BE)  | SDNV len | EID |
+------+---------+-----------+-------------------+--------------+
```

- **Magic**: `dtn!` (4 bytes).
- **Version**: `0x03` for v3.
- **Flags** (1 byte): bit `0x01` = ACK_REQUEST, `0x02` = REACTIVE_FRAGMENTATION,
  `0x04` = REFUSAL_SUPPORT, `0x08` = LENGTH_REQUEST. The high nibble is
  reserved; receivers must ignore it, senders should zero it.
- **Keepalive interval**: 2-byte big-endian seconds. `0` disables keepalives.
  When both peers set a non-zero interval, the operative interval is the
  minimum of the two.
- **EID**: SDNV-encoded byte length followed by that many UTF-8 bytes of the
  sender's endpoint ID (e.g. `ipn:3.0`).

In bespokebpv7, the contact header is modeled by `TCPCLv3ContactHeader`. It is
**not** a message class — it is parsed once, at the start of the stream, by
`TCPCLStreamParser`, and yielded to the caller as the first element of
`feed()`'s return list.

### Message Framing (RFC 7242 §5)

After the contact header, each v3 message is:

```text
+-------------+---------------------------+
| type|flags  | type-specific body        |
| 1 byte      |                           |
+-------------+---------------------------+
```

The high nibble is the message type; the low nibble carries flags:

| Type nibble | Message       | Body                                                         |
| ----------- | ------------- | ------------------------------------------------------------ |
| `0x1`       | DATA_SEGMENT  | `0x1` `S<<1 + E` + SDNV data length + data                   |
| `0x2`       | ACK_SEGMENT   | `0x20` + SDNV cumulative acknowledged byte count             |
| `0x3`       | REFUSE_BUNDLE | `0x3` + 1 nibble reason code (`0x30 + code`)                 |
| `0x4`       | KEEPALIVE     | none (exactly `0x40`)                                        |
| `0x5`       | SHUTDOWN      | `0x50 + R<<1 + D` + [1-byte reason if R] + [SDNV delay if D] |
| `0x6`       | LENGTH        | `0x60` + SDNV total bundle length                            |

Key points:

- **No per-message magic, no per-message length prefix.** Total message
  length is computed by decoding the body (the SDNV length fields tell you
  exactly how many bytes follow).
- **No sequence numbers.** ACK_SEGMENT carries a cumulative byte count, and
  DATA_SEGMENT carries no identifier at all; ordering is implicit in the
  stream.
- **DATA_SEGMENT flags**: `S` (0x02) marks the first segment of a bundle,
  `E` (0x01) marks the last. A single-segment bundle has both set
  (`0x13`).
- **ACK semantics**: acknowledgments are only sent when **both** contact
  headers set the ACK_REQUEST flag (RFC 7242 §4.2). The acknowledged length
  is cumulative and expected to fall on a segment boundary.
- **LENGTH** is only legal if the LENGTH_REQUEST flag was negotiated in the
  contact header, and only immediately before an `S=1` DATA_SEGMENT.
- **REFUSE_BUNDLE** reason codes: `0x0` unknown, `0x1` complete,
  `0x2` resources exhausted, `0x3` retransmit-all, `0x4`-`0x7` unassigned,
  `0x8`-`0xf` reserved.

Reserved low-nibble flag bits in message headers are ignored on reception,
matching RFC 7242's silence on them.

### Parsing a v3 stream

```python
from bespokebpv7 import TCPCLStreamParser, TCPCLv3ContactHeader, TCPCLv3Keepalive

header = TCPCLv3ContactHeader(flags=0x01, keepalive_interval=60, local_eid="ipn:3.0")
keepalive = TCPCLv3Keepalive()
stream = bytes(header) + bytes(keepalive)

parser = TCPCLStreamParser()
events = parser.feed(stream)
# events == [TCPCLv3ContactHeader(...), TCPCLv3Keepalive()]
```

`TCPCLStreamParser.feed()` returns `list[TCPCL | TCPCLMessage |
TCPCLv3ContactHeader]`:

- v4 streams yield `TCPCL` instances (one per framed packet);
- v3 streams yield the `TCPCLv3ContactHeader` once, followed by bare v3
  message instances (e.g. `TCPCLv3DataSegment`, `TCPCLv3DataAck`,
  `TCPCLv3Keepalive`, `TCPCLv3Shutdown`).

The parser auto-detects the version from the first bytes: a stream starting
with `dtn!` + `0x03` is v3, `dtn!` + `0x04` is v4, anything else raises
`ValueError`.

**v3 parse errors are fatal.** v3 has no per-message magic to resynchronize
on, so any malformed input — unknown type nibble, truncated SDNV, bad
contact header — raises `ValueError` (with the byte offset and offending
byte in the message) out of `feed()`. The parser leaves the un-consumed
bytes in its buffer; the caller must discard the parser and tear down the
connection. v4's silent-skip behavior is unchanged.

## TCPCLv4 Framing (RFC 9174)

Every v4 packet — including session setup — uses a fixed 10-byte header:

```text
+--------+----------+----------+-----------+
| Magic  | Version  | Length   | Type      |  Payload ...
| 4 bytes| 1 byte   | 4 bytes  | 1 byte    |
+--------+----------+----------+-----------+
```

- **Magic**: The 4-byte ASCII sequence `dtn!` (`b"dtn!"`). Every valid TCPCL
  packet begins with this sentinel.
- **Version**: A single byte indicating TCPCL version (4).
- **Length**: A 4-byte big-endian unsigned integer giving the total number of
  bytes from the **type** byte through the end of the payload (i.e., 1 + payload
  length).
- **Type**: A single byte identifying the message type.

The payload follows the 10-byte fixed header.

## TCPCLv4 Transfer Segment and Transfer Ack Wire Format

`TCPCLv4XferSegment` (XFER_SEGMENT) and `TCPCLv4XferAck` (XFER_ACK) bodies
follow RFC 9174 §5.2.2 and §5.2.3 exactly:

```text
XFER_SEGMENT (RFC 9174 Figure 22):
+--------+--------------+------------------+------------------+------+
| Flags  | Transfer ID  | [Ext Items Len   | Data length      | Data |
| 1 byte | 8 bytes      |  + Items] (START | 8 bytes          | ...  |
|        |              |  only)           |                  |      |
+--------+--------------+------------------+------------------+------+

XFER_ACK (RFC 9174 Figure 23):
+--------+--------------+----------------------+
| Flags  | Transfer ID  | Acknowledged length  |
| 1 byte | 8 bytes      | 8 bytes              |
+--------+--------------+----------------------+
```

- **Flags**: Bit `0x02` is the Start (`S`) flag, bit `0x01` is the End (`E`)
  flag (RFC 9174 Table 5). These bit positions are easy to confuse with
  TCPCLv3's `DataSegment`, which uses `S=0x02`/`E=0x01` in the low nibble of
  its one-byte header — the two versions do not share flag layouts.
- **Transfer ID**: An 8-byte big-endian unsigned integer (`transfer_id`
  attribute); v3 has no equivalent — ordering is implicit in the stream.
- **Transfer Extension Items**: Present only on `TCPCLv4XferSegment` when
  `S=1`: a 4-byte big-endian length followed by that many bytes. Parsed/
  emitted as an opaque `transfer_extension_items: bytes` blob — this
  library does not interpret specific IANA-registered extension item
  types.
- **Data length**: An 8-byte big-endian unsigned integer giving the exact
  length of the segment's data contents. `unpack()` requires the declared
  Data length to equal the number of bytes actually remaining in the
  buffer, raising `ValueError` otherwise; this is a strict equality check
  (not just a minimum), so truncated or over-declared segments are
  rejected rather than silently masked.
- **Acknowledged length**: An 8-byte big-endian unsigned integer on
  `TCPCLv4XferAck` (`acknowledged_length` attribute).

`TCPCLv4XferSegment` also exposes `data_length_override` and
`ext_items_length_override` (both default `None`). Setting either to an
`int` makes `__bytes__` emit that value as the declared length instead of
the real one, letting callers deliberately construct wire-malformed
segments for V&V testing of peer robustness, consistent with this
project's general support for intentionally non-compliant wire data.

## MESSAGE_MAP and Reverse Lookup

The `MESSAGE_MAP` dictionary in `tcpcl.py` maps `(version, message_type)` tuples
to their corresponding message classes. It contains **v4 entries only**;
v3 dispatch happens inside `TCPCLStreamParser` on the one-byte type nibble,
never via `MESSAGE_MAP`. During **unpacking**, the map is used to dispatch
to the correct v4 message class for the given type.

During **serialization** (`__bytes__`), the reverse lookup is needed: given a
message object instance, we must determine its `(version, message_type)` pair.
Since message classes do not store their own `message_type` value (it is only
known at the `TCPCL` packet level), `__bytes__` iterates over `MESSAGE_MAP`
entries and uses `isinstance` to find the matching type. This requires that
strategies and callers construct exact leaf-class instances (e.g.,
`TCPCLv4XferSegment` rather than `TCPCLv4Message`).

V3 messages are serialized directly (`bytes(msg)`), never through `TCPCL`;
wrapping a v3 message in `TCPCL` raises `AttributeError`.

## Stream Parser and Resynchronization

`TCPCLStreamParser` buffers incoming bytes and decides the framing mode
from the first bytes of the stream:

- A stream starting with `dtn!` + `0x03` is parsed as v3: the contact header
  is decoded first (the parser computes the header length from the SDNV EID
  length; a 64 KiB cap bounds hostile input), then each subsequent message is
  decoded from its type-nibble header.
- A stream starting with `dtn!` + `0x04` is parsed as v4: the parser scans
  for the `MAGIC` sentinel (`dtn!`) to find the start of each packet. When
  `MAGIC` is not found, partial magic bytes (up to 3) are retained at the
  buffer tail; older bytes are discarded once the buffer exceeds 3 bytes
  without a match. When `MAGIC` is found at a non-zero offset, leading noise
  bytes are discarded.
- Anything else raises `ValueError`.

**v3 parse errors are fatal**: the parser raises `ValueError` (carrying the
byte offset and offending byte) and does not attempt to resynchronize — v3
has no per-message magic to resync on. The caller must discard the parser
and tear down the connection. v4 keeps its historical behavior: a frame
that starts with `MAGIC` but fails to unpack is silently skipped
(`except (ValueError, struct.error): continue`).

## BPv7 Bundle Extraction

In TCPCL, a BPv7 bundle can be embedded inside a transfer segment message,
and that bundle can be split across multiple segment messages.

- **Single-segment case** (`S=1, E=1`): handled directly in
  `TCPCLv3DataSegment.unpack()`/`TCPCLv4XferSegment.unpack()`. The payload is
  interpreted as a BPv7 bundle via `BPv7(payload)`; on failure the
  `ValueError`/`TypeError` is suppressed and `bpv7` remains `None`.
- **Multi-segment case**: reassembled by `TCPCLStreamParser.feed()`, since
  only the stream parser sees the full sequence of segments. Rules:
  - A start segment (`S=1, E=0`) begins a new reassembly buffer. If a
    transfer is already in progress, it is discarded (implicit abort of a
    stale transfer, e.g. one whose terminal segment was lost).
  - A middle segment (`S=0, E=0`) appends to the in-progress buffer. If no
    transfer is in progress, the segment is an orphan and its payload is
    discarded (`bpv7` stays `None`); there is no way to safely guess at
    reassembly from an orphan continuation.
  - A terminal segment (`S=0, E=1`) appends to the buffer, attempts
    `BPv7(bytes(buffer))`, and assigns the result to that segment's `bpv7`
    (suppressing parse failures), then clears the buffer. If no transfer was
    in progress, the terminal segment is treated as degenerate and its own
    payload is parsed directly.
  - The buffer is capped at `MAX_TRANSFER_BUFFER_SIZE` (64 MiB); exceeding it
    aborts the in-progress transfer rather than growing unbounded.
  - A `TCPCLv3Shutdown`/`TCPCLv4SessTerm` message clears any in-progress
    buffer, since a terminated session cannot continue a transfer.
  - **Known limitation**: neither segment class exposes a transfer/session
    identifier field, so reassembly cannot distinguish between two
    interleaved transfers. This relies on the TCPCL spec's guarantee that a
    connection direction carries only one transfer at a time; the
    stale-transfer-abort rule above is the safety net if that guarantee is
    violated by a non-compliant peer. A single `TCPCLStreamParser` instance
    holds exactly one reassembly buffer, so it must be used for one
    connection direction at a time; feeding it segments interleaved from
    multiple flows (e.g. both directions of a capture) will corrupt
    reassembly.
  - **Asymmetry**: only the terminal segment's `bpv7` attribute carries the
    full reassembled bundle; its `payload` attribute still holds only its
    own final fragment. Re-serializing that message object directly
    (`bytes(message)`) does not round-trip the full multi-segment bundle.

## Stream Parser Error Recovery

See "Stream Parser and Resynchronization" above: v3 errors are raised as
`ValueError` and are unrecoverable; v4 errors are silently skipped.

## Design Notes

- **ACKs are cumulative, not selective.** `TCPCLv3DataAck.acknowledged_length`
  counts bytes from the start of the bundle, segment-boundary aligned per
  RFC 7242 §5.3. The library does not enforce the segment-boundary rule at
  the codec layer (mirroring its posture on other semantic constraints), so
  callers should treat an off-boundary value as a peer bug, not a parse
  error.
- **Contact header flags.** ACK_REQUEST must be set by both peers before
  acks flow (RFC 7242 §4.2). REACTIVE_FRAGMENTATION and REFUSAL_SUPPORT gate
  the corresponding optional behaviors; LENGTH_REQUEST enables the LENGTH
  message.
- **Non-goals.** The library is a codec: it does not run keepalive timers,
  manage connection state, or enforce retransmission logic.
