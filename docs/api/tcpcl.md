# TCP Convergence Layer (TCPCLv3/TCPCLv4)

The `tcpcl` module provides tools for parsing and creating TCP Convergence
Layer packets as defined in RFC 7242 (TCPCLv3) and RFC 9174 (TCPCLv4).

## Constants

### `MAGIC`

A byte string sentinel (`b"dtn!"`) used to identify the start of a
TCPCLv3/TCPCLv4 stream. It is the first four bytes of the v3 contact header and
of the v4 contact header.

### `MAX_TRANSFER_BUFFER_SIZE`

64 MiB cap on the in-progress multi-segment reassembly buffer.

### `MAX_CONTACT_HEADER_SIZE`

64 KiB cap on the v3 contact-header buffer; a peer advertising a larger
SDNV EID length is treated as malformed.

### `MAX_EXTENSION_ITEMS_LENGTH`

64 KiB cap on the declared Session Extension Items Length of SESS_INIT and the
declared Transfer Extension Items Length of a START XFER_SEGMENT. RFC 9174 sets
no limit on either list, so this is an implementation limit. The stream parser
rejects a larger declared length as soon as it reads the length field, before
it buffers the list bytes.

## Data Structures

### `MESSAGE_MAP`

A dictionary used to map a combination of TCPCLv4 version and message type
to its corresponding message class. **Contains v4 entries only** — v3
dispatch happens inside `TCPCLStreamParser` on the one-byte type nibble,
and the v3 contact header is not a message, so neither appears here.

**Type:** `dict[tuple[TCPCLVersion, int], type[TCPCLMessage]]`

## Classes

### `TCPCLv4`

The `TCPCLv4` class encapsulates a single RFC 9174 v4 element — either the
6-byte contact header (`dtn!` + `0x04` + flags) or exactly one complete
message (one-octet type, not self-delimiting). It extends `dpkt.Packet`.

RFC 7242 v3 has no per-message framing, so v3 traffic is not representable
as a `TCPCLv4` element; use `TCPCLStreamParser` for v3 streams. v4 streams
also go through `TCPCLStreamParser` — `TCPCLv4.unpack` parses exactly one
element per buffer and is not a framing layer.

Message lengths are derived from the element's own bytes by a shared
two-phase length-derivation helper (`_v4_message_len`, also used by the
stream parser); the total element length includes the one-octet message
type. Trailing bytes after the element raise `ValueError`.

#### Attributes

- `version` (`TCPCLVersion | None`): The version of the TCPCLv4 element
  (`TCPCLVersion.V4`).
- `message_type` (`int | None`): The type identifier of the TCPCLv4 message,
  or `None` for a contact header.
- `message` (`TCPCLMessage | TCPCLv4ContactHeader | None`): The unpacked
  element — a message instance, or the `TCPCLv4ContactHeader` instance.

#### Methods

- `__init__(*args, **kwargs)`: Initializes the TCPCLv4 element with optional
  version and message attributes.
- `unpack(buf: bytes)`: Unpacks raw bytes into a `TCPCLv4` element. Raises
  `ValueError` if the buffer is not exactly one complete element, if trailing
  bytes follow it, or if a v3 buffer is supplied (use `TCPCLStreamParser`
  for v3).
- `__bytes__()`: Serializes the element back into bytes — the bare RFC 9174
  bytes (contact header or type byte + message bytes), never a
  `dtn!`/length wrapper. Performs a reverse lookup in `MESSAGE_MAP` to
  determine the message type. Raises `AttributeError` if the version or type
  cannot be determined.
- `__str__()`: Returns a human-readable string representation of the packet.
- `__repr__()`: Returns a developer-friendly string representation of the
  packet.

---

### `TCPCLStreamParser`

A helper class designed to extract TCPCLv3/TCPCLv4 messages from a
continuous byte stream, handling partial messages and fail-fast error
reporting.

The parser auto-detects the version from the first bytes: `dtn!` + `0x03`
selects v3 (contact header first, then bare one-byte-header messages);
`dtn!` + `0x04` selects v4 (6-byte contact header first, then bare
one-octet-type messages whose lengths are derived from the type-specific
body). Anything else raises `ValueError`.

Parse errors are fatal in both versions: the parser raises `ValueError`
(carrying the byte offset and offending byte) and does not attempt to
resynchronize. The caller must discard the parser and tear down the
connection. Unknown v4 message types raise `ValueError` naming the offset.

#### Attributes

- `buffer` (`bytearray`): An internal buffer that stores incoming data until a
  complete message can be parsed.

#### Methods

- `feed(data: bytes) -> list[TCPCLv4 | TCPCLv4ContactHeader | TCPCLMessage | TCPCLv3ContactHeader]`:
  Appends new data to the internal buffer and attempts to extract all complete
  messages. Returns a list of successfully parsed objects.

  - v4 streams yield the `TCPCLv4ContactHeader` once, followed by bare v4
    message instances (e.g. `TCPCLv4SessInit`, `TCPCLv4XferSegment`,
    `TCPCLv4SessTerm`).
  - v3 streams yield the `TCPCLv3ContactHeader` once, followed by bare v3
    message instances (e.g. `TCPCLv3DataSegment`, `TCPCLv3DataAck`,
    `TCPCLv3Keepalive`).

  Callers must `isinstance`-check. Splits that land mid-message are fine; the
  parser waits for the rest of the bytes.

### `TCPCLv4XferSegment`

#### Serialization

`bytes(seg)` emits only the Table 5 flag bits (START `0x02`, END `0x01`).
Reserved flag bits are cleared on the wire, even when the decoded buffer
carried them (RFC 9174 Sec 5.2.2). The decoded `reserved_flags` attribute is
still retained on the instance for inspection and for echo by a transfer
acknowledgment.

Set `reserved_flags_override` to an `int` to re-emit those bits instead — a
V&V hook for constructing wire-malformed segments. The default `None`
clears them. `data_length_override` and `ext_items_length_override` follow
the same pattern for the declared Data length and Transfer Extension Items
Length.
