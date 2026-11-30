# TCP Convergence Layer (TCPCL)

The `tcpcl` module provides tools for parsing and creating TCP Convergence
Layer packets as defined in RFC 7242 (TCPCL v3) and RFC 9174 (TCPCL v4).

## Constants

### `MAGIC`

A byte string sentinel (`b"dtn!"`) used to identify the start of a TCPCL
stream. It is the first four bytes of both the v3 contact header and every
v4 packet.

### `TCPCL_HEADER_SIZE`

`10` — the fixed size of a v4 frame's `MAGIC` + version + length + type
header.

### `MAX_TRANSFER_BUFFER_SIZE`

64 MiB cap on the in-progress multi-segment reassembly buffer.

### `MAX_CONTACT_HEADER_SIZE`

64 KiB cap on the v3 contact-header buffer; a peer advertising a larger
SDNV EID length is treated as malformed.

## Data Structures

### `MESSAGE_MAP`

A dictionary used to map a combination of TCPCL version and message type
to its corresponding message class. **Contains v4 entries only** — v3
dispatch happens inside `TCPCLStreamParser` on the one-byte type nibble,
and the v3 contact header is not a message, so neither appears here.

**Type:** `dict[tuple[TCPCLVersion, int], type[TCPCLMessage]]`

## Classes

### `TCPCL`

The `TCPCL` class encapsulates a TCPCL v4 packet and handles version-based
dispatch to specific message types. It extends `dpkt.Packet`.

RFC 7242 v3 has no per-message framing, so v3 traffic is not representable
as a `TCPCL` packet; use `TCPCLStreamParser` for v3 streams.

#### Attributes

- `version` (`TCPCLVersion | None`): The version of the TCPCL packet.
- `message_type` (`int | None`): The type identifier of the TCPCL message.
- `message` (`TCPCLMessage | None`): The unpacked message object containing
  the actual payload and semantics.

#### Methods

- `__init__(*args, **kwargs)`: Initializes the TCPCL packet with optional
  version and message attributes.
- `unpack(buf: bytes)`: Unpacks raw bytes into a `TCPCL` packet. Validates the
  `MAGIC` sentinel, version, and length. Raises `ValueError` if the buffer is
  too short, the format is invalid, or a v3 buffer is supplied (use
  `TCPCLStreamParser` for v3).
- `__bytes__()`: Serializes the `TCPCL` packet back into bytes. Performs a
  reverse lookup in `MESSAGE_MAP` to determine the message type. Raises
  `AttributeError` if the version or type cannot be determined.
- `__str__()`: Returns a human-readable string representation of the packet.
- `__repr__()`: Returns a developer-friendly string representation of the
  packet.

---

### `TCPCLStreamParser`

A helper class designed to extract TCPCL messages from a continuous byte
stream, handling partial messages and split-packet recovery.

The parser auto-detects the version from the first bytes: `dtn!` + `0x03`
selects v3 (contact header first, then bare one-byte-header messages);
`dtn!` + `0x04` selects v4 (fixed 10-byte header per packet, resynchronized
on `MAGIC`). Anything else raises `ValueError`.

V3 parse errors are fatal: the parser raises `ValueError` (carrying the
byte offset and offending byte) and does not attempt to resynchronize. The
caller must discard the parser and tear down the connection. V4 keeps its
historical behavior of silently skipping undecodable frames.

#### Attributes

- `buffer` (`bytearray`): An internal buffer that stores incoming data until a
  complete message can be parsed.

#### Methods

- `feed(data: bytes) -> list[TCPCL | TCPCLMessage | TCPCLv3ContactHeader]`:
  Appends new data to the internal buffer and attempts to extract all complete
  messages. Returns a list of successfully parsed objects.

  - v4 streams yield `TCPCL` instances (one per framed packet).
  - v3 streams yield the `TCPCLv3ContactHeader` once, followed by bare v3
    message instances (e.g. `TCPCLv3DataSegment`, `TCPCLv3DataAck`,
    `TCPCLv3Keepalive`). Callers must `isinstance`-check.

  When a message is split across `feed()` calls, the parser holds the partial
  bytes in `buffer` and waits for the rest.
