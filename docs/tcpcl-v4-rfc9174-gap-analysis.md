# TCPCLv4 / RFC 9174 Conformance Statement

This page states what the TCPCLv4 implementation does against RFC 9174, what
it leaves out, and how the behavior is checked.

## What is implemented

- **Contact Header (RFC 9174 §4.2, Figure 16):** `dtn!` + version `0x04` +
  flags octet. `CAN_TLS = 0x01`; all other bits reserved — sent as 0,
  ignored on receipt. Implemented by `TCPCLv4ContactHeader`; emitted as the
  first output of `TCPCLStreamParser` on v4 streams.
- **Message Header (§4.5, Figure 18):** a single one-octet Message Type.
  Messages are not self-delimiting; the stream parser derives each message's
  total length (type octet included) from its own bytes via the shared
  `_v4_message_len` helper.
- **Message type codes (Table 2 / §8.5 Table 14):** `XFER_SEGMENT 0x01`,
  `XFER_ACK 0x02`, `XFER_REFUSE 0x03`, `KEEPALIVE 0x04`, `SESS_TERM 0x05`,
  `MSG_REJECT 0x06`, `SESS_INIT 0x07`. (0x00 reserved; 0xF0–0xFF private.)
- **SESS_INIT (§4.6, Figure 19):** Keepalive Interval (U16), Segment MRU
  (U64), Transfer MRU (U64), Node ID Length (U16), Node ID (raw bytes;
  best-effort UTF-8 decode for display only — URI validity is not
  enforced), Session Extension Items Length (U32), and session extension
  items. Unknown session extension items round-trip byte-exact.
- **Extension items (Figures 20/25):** Item Flags (U8, CRITICAL = 0x01) +
  Item Type (U16) + Item Length (U16) + Item Value. Unknown items
  round-trip byte-exact; the codec does not terminate sessions on unknown
  CRITICAL items (the negotiation behavior is out of scope — see below).
- **KEEPALIVE (§5.1.1):** zero-octet body; trailing bytes are rejected.
- **XFER_SEGMENT (§5.2.2, Figure 22):** flags (U8, END = 0x01, START =
  0x02), Transfer ID (U64), optional Transfer Extension Items (only when
  START), Data length (U64), Data. Existing codec retained.
- **XFER_ACK (§5.2.3, Figure 23):** flags (U8, mirrors the acknowledged
  XFER_SEGMENT's Table 5 flags), Transfer ID (U64), Acknowledged length
  (U64). Existing codec retained.
- **XFER_REFUSE (§5.2.4, Figure 24):** Reason Code (U8, Table 6) +
  Transfer ID (U64).
- **MSG_REJECT (§5.1.2, Figure 21):** Reason Code (U8, Table 4) +
  Rejected Message Header (1 octet).
- **SESS_TERM (§6.1, Figure 27):** Message Flags (U8, REPLY = 0x01) +
  Reason Code (U8, Table 9).
- **Stream parser contract:** fail-fast. An unknown message type raises
  `ValueError` naming the offset; there is no resynchronization and no
  silent skipping. The legacy `dtn!`+`0x04`+4-byte-length v4 framing no
  longer exists anywhere in the library.

## What is out of scope

- TLS negotiation, keepalive timers, and the session state machine
  (RFC 9174 §4.2–§6). The codec provides the data structures only; it does
  not enforce keepalive intervals, MTU negotiation, or CRITICAL-item
  session termination.
- Interoperability against a live ION/DTN2 peer (the ION example is
  v3-only and exercises RFC 7242).
- CRCs and SDNV behavior — unchanged from the rest of the library.
- The Transfer Length Extension (code point 0x0001) is passed through as an
  unknown extension item, not interpreted.
- Non-conformant v4 packets remain constructible only via the explicit,
  labeled V&V override hooks (`data_length_override`,
  `ext_items_length_override` on `TCPCLv4XferSegment`) and raw bytes —
  never via a misimplemented "conformant" path.

## What is verified

- Golden wire vectors hand-built from the RFC figures, plus property-based
  round-trip tests (see `tests/test_tcpcl_v4_wire.py`).
- Chunk-split stream tests covering a full v4 session delivered at every
  byte boundary.
- Legacy framing is rejected; unknown message types fail fast.
- v3 wire behavior is byte-identical to before (regression suite unchanged
  except for the mechanical rename).
- Verification commands: `tox -e lint,type,pyright`, and `pytest` with
  coverage (`coverage run -m pytest && coverage report`). The repository
  gate is `fail_under = 95` in `pyproject.toml`.

## Source of truth

RFC 9174, *Delay-Tolerant Networking TCP Convergence-Layer Protocol Version 4*,
published by the RFC Editor at <https://www.rfc-editor.org/rfc/rfc9174>.
Key sections: §4.2 (Contact Header), §4.5 (Message Header), §4.6/§4.7
(SESS_INIT/negotiation), §5.1 (KEEPALIVE/MSG_REJECT), §5.2 (transfer
messages), §6.1 (SESS_TERM), §8.4/§8.5 (registries).
