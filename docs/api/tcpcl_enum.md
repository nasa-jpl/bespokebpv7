# TCP Convergence Layer (TCPCLv3/TCPCLv4) Enumerations

This page documents the enumerations used by the TCP Convergence Layer
(TCPCLv3/TCPCLv4) in `bespokebpv7`.

## TCPCLVersion

TCPCLv3/TCPCLv4 Versions (RFC 7242 / RFC 9174).

| Member | Value |
| :--- | :--- |
| `V3` | 3 |
| `V4` | 4 |

## TCPCLv3MessageType

TCPCLv3 Message Types (RFC 7242, Section 5.1, Table 2). The message type
occupies the high nibble of the one-byte message header; the low nibble
carries per-message flags.

| Member | Value |
| :--- | :--- |
| `DATA_SEGMENT` | 0x1 |
| `ACK_SEGMENT` | 0x2 |
| `REFUSE_BUNDLE` | 0x3 |
| `KEEPALIVE` | 0x4 |
| `SHUTDOWN` | 0x5 |
| `LENGTH` | 0x6 |

## TCPCLv3ContactFlags

TCPCLv3 contact-header flags (RFC 7242, Section 4.1, Table 1). The high
nibble of the flags byte is reserved; receivers must ignore it, senders
should transmit zero.

| Member | Value |
| :--- | :--- |
| `ACK_REQUEST` | 0x01 |
| `REACTIVE_FRAGMENTATION` | 0x02 |
| `REFUSAL_SUPPORT` | 0x04 |
| `LENGTH_REQUEST` | 0x08 |

## TCPCLv4MessageType

TCPCLv4 Message Types (RFC 9174, Table 2 / Table 14). The message type is
a single one-octet value.

| Member | Value |
| :--- | :--- |
| `XFER_SEGMENT` | 0x01 |
| `XFER_ACK` | 0x02 |
| `XFER_REFUSE` | 0x03 |
| `KEEPALIVE` | 0x04 |
| `SESS_TERM` | 0x05 |
| `MSG_REJECT` | 0x06 |
| `SESS_INIT` | 0x07 |

`0x00` is reserved, and `0xF0`–`0xFF` are reserved for private or
experimental use (RFC 9174, Section 8.5, Table 14).

## TCPCLv4ContactFlags

TCPCLv4 contact-header flags (RFC 9174, Section 4.2, Table 1). Other bits
are reserved; receivers must ignore them, senders should transmit zero.

| Member | Value |
| :--- | :--- |
| `CAN_TLS` | 0x01 |

## TCPCLv4XferFlags

TCPCLv4 XFER_SEGMENT/XFER_ACK message flags (RFC 9174, Section 5.2.2,
Table 5). Low two bits of the flags octet.

| Member | Value |
| :--- | :--- |
| `END` | 0x01 |
| `START` | 0x02 |

XFER_ACK flags mirror the acknowledged XFER_SEGMENT's flags.

## TCPCLv4SessTermFlags

TCPCLv4 SESS_TERM message flags (RFC 9174, Section 6.1, Table 8).

| Member | Value |
| :--- | :--- |
| `REPLY` | 0x01 |

## TCPCLv4SessTermReason

TCPCLv4 SESS_TERM reason codes (RFC 9174, Section 6.1, Table 9).

| Member | Value |
| :--- | :--- |
| `UNKNOWN` | 0x00 |
| `IDLE_TIMEOUT` | 0x01 |
| `VERSION_MISMATCH` | 0x02 |
| `BUSY` | 0x03 |
| `CONTACT_FAILURE` | 0x04 |
| `RESOURCE_EXHAUSTION` | 0x05 |

## TCPCLv4XferRefuseReason

TCPCLv4 XFER_REFUSE reason codes (RFC 9174, Section 5.2.4, Table 6).
`0xF0`–`0xFF` are reserved for private or experimental use (RFC 9174,
Section 8.6, Table 15).

| Member | Value |
| :--- | :--- |
| `UNKNOWN` | 0x00 |
| `COMPLETED` | 0x01 |
| `NO_RESOURCES` | 0x02 |
| `RETRANSMIT` | 0x03 |
| `NOT_ACCEPTABLE` | 0x04 |
| `EXTENSION_FAILURE` | 0x05 |
| `SESSION_TERMINATING` | 0x06 |

## TCPCLv4MsgRejectReason

TCPCLv4 MSG_REJECT reason codes (RFC 9174, Section 5.1.2, Table 4).

| Member | Value |
| :--- | :--- |
| `MESSAGE_TYPE_UNKNOWN` | 0x01 |
| `MESSAGE_UNSUPPORTED` | 0x02 |
| `MESSAGE_UNEXPECTED` | 0x03 |

## TCPCLv4SessionExtItemFlags

TCPCLv4 Session Extension Item flags (RFC 9174, Section 4.8, Table 3).

| Member | Value |
| :--- | :--- |
| `CRITICAL` | 0x01 |

## TCPCLv4TransferExtItemFlags

TCPCLv4 Transfer Extension Item flags (RFC 9174, Section 5.2.5, Table 7).

| Member | Value |
| :--- | :--- |
| `CRITICAL` | 0x01 |
