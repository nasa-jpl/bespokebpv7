# TCPCL Enumerations

This page documents the enumerations used by the TCP Convergence Layer
(TCPCL) in `bespokebpv7`.

## TCPCLVersion

TCPCL Versions (RFC 7242 / RFC 9174).

| Member | Value |
| :--- | :--- |
| `V3` | 3 |
| `V4` | 4 |

## TCPCLv3MessageType

TCPCL v3 Message Types (RFC 7242, Section 5.1, Table 2). The message type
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

TCPCL v3 contact-header flags (RFC 7242, Section 4.1, Table 1). The high
nibble of the flags byte is reserved; receivers must ignore it, senders
should transmit zero.

| Member | Value |
| :--- | :--- |
| `ACK_REQUEST` | 0x01 |
| `REACTIVE_FRAGMENTATION` | 0x02 |
| `REFUSAL_SUPPORT` | 0x04 |
| `LENGTH_REQUEST` | 0x08 |

## TCPCLv4MessageType

TCPCL v4 Message Types (RFC 9174).

| Member | Value |
| :--- | :--- |
| `SESS_INIT` | 1 |
| `KEEPALIVE` | 2 |
| `SESS_TERM` | 3 |
| `XFER_SEGMENT` | 4 |
| `XFER_ACK` | 5 |
