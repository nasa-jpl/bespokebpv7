"""
------------------------------------
     JET PROPULSION LABORATORY
------------------------------------
         ___  _______  ___
        |   ||       ||   |
        |   ||    _  ||   |
        |   ||   |_| ||   |
     ___|   ||    ___||   |___
    |       ||   |    |       |
    |_______||___|    |_______|

------------------------------------
 CALIFORNIA INSTITUTE OF TECHNOLOGY
------------------------------------

*****************************************************************************
 Title: TCP Convergence Layer Enumerations
 Author: Nate Richard
 Modified: 11/24/2026
 Company: JPL
 Date:   11/24/2026

 File: tcpcl_enum.py
 Description:
           Enumerations for TCPCLv3 and TCPCLv4 versions and message types.
           Python 3.12.11

 Copyright 2025, by the California Institute of Technology. United States
 Government sponsorship acknowledged. Any rights or license to commercial use
 must be negotiated with the Office of Technology Transfer at the California
 Institute of Technology.

 This software may be subject to U.S. export control laws and regulations. By
 accepting this software, the user agrees to comply with all applicable U.S.
 export laws and regulations. The user has the responsibility to obtain export
 licenses, or other export authority as may be required before exporting the
 software to foreign countries or providing access to foreign persons.
*****************************************************************************
"""

from enum import IntEnum, IntFlag


class TCPCLVersion(IntEnum):
    """TCPCLv3/TCPCLv4 Versions (RFC 7242 / RFC 9174)."""

    V3 = 3
    V4 = 4


class TCPCLv3MessageType(IntEnum):
    """TCPCLv3 Message Types (RFC 7242, Section 5.1, Table 2).

    The member values are raw nibble values: each is the high nibble of the
    one-byte message header, not a full byte. The low nibble carries per-message
    flags.
    """

    DATA_SEGMENT = 0x1
    ACK_SEGMENT = 0x2
    REFUSE_BUNDLE = 0x3
    KEEPALIVE = 0x4
    SHUTDOWN = 0x5
    LENGTH = 0x6


class TCPCLv3ContactFlags(IntFlag):
    """TCPCLv3 contact-header flags (RFC 7242, Section 4.1, Table 1).

    The high nibble of the flags byte is reserved and must be ignored on
    receipt; senders should transmit zero.
    """

    ACK_REQUEST = 0x01
    REACTIVE_FRAGMENTATION = 0x02
    REFUSAL_SUPPORT = 0x04
    LENGTH_REQUEST = 0x08


class TCPCLv4MessageType(IntEnum):
    """TCPCLv4 Message Types (RFC 9174, Section 4.5 and Section 8.5, Table 14).

    The message type is the single Message Header octet (Section 4.5).
    Codes are listed in Table 14 (Section 8.5). Messages are not
    self-delimiting.
    """

    XFER_SEGMENT = 0x01
    XFER_ACK = 0x02
    XFER_REFUSE = 0x03
    KEEPALIVE = 0x04
    SESS_TERM = 0x05
    MSG_REJECT = 0x06
    SESS_INIT = 0x07


class TCPCLv4ContactFlags(IntFlag):
    """TCPCLv4 contact-header flags (RFC 9174, Section 4.2, Table 1).

    All reserved flag bits SHALL be set to 0 by the sender and ignored by
    the receiver.
    """

    CAN_TLS = 0x01


class TCPCLv4XferFlags(IntFlag):
    """TCPCLv4 XFER_SEGMENT / XFER_ACK flags (RFC 9174, Section 5.2.2, Table 5).

    XFER_ACK echoes the flags of the corresponding XFER_SEGMENT, including
    any bits the receiver cannot decode (Section 5.2.3).
    """

    END = 0x01
    START = 0x02


class TCPCLv4SessTermFlags(IntFlag):
    """TCPCLv4 SESS_TERM message flags (RFC 9174, Section 6.1, Table 8)."""

    REPLY = 0x01


class TCPCLv4SessTermReason(IntEnum):
    """TCPCLv4 SESS_TERM reason codes (RFC 9174, Section 6.1, Table 9)."""

    UNKNOWN = 0x00
    IDLE_TIMEOUT = 0x01
    VERSION_MISMATCH = 0x02
    BUSY = 0x03
    CONTACT_FAILURE = 0x04
    RESOURCE_EXHAUSTION = 0x05


class TCPCLv4XferRefuseReason(IntEnum):
    """TCPCLv4 XFER_REFUSE reason codes (RFC 9174, Section 5.2.4, Table 6)."""

    UNKNOWN = 0x00
    COMPLETED = 0x01
    NO_RESOURCES = 0x02
    RETRANSMIT = 0x03
    NOT_ACCEPTABLE = 0x04
    EXTENSION_FAILURE = 0x05
    SESSION_TERMINATING = 0x06


class TCPCLv4MsgRejectReason(IntEnum):
    """TCPCLv4 MSG_REJECT reason codes (RFC 9174, Section 5.1.2, Table 4)."""

    MESSAGE_TYPE_UNKNOWN = 0x01
    MESSAGE_UNSUPPORTED = 0x02
    MESSAGE_UNEXPECTED = 0x03


class TCPCLv4SessionExtItemFlags(IntFlag):
    """TCPCLv4 Session Extension Item flags (RFC 9174, Section 4.8, Table 3)."""

    CRITICAL = 0x01


class TCPCLv4TransferExtItemFlags(IntFlag):
    """TCPCLv4 Transfer Extension Item flags (RFC 9174, Section 5.2.5, Table 7)."""

    CRITICAL = 0x01
