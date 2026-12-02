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
           Enumerations for TCPCL versions and message types for v3 and v4.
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
    """TCPCL Versions (RFC 7242 / RFC 9174)."""

    V3 = 3
    V4 = 4


class TCPCLv3MessageType(IntEnum):
    """TCPCL v3 Message Types (RFC 7242, Section 5.1, Table 2).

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
    """TCPCL v3 contact-header flags (RFC 7242, Section 4.1, Table 1).

    The high nibble of the flags byte is reserved and must be ignored on
    receipt; senders should transmit zero.
    """

    ACK_REQUEST = 0x01
    REACTIVE_FRAGMENTATION = 0x02
    REFUSAL_SUPPORT = 0x04
    LENGTH_REQUEST = 0x08


class TCPCLv4MessageType(IntEnum):
    """TCPCL v4 Message Types (RFC 9174)."""

    SESS_INIT = 1
    KEEPALIVE = 2
    SESS_TERM = 3
    XFER_SEGMENT = 4
    XFER_ACK = 5
