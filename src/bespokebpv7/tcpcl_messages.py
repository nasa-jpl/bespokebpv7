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

*******************************************************************************
  Title: TCP Convergence Layer Messages
  Author: Nate Richard
  Modified: 09/22/2026
  Company: JPL
  Date:   09/22/2026

  File: tcpcl_messages.py
  Description:
            Hierarchy of TCPCLv3/TCPCLv4 message types.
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

import contextlib
import struct
from typing import Any, ClassVar, NoReturn

import dpkt  # type: ignore[import-untyped]

from bespokebpv7.bpv7 import BPv7
from bespokebpv7.tcpcl_enum import (
    TCPCLv4ContactFlags,
    TCPCLv4MsgRejectReason,
    TCPCLv4SessionExtItemFlags,
    TCPCLv4SessTermFlags,
    TCPCLv4SessTermReason,
    TCPCLv4TransferExtItemFlags,
    TCPCLv4XferRefuseReason,
    TCPCLVersion,
)
from bespokebpv7.utils import encode_sdnv

# RFC 9174 Sec 5.2.2: 1 flags byte + 8-byte Transfer ID. The Data length
# field (and any Transfer Extension Items, when S flag is set) follow this
# prefix and are validated separately in TCPCLv4XferSegment.unpack().
TCPCLV4_DATA_SEG_HEADER_SIZE = 9
# RFC 9174 Sec 5.2.3: 1 flags byte + 8-byte Transfer ID + 8-byte
# Acknowledged length.
TCPCLV4_XFER_ACK_HEADER_SIZE = 17
# RFC 9174 Sec 4.2, Figure 16: 4-byte "dtn!" magic + 1-byte version +
# 1-byte flags.
TCPCLV4_CONTACT_HEADER_SIZE = 6
# RFC 9174 Sec 4.6, Figure 19: fixed part of SESS_INIT before the
# variable-length Node ID (2 keepalive + 8 Segment MRU + 8 Transfer MRU
# + 2 Node ID Length).
TCPCLV4_SESS_INIT_FIXED_SIZE = 20

MAX_UINT16 = 0xFFFF
MAX_UINT32 = 0xFFFFFFFF
MAX_UINT64 = 0xFFFFFFFFFFFFFFFF

_MAX_SDNV_LEN = 10
MAX_UINT8 = 0xFF
MAX_KEEPALIVE_INTERVAL = 0xFFFF
MAX_REASON_CODE = 0x0F
SESS_TERM_LEN = 2
MSG_REJECT_LEN = 2
XFER_REFUSE_LEN = 9


def _scan_sdnv(buf: bytes | bytearray, offset: int) -> tuple[int, int] | None:
    """Scan an SDNV at ``offset`` in ``buf``.

    Returns:
        ``(value, bytes_consumed)``, or ``None`` if the buffer ends
        before the SDNV terminates.

    Raises:
        ValueError: If the SDNV exceeds the 10-byte maximum length.

    """
    value = 0
    end = min(offset + _MAX_SDNV_LEN, len(buf))
    for i in range(offset, end):
        byte = buf[i]
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, i - offset + 1
        if i - offset + 1 == _MAX_SDNV_LEN:
            msg = (
                f"SDNV at offset {offset} exceeds the 10-byte maximum "
                f"(byte 0x{byte:02x} at offset {i})"
            )
            raise ValueError(msg)
    return None


def _decode_sdnv_exact(
    buf: bytes | bytearray,
    offset: int,
    ctx: str,
) -> tuple[int, int]:
    """Decode an SDNV that must be fully present in ``buf``.

    Returns:
        ``(value, bytes_consumed)``.

    Raises:
        ValueError: If the SDNV is truncated or exceeds 10 bytes.

    """
    try:
        scanned = _scan_sdnv(buf, offset)
    except ValueError as exc:
        msg = f"{ctx}: {exc}"
        raise ValueError(msg) from exc
    if scanned is None:
        byte = buf[offset] if offset < len(buf) else 0
        msg = f"{ctx}: truncated SDNV at offset {offset} (byte 0x{byte:02x})"
        raise ValueError(msg)
    return scanned


def _raise_v3(cls: str, buf: bytes | bytearray, offset: int, detail: str) -> NoReturn:
    byte = buf[offset] if offset < len(buf) else 0
    msg = f"TCPCLv3 {cls} at offset {offset} (byte 0x{byte:02x}): {detail}"
    raise ValueError(msg)


def _raise_v4(cls: str, buf: bytes | bytearray, offset: int, detail: str) -> NoReturn:
    byte = buf[offset] if offset < len(buf) else 0
    msg = f"TCPCLv4 {cls} at offset {offset} (byte 0x{byte:02x}): {detail}"
    raise ValueError(msg)


class TCPCLMessage(dpkt.Packet):  # type: ignore[misc]
    """Base class for all TCPCLv3/TCPCLv4 messages."""

    def update_length(self) -> None:
        """Update the message length field before serialization."""


class TCPCLv3Message(TCPCLMessage):
    """Base class for TCPCLv3 messages."""

    version = TCPCLVersion.V3


class TCPCLv3ContactHeader(dpkt.Packet):  # type: ignore[misc]
    """TCPCLv3 contact header (RFC 7242, Section 4.1, Figure 3).

    Sent by both peers at the start of a v3 session. Wire format::

        "dtn!" | 0x03 | flags(1) | keepalive_interval(2, big-endian) |
        SDNV eid_len | eid bytes (UTF-8)

    The SDNV length is the UTF-8 *byte* length of the EID, not the
    character count. The high nibble of ``flags`` is reserved; it is
    ignored on receipt and should be transmitted as zero.
    """

    MAGIC = b"dtn!"
    VERSION = 0x03
    FIXED_LEN = 8  # 4 magic + 1 version + 1 flags + 2 keepalive

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 contact header."""
        # Defaults precede super().__init__: dpkt decodes a positional buffer
        # inside super and applies keyword arguments in the no-buffer path, so
        # any value set here is replaced by a decoded or passed value.
        self.flags: int = 0
        self.keepalive_interval: int = 0
        self.local_eid: str = ""
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the contact header.

        Raises:
            ValueError: Bad magic, unsupported version, or truncation.

        """
        ctx = "TCPCLv3ContactHeader"
        if len(buf) < self.FIXED_LEN:
            _raise_v3(
                "ContactHeader",
                buf,
                len(buf),
                f"buffer too short for contact header "
                f"({len(buf)} of {self.FIXED_LEN} fixed bytes)",
            )
        if buf[:4] != self.MAGIC:
            _raise_v3(
                "ContactHeader",
                buf,
                0,
                f"bad magic {buf[:4]!r}, expected b'dtn!'",
            )
        if buf[4] != self.VERSION:
            _raise_v3(
                "ContactHeader",
                buf,
                4,
                f"unsupported version 0x{buf[4]:02x}, expected 0x03",
            )
        self.flags = buf[5]
        self.keepalive_interval = struct.unpack(">H", buf[6:8])[0]
        eid_len, sdnv_len = _decode_sdnv_exact(buf, 8, ctx)
        eid_start = 8 + sdnv_len
        eid_end = eid_start + eid_len
        if len(buf) < eid_end:
            byte = buf[eid_start - 1] if eid_start <= len(buf) else 0
            msg = (
                f"{ctx} at offset {eid_start} (byte 0x{byte:02x}): "
                f"truncated EID, declared {eid_len} bytes, "
                f"only {len(buf) - eid_start} available"
            )
            raise ValueError(msg)
        if len(buf) > eid_end:
            msg = (
                f"{ctx} at offset {eid_end} (byte 0x{buf[eid_end]:02x}): "
                f"{len(buf) - eid_end} trailing bytes after contact header"
            )
            raise ValueError(msg)
        try:
            self.local_eid = buf[eid_start:eid_end].decode("utf-8")
        except UnicodeDecodeError as exc:
            msg = f"{ctx} at offset {eid_start}: EID is not valid UTF-8 ({exc})"
            raise ValueError(msg) from exc

    def __bytes__(self) -> bytes:
        """Serialize the contact header back into bytes.

        Returns:
            byte string of the contact header

        Raises:
            ValueError: If keepalive_interval is outside 0-65535, flags
                is outside 0-255, or the EID is not valid UTF-8.

        """
        if not 0 <= self.keepalive_interval <= MAX_KEEPALIVE_INTERVAL:
            msg = (
                f"keepalive_interval {self.keepalive_interval} "
                f"out of range (0-{MAX_KEEPALIVE_INTERVAL})"
            )
            raise ValueError(msg)
        if not 0 <= self.flags <= MAX_UINT8:
            msg = f"flags {self.flags} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        eid_bytes = self.local_eid.encode("utf-8")
        return (
            self.MAGIC
            + bytes([self.VERSION, self.flags])
            + struct.pack(">H", self.keepalive_interval)
            + encode_sdnv(len(eid_bytes))
            + eid_bytes
        )


class TCPCLv3DataSegment(TCPCLv3Message):
    """TCPCLv3 Data Segment message (RFC 7242, Section 5.2).

    Wire format: ``0x10 | (S << 1) | E`` followed by the SDNV-encoded
    data length and the bundle data. The low nibble of the flags byte holds
    the S/E flags and reserved bits, which are ignored on receipt. The high
    nibble is the message type.

    Handles the Start (S, 0x02) and End (E, 0x01) flags and encapsulates
    BPv7 bundles.
    """

    TYPE_NIBBLE = 0x1

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 Data Segment message.

        Accepts the same arguments as the parent ``TCPCLv3Message``;
        ``s_flag``, ``e_flag``, ``payload``, and ``bpv7`` default before
        super-init, so decoded or passed values replace them.

        """
        self.s_flag = False
        self.e_flag = False
        self.payload = b""
        self.bpv7: BPv7 | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv3 Data Segment.

        Raises:
            ValueError: Buffer too short, truncated SDNV, wrong type nibble,
                or trailing bytes after the segment.

        """
        # Clear any BPv7 from a previous unpack so a non-final segment
        # cannot serialize the old bundle.
        self.bpv7 = None
        if len(buf) < 1:
            _raise_v3(
                "DataSegment",
                buf,
                0,
                "buffer too short for segment header",
            )
        header = buf[0]
        if header >> 4 != self.TYPE_NIBBLE:
            _raise_v3(
                "DataSegment",
                buf,
                0,
                f"wrong message type nibble 0x{header >> 4:x}, expected 0x1",
            )
        self.s_flag = bool(header & 0x02)
        self.e_flag = bool(header & 0x01)

        data_len, sdnv_len = _decode_sdnv_exact(buf, 1, "TCPCLv3 DataSegment")
        payload_start = 1 + sdnv_len
        payload_end = payload_start + data_len
        if len(buf) < payload_end:
            msg = (
                f"TCPCLv3 DataSegment at offset 0 (byte 0x{header:02x}): "
                f"SDNV data_len {data_len} exceeds remaining "
                f"{len(buf) - payload_start} bytes"
            )
            raise ValueError(msg)
        if len(buf) > payload_end:
            msg = (
                f"TCPCLv3 DataSegment at offset {payload_end} "
                f"(byte 0x{buf[payload_end]:02x}): {len(buf) - payload_end} "
                f"trailing bytes after segment"
            )
            raise ValueError(msg)

        self.payload = buf[payload_start:payload_end]

        # Extract BPv7 if single-segment (S=1, E=1)
        if self.s_flag and self.e_flag:
            with contextlib.suppress(ValueError, TypeError):
                self.bpv7 = BPv7(self.payload)

    def __bytes__(self) -> bytes:
        """Serialize the data segment back into bytes.

        When ``bpv7`` is set it takes precedence over ``payload``: the
        serialized body is ``bytes(self.bpv7)``. ``payload`` is used only
        when ``bpv7`` is ``None``.

        Returns:
            byte string of the data segment

        """
        header = (
            (self.TYPE_NIBBLE << 4)
            | (0x02 if self.s_flag else 0)
            | (0x01 if self.e_flag else 0)
        )
        data = bytes(self.bpv7) if self.bpv7 else self.payload
        return bytes([header]) + encode_sdnv(len(data)) + data


class TCPCLv3DataAck(TCPCLv3Message):
    """TCPCLv3 Ack Segment message (RFC 7242, Section 5.3).

    Wire format: ``0x20`` followed by the SDNV-encoded cumulative number
    of bytes acknowledged. The cumulative length is expected to be
    segment-boundary aligned; this codec does not enforce that (it is
    codec-only, mirroring the v4 posture).
    """

    TYPE_NIBBLE = 0x2

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 Ack message."""
        self.acknowledged_length = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv3 Ack message.

        Raises:
            ValueError: Buffer too short, truncated SDNV, wrong type nibble,
                trailing bytes, or acknowledged_length out of range.

        """
        if len(buf) < 1:
            _raise_v3("AckSegment", buf, 0, "buffer too short for ack header")
        header = buf[0]
        if header >> 4 != self.TYPE_NIBBLE:
            _raise_v3(
                "AckSegment",
                buf,
                0,
                f"wrong message type nibble 0x{header >> 4:x}, expected 0x2",
            )
        ack_len, sdnv_len = _decode_sdnv_exact(buf, 1, "TCPCLv3 AckSegment")
        total = 1 + sdnv_len
        # _decode_sdnv_exact already rejects a truncated SDNV, so only trailing
        # bytes can make the lengths differ here.
        if len(buf) != total:
            msg = (
                f"TCPCLv3 AckSegment at offset {total} "
                f"(byte 0x{buf[total]:02x}): {len(buf) - total} trailing bytes"
            )
            raise ValueError(msg)
        self.acknowledged_length = ack_len

    def __bytes__(self) -> bytes:
        """Serialize the ack message back into bytes.

        Returns:
            byte string of the ack message

        Raises:
            ValueError: If acknowledged_length is negative.

        """
        if self.acknowledged_length < 0:
            msg = f"acknowledged_length {self.acknowledged_length} must be non-negative"
            raise ValueError(msg)
        return bytes([self.TYPE_NIBBLE << 4]) + encode_sdnv(self.acknowledged_length)


class TCPCLv3RefuseBundle(TCPCLv3Message):
    """TCPCLv3 Refuse Bundle message (RFC 7242, Section 5.4).

    Wire format: ``0x30 | reason_code`` where the reason code occupies the
    low nibble. Codes: 0x0 unknown, 0x1 complete, 0x2 resources exhausted,
    0x3 retransmit-all, 0x4-0x7 unassigned, 0x8-0xf reserved.
    """

    TYPE_NIBBLE = 0x3

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 Refuse Bundle message."""
        self.reason_code = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv3 Refuse Bundle message.

        Raises:
            ValueError: Buffer too short, wrong type nibble, or trailing bytes.

        """
        if len(buf) < 1:
            _raise_v3("RefuseBundle", buf, 0, "buffer too short for refuse header")
        header = buf[0]
        if header >> 4 != self.TYPE_NIBBLE:
            _raise_v3(
                "RefuseBundle",
                buf,
                0,
                f"wrong message type nibble 0x{header >> 4:x}, expected 0x3",
            )
        if len(buf) != 1:
            msg = (
                f"TCPCLv3 RefuseBundle at offset 1 (byte 0x{buf[1]:02x}): "
                f"{len(buf) - 1} trailing bytes"
            )
            raise ValueError(msg)
        self.reason_code = header & 0x0F

    def __bytes__(self) -> bytes:
        """Serialize the refuse message back into bytes.

        Returns:
            byte string of the refuse message

        Raises:
            ValueError: If reason_code is outside 0-15.

        """
        if not 0 <= self.reason_code <= MAX_REASON_CODE:
            msg = f"reason_code {self.reason_code} out of range (0-{MAX_REASON_CODE})"
            raise ValueError(msg)
        return bytes([(self.TYPE_NIBBLE << 4) | self.reason_code])


class TCPCLv3Keepalive(TCPCLv3Message):
    """TCPCLv3 Keepalive message (RFC 7242, Section 5.6).

    Wire format: single byte ``0x40``. Reserved low-nibble bits are ignored
    on receipt.
    """

    TYPE_NIBBLE = 0x4

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 Keepalive message."""
        self.payload = b""
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the keepalive message.

        Raises:
            ValueError: Buffer too short, wrong type nibble, or trailing bytes.

        """
        if len(buf) < 1:
            _raise_v3("Keepalive", buf, 0, "buffer too short for keepalive")
        header = buf[0]
        if header >> 4 != self.TYPE_NIBBLE:
            _raise_v3(
                "Keepalive",
                buf,
                0,
                f"wrong message type nibble 0x{header >> 4:x}, expected 0x4",
            )
        if len(buf) != 1:
            msg = (
                f"TCPCLv3 Keepalive at offset 1 (byte 0x{buf[1]:02x}): "
                f"{len(buf) - 1} trailing bytes"
            )
            raise ValueError(msg)
        self.payload = b""

    def __bytes__(self) -> bytes:
        r"""Serialize the keepalive message back into bytes.

        Returns:
            byte string ``b"\x40"``

        """
        return b"\x40"


class TCPCLv3Shutdown(TCPCLv3Message):
    """TCPCLv3 Shutdown message (RFC 7242, Section 6.1).

    Wire format: ``0x50 | (R << 1) | D`` where the optional 1-byte reason
    code follows when R (0x02) is set, and the optional SDNV reconnection
    delay follows when D (0x01) is set. A delay of 0 means "do not
    reconnect"; an absent delay field means "reconnect at will".

    Reason codes: 0x00 unknown, 0x01 shutdown complete, 0x02 user timeout.
    Other values are unassigned and ignored on receipt.
    """

    TYPE_NIBBLE = 0x5
    REASON_NAMES: ClassVar[dict[int, str]] = {
        0x00: "unknown",
        0x01: "shutdown complete",
        0x02: "user timeout",
    }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 Shutdown message."""
        self.reason: int | None = None
        self.reconnection_delay: int | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv3 Shutdown message.

        Raises:
            ValueError: Buffer too short, wrong type nibble, truncated
                reason/delay fields, or trailing bytes.

        """
        if len(buf) < 1:
            _raise_v3("Shutdown", buf, 0, "buffer too short for shutdown header")
        header = buf[0]
        if header >> 4 != self.TYPE_NIBBLE:
            _raise_v3(
                "Shutdown",
                buf,
                0,
                f"wrong message type nibble 0x{header >> 4:x}, expected 0x5",
            )
        offset = 1
        self.reason = None
        self.reconnection_delay = None
        if header & 0x02:
            if len(buf) < offset + 1:
                _raise_v3(
                    "Shutdown",
                    buf,
                    offset,
                    "truncated reason byte",
                )
            self.reason = buf[offset]
            offset += 1
        if header & 0x01:
            delay, sdnv_len = _decode_sdnv_exact(buf, offset, "TCPCLv3 Shutdown")
            self.reconnection_delay = delay
            offset += sdnv_len
        if len(buf) != offset:
            msg = (
                f"TCPCLv3 Shutdown at offset {offset} (byte 0x{buf[offset]:02x}): "
                f"{len(buf) - offset} trailing bytes"
            )
            raise ValueError(msg)

    def __bytes__(self) -> bytes:
        """Serialize the shutdown message back into bytes.

        Returns:
            byte string of the shutdown message

        Raises:
            ValueError: If reason is outside 0-255 or reconnection_delay
                is negative.

        """
        header = self.TYPE_NIBBLE << 4
        if self.reason is not None:
            if not 0 <= self.reason <= MAX_UINT8:
                msg = f"reason {self.reason} out of range (0-{MAX_UINT8})"
                raise ValueError(msg)
            header |= 0x02
        if self.reconnection_delay is not None:
            if self.reconnection_delay < 0:
                msg = (
                    f"reconnection_delay {self.reconnection_delay} must be non-negative"
                )
                raise ValueError(msg)
            header |= 0x01
        out = bytes([header])
        if self.reason is not None:
            out += bytes([self.reason])
        if self.reconnection_delay is not None:
            out += encode_sdnv(self.reconnection_delay)
        return out


class TCPCLv3Length(TCPCLv3Message):
    """TCPCLv3 Length message (RFC 7242, Section 5.5).

    Wire format: ``0x60`` followed by the SDNV-encoded total bundle
    length. Only legal when the LENGTH_REQUEST flag was negotiated in the
    contact header, and only immediately before the first segment of a
    bundle (S=1 DATA_SEGMENT).
    """

    TYPE_NIBBLE = 0x6

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv3 Length message."""
        self.bundle_length = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv3 Length message.

        Raises:
            ValueError: Buffer too short, wrong type nibble, truncated
                SDNV, or trailing bytes.

        """
        if len(buf) < 1:
            _raise_v3("Length", buf, 0, "buffer too short for length header")
        header = buf[0]
        if header >> 4 != self.TYPE_NIBBLE:
            _raise_v3(
                "Length",
                buf,
                0,
                f"wrong message type nibble 0x{header >> 4:x}, expected 0x6",
            )
        bundle_length, sdnv_len = _decode_sdnv_exact(buf, 1, "TCPCLv3 Length")
        total = 1 + sdnv_len
        # _decode_sdnv_exact already rejects a truncated SDNV, so only trailing
        # bytes can make the lengths differ here.
        if len(buf) != total:
            msg = (
                f"TCPCLv3 Length at offset {total} "
                f"(byte 0x{buf[total]:02x}): {len(buf) - total} trailing bytes"
            )
            raise ValueError(msg)
        self.bundle_length = bundle_length

    def __bytes__(self) -> bytes:
        """Serialize the length message back into bytes.

        Returns:
            byte string of the length message

        Raises:
            ValueError: If bundle_length is negative.

        """
        if self.bundle_length < 0:
            msg = f"bundle_length {self.bundle_length} must be non-negative"
            raise ValueError(msg)
        return bytes([self.TYPE_NIBBLE << 4]) + encode_sdnv(self.bundle_length)


class TCPCLv4ContactHeader(dpkt.Packet):  # type: ignore[misc]
    """TCPCLv4 contact header (RFC 9174, Section 4.2, Figure 16).

    Sent by both peers at the start of a v4 session. Wire format::

        "dtn!" | 0x04 | flags(1)

    This is a fixed 6-octet element; it is not a ``TCPCLv4Message`` and
    carries no message type. ``CAN_TLS`` (0x01) is the only assigned flag;
    all reserved flag bits SHALL be sent as 0 and ignored on receipt
    (Section 4.2, Table 1). On serialization, only the assigned bits are
    emitted.
    """

    MAGIC = b"dtn!"
    VERSION = 0x04
    FIXED_LEN = TCPCLV4_CONTACT_HEADER_SIZE

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 contact header."""
        self.flags: int = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the contact header.

        Raises ``ValueError`` on bad magic, unsupported version, wrong
        length, or trailing bytes.

        """
        if len(buf) < self.FIXED_LEN:
            _raise_v4(
                "ContactHeader",
                buf,
                len(buf) - 1 if buf else 0,
                f"buffer too short for contact header "
                f"({len(buf)} of {self.FIXED_LEN} bytes)",
            )
        if buf[:4] != self.MAGIC:
            _raise_v4(
                "ContactHeader", buf, 0, f"bad magic {buf[:4]!r}, expected b'dtn!'"
            )
        if buf[4] != self.VERSION:
            _raise_v4(
                "ContactHeader",
                buf,
                4,
                f"unsupported version 0x{buf[4]:02x}, expected 0x04",
            )
        if len(buf) > self.FIXED_LEN:
            _raise_v4(
                "ContactHeader",
                buf,
                self.FIXED_LEN,
                f"{len(buf) - self.FIXED_LEN} trailing bytes after contact header",
            )
        # Reserved flag bits are ignored on receipt (RFC 9174 Sec 4.2).
        self.flags = buf[5]

    def __bytes__(self) -> bytes:
        """Serialize the contact header back into bytes.

        Returns:
            byte string of the contact header with reserved flag bits
            cleared (RFC 9174 Sec 4.2)

        Raises:
            ValueError: If flags is outside 0-255.

        """
        if not 0 <= self.flags <= MAX_UINT8:
            msg = f"flags {self.flags} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        mask = int(TCPCLv4ContactFlags.CAN_TLS)
        return self.MAGIC + bytes([self.VERSION, self.flags & mask])

    @property
    def can_tls(self) -> bool:
        """True if the CAN_TLS flag is set (RFC 9174, Table 1)."""
        return bool(self.flags & int(TCPCLv4ContactFlags.CAN_TLS))


class _TCPCLv4ExtensionItem(dpkt.Packet):  # type: ignore[misc]
    """Base class for TCPCLv4 extension item TLV containers.

    Wire format (Figures 20 and 25)::

        Item Flags (U8) | Item Type (U16) | Item Length (U16) |
        Item Value (variable)

    Flags, type, length, and value are all preserved verbatim so that
    items unknown to the implementation round-trip byte-exact. The
    reserved flag bits are carried through unchanged (the peer's
    CRITICAL indication must survive a decode/encode cycle).
    """

    FLAG_ENUM: ClassVar[type[Any]]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize an extension item."""
        self.flags: int = 0
        self.item_type: int = 0
        self.item_value: bytes = b""
        super().__init__(*args, **kwargs)

    @property
    def critical(self) -> bool:
        """True if the CRITICAL flag is set (RFC 9174, Tables 3 and 7)."""
        return bool(self.flags & 0x01)

    @property
    def item_length(self) -> int:
        """Declared Item Length (derived from ``item_value``)."""
        return len(self.item_value)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into an extension item.

        Raises ``ValueError`` when the buffer is too short, the declared
        Item Length disagrees with the remaining bytes, or trailing bytes
        remain.

        """
        cls = type(self).__name__
        hdr = 5
        if len(buf) < hdr:
            _raise_v4(
                cls,
                buf,
                len(buf) - 1 if buf else 0,
                f"buffer too short for extension item header "
                f"({len(buf)} of {hdr} bytes)",
            )
        self.flags = buf[0]
        self.item_type = struct.unpack(">H", buf[1:3])[0]
        item_length = struct.unpack(">H", buf[3:5])[0]
        value_end = hdr + item_length
        if len(buf) < value_end:
            _raise_v4(
                cls,
                buf,
                len(buf) - 1 if buf else 0,
                f"truncated item value, declared {item_length} bytes, "
                f"only {len(buf) - hdr} available",
            )
        if len(buf) > value_end:
            _raise_v4(
                cls,
                buf,
                value_end,
                f"{len(buf) - value_end} trailing bytes after extension item",
            )
        self.item_value = buf[hdr:value_end]

    def __bytes__(self) -> bytes:
        """Serialize the extension item back into bytes.

        Returns:
            byte string of the extension item

        Raises:
            ValueError: If field values are out of range.

        """
        cls = type(self).__name__
        if not 0 <= self.flags <= MAX_UINT8:
            msg = f"{cls} flags {self.flags} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        if not 0 <= self.item_type <= MAX_UINT16:
            msg = f"{cls} item_type {self.item_type} out of range (0-{MAX_UINT16})"
            raise ValueError(msg)
        if len(self.item_value) > MAX_UINT16:
            msg = (
                f"{cls} item_value of {len(self.item_value)} bytes exceeds "
                f"the 65535-byte Item Length field"
            )
            raise ValueError(msg)
        return (
            bytes([self.flags])
            + struct.pack(">H H", self.item_type, len(self.item_value))
            + self.item_value
        )

    def __eq__(self, other: object) -> bool:
        """Compare two extension items by their wire-relevant fields.

        Returns:
            True when both operands are extension items with equal wire
            fields.

        """
        if not isinstance(other, _TCPCLv4ExtensionItem):
            return NotImplemented
        return (
            self.flags == other.flags
            and self.item_type == other.item_type
            and self.item_value == other.item_value
        )

    def __hash__(self) -> int:
        """Hash on the wire-relevant fields.

        Returns:
            Hash of the flags, item type, and item value.

        """
        return hash((self.flags, self.item_type, self.item_value))


class TCPCLv4SessionExtensionItem(_TCPCLv4ExtensionItem):
    """TCPCLv4 Session Extension Item (RFC 9174, Section 4.8, Figure 20).

    Carried in the Session Extension Items list of SESS_INIT. ``CRITICAL``
    (0x01) indicates the receiving peer must handle the item (Table 3);
    the codec does not act on it. Unknown item types round-trip
    byte-exact.
    """

    FLAG_ENUM = TCPCLv4SessionExtItemFlags


class TCPCLv4TransferExtensionItem(_TCPCLv4ExtensionItem):
    """TCPCLv4 Transfer Extension Item (RFC 9174, Section 5.2.5, Figure 25).

    Carried in the Transfer Extension Items list of an XFER_SEGMENT with
    the START flag set. ``CRITICAL`` (0x01) indicates the receiving peer
    must handle the item (Table 7); the codec does not act on it.
    Unknown item types round-trip byte-exact.
    """

    FLAG_ENUM = TCPCLv4TransferExtItemFlags


def _walk_transfer_ext_items(buf: bytes, base_offset: int) -> None:
    """Check that each Transfer Extension Item stays inside its list.

    Walks the Item Flags, Item Type, and Item Length fields (Figure 25) and
    rejects any item whose declared Item Length runs past the end of the
    list. RFC 9174 Sec 5.2.2 treats such a segment as a failed reception.
    A truncated item header or overrunning Item Length raises ``ValueError``
    naming the item offset.

    """
    offset = 0
    while offset < len(buf):
        hdr = 5
        if len(buf) - offset < hdr:
            _raise_v4(
                "XferSegment",
                buf,
                base_offset + offset,
                f"truncated Transfer Extension Item header at offset "
                f"{base_offset + offset}",
            )
        item_len = struct.unpack(">H", buf[offset + 3 : offset + 5])[0]
        item_end = offset + hdr + item_len
        if item_end > len(buf):
            _raise_v4(
                "XferSegment",
                buf,
                base_offset + offset,
                f"Transfer Extension Item at offset {base_offset + offset} "
                f"declares {item_len} value bytes, only "
                f"{len(buf) - offset - hdr} available",
            )
        offset = item_end


class TCPCLv4Message(TCPCLMessage):
    """Base class for TCPCLv4 messages."""

    version = TCPCLVersion.V4


class TCPCLv4SessInit(TCPCLv4Message):
    """TCPCLv4 Session Initialization message (RFC 9174, Section 4.6).

    Wire format (Figure 19)::

        Keepalive Interval (U16) | Segment MRU (U64) | Transfer MRU (U64) |
        Node ID Length (U16) | Node ID Data (variable) |
        Session Extension Items Length (U32) | Session Extension Items (var.)

    The Node ID is kept as raw bytes; ``node_id_str`` is a display-only,
    best-effort UTF-8 decode and carries no validity guarantee. Unknown
    session extension items are parsed and re-serialized verbatim.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 Session Initialization message."""
        self.keepalive_interval: int = 0
        self.segment_mru: int = 0
        self.transfer_mru: int = 0
        self.node_id: bytes = b""
        self.session_extension_items: list[TCPCLv4SessionExtensionItem] = []
        super().__init__(*args, **kwargs)

    @property
    def node_id_str(self) -> str:
        """Node ID decoded as UTF-8 (best-effort, display-only)."""
        return self.node_id.decode("utf-8", errors="replace")

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the session init message.

        Raises ``ValueError`` when the buffer is too short, the declared
        Node ID or Session Extension Items Length disagrees with the
        remaining bytes, or trailing bytes remain.

        """
        cls = "SessInit"
        if len(buf) < TCPCLV4_SESS_INIT_FIXED_SIZE:
            _raise_v4(
                cls,
                buf,
                len(buf) - 1 if buf else 0,
                f"buffer too short for SESS_INIT fixed fields "
                f"({len(buf)} of {TCPCLV4_SESS_INIT_FIXED_SIZE} bytes)",
            )
        self.keepalive_interval = struct.unpack(">H", buf[0:2])[0]
        self.segment_mru = struct.unpack(">Q", buf[2:10])[0]
        self.transfer_mru = struct.unpack(">Q", buf[10:18])[0]
        node_id_len = struct.unpack(">H", buf[18:20])[0]
        offset = 20
        node_id_end = offset + node_id_len
        if len(buf) < node_id_end:
            _raise_v4(
                cls,
                buf,
                len(buf) - 1 if buf else 0,
                f"truncated Node ID, declared {node_id_len} bytes, "
                f"only {len(buf) - offset} available",
            )
        self.node_id = buf[offset:node_id_end]
        offset = node_id_end
        if len(buf) < offset + 4:
            _raise_v4(
                cls,
                buf,
                len(buf) - 1 if buf else 0,
                f"buffer too short for Session Extension Items Length "
                f"({len(buf) - offset} of 4 bytes)",
            )
        ext_items_len = struct.unpack(">I", buf[offset : offset + 4])[0]
        ext_items_start = offset + 4
        ext_items_end = ext_items_start + ext_items_len
        if len(buf) != ext_items_end:
            if len(buf) < ext_items_end:
                detail = (
                    f"truncated Session Extension Items, declared "
                    f"{ext_items_len} bytes, only {len(buf) - ext_items_start} "
                    f"available"
                )
                offset = len(buf) - 1 if buf else 0
            else:
                detail = (
                    f"{len(buf) - ext_items_end} trailing bytes after Session "
                    f"Extension Items"
                )
                offset = ext_items_end
            _raise_v4(cls, buf, offset, detail)
        self.session_extension_items = self._parse_extension_items(
            buf[ext_items_start:ext_items_end], ext_items_start
        )

    @staticmethod
    def _parse_extension_items(
        buf: bytes, base_offset: int
    ) -> list[TCPCLv4SessionExtensionItem]:
        items: list[TCPCLv4SessionExtensionItem] = []
        offset = 0
        while offset < len(buf):
            hdr = 5
            if len(buf) - offset < hdr:
                _raise_v4(
                    "SessInit",
                    buf,
                    base_offset + offset,
                    f"truncated Session Extension Item header at offset "
                    f"{base_offset + offset}",
                )
            item_len = struct.unpack(">H", buf[offset + 3 : offset + 5])[0]
            item_end = offset + hdr + item_len
            if item_end > len(buf):
                _raise_v4(
                    "SessInit",
                    buf,
                    base_offset + offset,
                    f"Session Extension Item at offset {base_offset + offset} "
                    f"declares {item_len} value bytes, only "
                    f"{len(buf) - offset - hdr} available",
                )
            item = TCPCLv4SessionExtensionItem()
            item.unpack(buf[offset:item_end])
            items.append(item)
            offset = item_end
        return items

    def __bytes__(self) -> bytes:
        """Serialize the session init message back into bytes.

        Returns:
            byte string of the session init message

        Raises:
            ValueError: If field values are out of range.

        """
        if not 0 <= self.keepalive_interval <= MAX_UINT16:
            msg = (
                f"keepalive_interval {self.keepalive_interval} "
                f"out of range (0-{MAX_UINT16})"
            )
            raise ValueError(msg)
        if not 0 <= self.segment_mru <= MAX_UINT64:
            msg = f"segment_mru {self.segment_mru} out of range (0-{MAX_UINT64})"
            raise ValueError(msg)
        if not 0 <= self.transfer_mru <= MAX_UINT64:
            msg = f"transfer_mru {self.transfer_mru} out of range (0-{MAX_UINT64})"
            raise ValueError(msg)
        node_id = bytes(self.node_id)
        if len(node_id) > MAX_UINT16:
            msg = (
                f"node_id of {len(node_id)} bytes exceeds "
                f"the {MAX_UINT16}-byte Node ID field"
            )
            raise ValueError(msg)
        ext_items = b"".join(bytes(item) for item in self.session_extension_items)
        if len(ext_items) > MAX_UINT32:
            msg = (
                f"session extension items of {len(ext_items)} bytes exceed "
                f"the {MAX_UINT32}-byte Session Extension Items field"
            )
            raise ValueError(msg)
        return (
            struct.pack(">H", self.keepalive_interval)
            + struct.pack(">Q", self.segment_mru)
            + struct.pack(">Q", self.transfer_mru)
            + struct.pack(">H", len(node_id))
            + node_id
            + struct.pack(">I", len(ext_items))
            + ext_items
        )


class TCPCLv4Keepalive(TCPCLv4Message):
    """TCPCLv4 Keepalive message (RFC 9174, Section 5.1.1).

    A one-octet message type with no additional data.
    """

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the keepalive message.

        Raises ``ValueError`` if any bytes are present.

        """
        if len(buf) != 0:
            _raise_v4(
                type(self).__name__,
                buf,
                0,
                f"KEEPALIVE carries no body, got {len(buf)} trailing bytes",
            )

    def __bytes__(self) -> bytes:
        """Serialize the keepalive message back into bytes.

        Returns:
            byte string of the keepalive message (empty)

        """
        return b""


class TCPCLv4SessTerm(TCPCLv4Message):
    """TCPCLv4 Session Termination message (RFC 9174, Section 6.1).

    Wire format (Figure 27)::

        Message Flags (U8) | Reason Code (U8)

    ``REPLY`` (0x01) indicates an acknowledgment of an earlier SESS_TERM
    (Table 8). The reason code is interpreted according to Table 9; an
    unrecognized reason is preserved verbatim rather than rejected.

    Reserved flag bits are ignored on receipt and masked to 0 on
    serialization, per the general reserved-bit rule (Section 6.1), so a
    received value with reserved bits set does not round-trip unchanged.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 Session Termination message."""
        self.flags: int = 0
        self.reason: int = TCPCLv4SessTermReason.UNKNOWN
        super().__init__(*args, **kwargs)

    @property
    def reply(self) -> bool:
        """True if the REPLY flag is set (RFC 9174, Table 8)."""
        return bool(self.flags & int(TCPCLv4SessTermFlags.REPLY))

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the session term message.

        Raises ``ValueError`` if the buffer is not exactly 2 bytes.

        """
        cls = "SessTerm"
        if len(buf) != SESS_TERM_LEN:
            if len(buf) < SESS_TERM_LEN:
                offset = len(buf) - 1 if buf else 0
                detail = (
                    f"buffer too short for SESS_TERM "
                    f"({len(buf)} of {SESS_TERM_LEN} bytes)"
                )
            else:
                offset = SESS_TERM_LEN
                detail = f"{len(buf) - SESS_TERM_LEN} trailing bytes after SESS_TERM"
            _raise_v4(cls, buf, offset, detail)
        # Reserved flag bits are ignored on receipt (RFC 9174 Sec 6.1).
        self.flags = buf[0]
        self.reason = buf[1]

    def __bytes__(self) -> bytes:
        """Serialize the session term message back into bytes.

        Returns:
            byte string of the session term message with reserved flag
            bits cleared (RFC 9174 Sec 6.1)

        Raises:
            ValueError: If field values are out of range.

        """
        if not 0 <= self.flags <= MAX_UINT8:
            msg = f"flags {self.flags} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        if not 0 <= self.reason <= MAX_UINT8:
            msg = f"reason {self.reason} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        return bytes([self.flags & int(TCPCLv4SessTermFlags.REPLY), self.reason])


class TCPCLv4MsgReject(TCPCLv4Message):
    """TCPCLv4 Message Rejection message (RFC 9174, Section 5.1.2).

    Wire format (Figure 21)::

        Reason Code (U8) | Rejected Message Header (1 octet)

    Reason codes are defined in Table 4: ``MESSAGE_TYPE_UNKNOWN`` (0x01),
    ``MESSAGE_UNSUPPORTED`` (0x02), ``MESSAGE_UNEXPECTED`` (0x03).
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 Message Rejection message."""
        self.reason: int = TCPCLv4MsgRejectReason.MESSAGE_TYPE_UNKNOWN
        self.rejected_message_header: int = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the message reject message.

        Raises ``ValueError`` if the buffer is not exactly 2 bytes.

        """
        cls = "MsgReject"
        if len(buf) != MSG_REJECT_LEN:
            if len(buf) < MSG_REJECT_LEN:
                offset = len(buf) - 1 if buf else 0
                detail = (
                    f"buffer too short for MSG_REJECT "
                    f"({len(buf)} of {MSG_REJECT_LEN} bytes)"
                )
            else:
                offset = MSG_REJECT_LEN
                detail = f"{len(buf) - MSG_REJECT_LEN} trailing bytes after MSG_REJECT"
            _raise_v4(cls, buf, offset, detail)
        self.reason = buf[0]
        self.rejected_message_header = buf[1]

    def __bytes__(self) -> bytes:
        """Serialize the message reject message back into bytes.

        Returns:
            byte string of the message reject message

        Raises:
            ValueError: If field values are out of range.

        """
        if not 0 <= self.reason <= MAX_UINT8:
            msg = f"reason {self.reason} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        if not 0 <= self.rejected_message_header <= MAX_UINT8:
            msg = (
                f"rejected_message_header {self.rejected_message_header} "
                f"out of range (0-{MAX_UINT8})"
            )
            raise ValueError(msg)
        return bytes([self.reason, self.rejected_message_header])


class TCPCLv4XferRefuse(TCPCLv4Message):
    """TCPCLv4 Transfer Refuse message (RFC 9174, Section 5.2.4).

    Wire format (Figure 24)::

        Reason Code (U8) | Transfer ID (U64)

    Reason codes are defined in Table 6. Unrecognized reason codes
    (including the 0xF0-0xFF private/experimental range) are preserved
    verbatim.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 Transfer Refuse message."""
        self.reason: int = TCPCLv4XferRefuseReason.UNKNOWN
        self.transfer_id: int = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the transfer refuse message.

        Raises ``ValueError`` if the buffer is not exactly 9 bytes.

        """
        cls = "XferRefuse"
        if len(buf) != XFER_REFUSE_LEN:
            if len(buf) < XFER_REFUSE_LEN:
                offset = len(buf) - 1 if buf else 0
                detail = (
                    f"buffer too short for XFER_REFUSE "
                    f"({len(buf)} of {XFER_REFUSE_LEN} bytes)"
                )
            else:
                offset = XFER_REFUSE_LEN
                detail = (
                    f"{len(buf) - XFER_REFUSE_LEN} trailing bytes after XFER_REFUSE"
                )
            _raise_v4(cls, buf, offset, detail)
        self.reason = buf[0]
        self.transfer_id = struct.unpack(">Q", buf[1:9])[0]

    def __bytes__(self) -> bytes:
        """Serialize the transfer refuse message back into bytes.

        Returns:
            byte string of the transfer refuse message

        Raises:
            ValueError: If field values are out of range.

        """
        if not 0 <= self.reason <= MAX_UINT8:
            msg = f"reason {self.reason} out of range (0-{MAX_UINT8})"
            raise ValueError(msg)
        if not 0 <= self.transfer_id <= MAX_UINT64:
            msg = f"transfer_id {self.transfer_id} out of range (0-{MAX_UINT64})"
            raise ValueError(msg)
        return bytes([self.reason]) + struct.pack(">Q", self.transfer_id)


class TCPCLv4XferSegment(TCPCLv4Message):
    """TCPCLv4 Transfer Segment message.

    Handles the Start (S) and End (E) flags and encapsulates BPv7 bundles.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 Transfer Segment message.

        Accepts the same arguments as the parent ``TCPCLv4Message``;
        ``s_flag``, ``e_flag``, ``transfer_id``, ``transfer_extension_items``,
        ``payload``, and ``bpv7`` get defaults before super-init, so fields
        decoded from a positional buffer are not overwritten.

        ``data_length_override``, ``ext_items_length_override``, and
        ``reserved_flags_override`` are optional V&V-testing hooks: when set
        to an ``int``, ``__bytes__`` emits that value (as the declared Data
        length / Transfer Extension Items Length / the flag bits outside
        Table 5) instead of the actual value, letting callers deliberately
        construct wire-malformed segments per ``AGENTS.md``'s testing
        philosophy. They default to ``None`` and are ignored in that case.

        """
        self.s_flag = False
        self.e_flag = False
        self.transfer_id = 0
        self.transfer_extension_items: bytes = b""
        self.payload = b""
        self.bpv7: BPv7 | None = None
        self.data_length_override: int | None = None
        self.ext_items_length_override: int | None = None
        # Flag bits outside Table 5 (START/END). Carried through on receipt
        # so an acknowledgment can echo them (RFC 9174 Sec 5.2.3). Cleared on
        # normal serialization per RFC 9174 Sec 5.2.2; use
        # ``reserved_flags_override`` to re-emit them deliberately.
        self.reserved_flags = 0
        # V&V hook: when set to an int, ``__bytes__`` ORs that value into the
        # flag byte instead of clearing the reserved bits. Defaults to None.
        self.reserved_flags_override: int | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv4 Transfer Segment (RFC 9174 Sec 5.2.2).

        Raises:
            ValueError: Buffer too short for the transfer segment header,
                or the declared Data length does not exactly match the
                actual remaining buffer length.

        """
        # Clear any stale bundle from an earlier unpack so a non-final
        # segment cannot serialize the old bundle.
        self.bpv7 = None
        if len(buf) < TCPCLV4_DATA_SEG_HEADER_SIZE:
            err_msg = "Buffer too short for TCPCLv4XferSegment header"
            raise ValueError(err_msg)

        # RFC 9174 Table 5: START = 0x02, END = 0x01.
        self.s_flag = bool(buf[0] & 0x02)
        self.e_flag = bool(buf[0] & 0x01)
        self.reserved_flags = buf[0] & 0xFC

        self.transfer_id = struct.unpack(">Q", buf[1:9])[0]

        offset = 9
        ext_start = 0
        if self.s_flag:
            if len(buf) < offset + 4:
                err_msg = "Buffer too short for TCPCLv4XferSegment header"
                raise ValueError(err_msg)
            ext_len = struct.unpack(">I", buf[offset : offset + 4])[0]
            offset += 4
            if len(buf) < offset + ext_len:
                err_msg = "Buffer too short for TCPCLv4XferSegment header"
                raise ValueError(err_msg)
            ext_start = offset
            self.transfer_extension_items = buf[offset : offset + ext_len]
            offset += ext_len
        else:
            self.transfer_extension_items = b""

        if len(buf) < offset + 8:
            err_msg = "Buffer too short for TCPCLv4XferSegment header"
            raise ValueError(err_msg)
        # Walk the list only after the outer header fields are readable, so a
        # truncated buffer keeps reporting the header error.
        if self.s_flag:
            _walk_transfer_ext_items(self.transfer_extension_items, ext_start)
        data_length = struct.unpack(">Q", buf[offset : offset + 8])[0]
        offset += 8

        if len(buf) - offset != data_length:
            err_msg = (
                "TCPCLv4XferSegment declared Data length does not match "
                "remaining buffer"
            )
            raise ValueError(err_msg)

        self.payload = buf[offset : offset + data_length]

        # Extract BPv7 if single-segment (S=1, E=1).
        if self.s_flag and self.e_flag:
            with contextlib.suppress(ValueError, TypeError):
                self.bpv7 = BPv7(self.payload)

    def __bytes__(self) -> bytes:
        """Serialize the transfer segment back into bytes (RFC 9174 Sec 5.2.2).

        Reserved flag bits (outside Table 5) are cleared on the wire. The
        decoded ``reserved_flags`` attribute is retained on the instance for
        inspection and for echo by an acknowledgment; set
        ``reserved_flags_override`` to re-emit them deliberately.

        Returns:
            byte string of the transfer segment

        """
        # RFC 9174 Table 5: START = 0x02, END = 0x01.
        flags = 0
        if self.s_flag:
            flags |= 0x02
        if self.e_flag:
            flags |= 0x01

        if self.reserved_flags_override is not None:
            flags |= self.reserved_flags_override
        data = bytes(self.bpv7) if self.bpv7 else self.payload

        body = struct.pack(">BQ", flags, self.transfer_id)

        if self.s_flag:
            ext_len = (
                self.ext_items_length_override
                if self.ext_items_length_override is not None
                else len(self.transfer_extension_items)
            )
            body += struct.pack(">I", ext_len) + self.transfer_extension_items

        declared_data_len = (
            self.data_length_override
            if self.data_length_override is not None
            else len(data)
        )
        body += struct.pack(">Q", declared_data_len) + data

        return body


class TCPCLv4XferAck(TCPCLv4Message):
    """TCPCLv4 Transfer Ack message (RFC 9174, Section 5.2.3, Figure 23).

    The ``Message Flags`` octet uses the same Table 5 bits as
    XFER_SEGMENT (``s_flag`` = START 0x02, ``e_flag`` = END 0x01).
    RFC 9174 Section 5.2.3 requires the flags to match the acknowledged
    XFER_SEGMENT, including bits the receiver cannot decode. That rule
    overrides the general reserved-bit rule (sent as 0, ignored on
    receipt) for XFER_ACK only, so the flags are echoed verbatim rather
    than masked or derived.

    Wire format::

        Message Flags (U8) | Transfer ID (U64) | Acknowledged length (U64)
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCLv4 Transfer Ack message."""
        self.s_flag = False
        self.e_flag = False
        self.transfer_id = 0
        self.acknowledged_length = 0
        # Flag bits outside Table 5 (START/END). RFC 9174 Sec 5.2.3 requires
        # an ack to echo them from the acknowledged XFER_SEGMENT, so they are
        # carried through unchanged rather than cleared.
        self.reserved_flags = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCLv4 Transfer Ack message (RFC 9174 Sec 5.2.3).

        Raises ``ValueError`` when the buffer is too short for the header or
        carries trailing bytes.

        """
        if len(buf) < TCPCLV4_XFER_ACK_HEADER_SIZE:
            _raise_v4("XferAck", buf, 0, "Buffer too short for TCPCLv4XferAck")
        if len(buf) > TCPCLV4_XFER_ACK_HEADER_SIZE:
            trailing = len(buf) - TCPCLV4_XFER_ACK_HEADER_SIZE
            _raise_v4(
                "XferAck",
                buf,
                TCPCLV4_XFER_ACK_HEADER_SIZE,
                f"{trailing} trailing bytes after TCPCLv4XferAck",
            )
        # RFC 9174 Table 5: START = 0x02, END = 0x01.
        self.s_flag = bool(buf[0] & 0x02)
        self.e_flag = bool(buf[0] & 0x01)
        self.reserved_flags = buf[0] & 0xFC
        self.transfer_id = struct.unpack(">Q", buf[1:9])[0]
        self.acknowledged_length = struct.unpack(">Q", buf[9:17])[0]

    def __bytes__(self) -> bytes:
        """Serialize the transfer ack message back into bytes (RFC 9174 Sec 5.2.3).

        Returns:
            byte string of the transfer ack message

        """
        flags = 0
        if self.s_flag:
            flags |= 0x02
        if self.e_flag:
            flags |= 0x01
        flags |= self.reserved_flags
        return struct.pack(">BQQ", flags, self.transfer_id, self.acknowledged_length)
