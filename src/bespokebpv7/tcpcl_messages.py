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
            Hierarchy of TCPCL message types for v3 and v4.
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
from bespokebpv7.tcpcl_enum import TCPCLVersion
from bespokebpv7.utils import encode_sdnv

# RFC 9174 Sec 5.2.2: 1 flags byte + 8-byte Transfer ID. The Data length
# field (and any Transfer Extension Items, when S flag is set) follow this
# prefix and are validated separately in TCPCLv4XferSegment.unpack().
TCPCLV4_DATA_SEG_HEADER_SIZE = 9
# RFC 9174 Sec 5.2.3: 1 flags byte + 8-byte Transfer ID + 8-byte
# Acknowledged length.
TCPCLV4_XFER_ACK_HEADER_SIZE = 17

_MAX_SDNV_LEN = 10
MAX_UINT8 = 0xFF
MAX_KEEPALIVE_INTERVAL = 0xFFFF
MAX_REASON_CODE = 0x0F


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


class TCPCLMessage(dpkt.Packet):  # type: ignore[misc]
    """Base class for all TCPCL messages."""

    def update_length(self) -> None:
        """Update the message length field before serialization."""


class TCPCLv3Message(TCPCLMessage):
    """Base class for TCPCL v3 messages."""

    version = TCPCLVersion.V3


class TCPCLv3ContactHeader(dpkt.Packet):  # type: ignore[misc]
    """TCPCL v3 contact header (RFC 7242, Section 4.1, Figure 3).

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
        """Initialize a TCPCL v3 contact header."""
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
    """TCPCL v3 Data Segment message (RFC 7242, Section 5.2).

    Wire format: ``0x10 | (S << 1) | E`` followed by the SDNV-encoded
    data length and the bundle data. The low nibble of the flags byte holds
    the S/E flags and reserved bits, which are ignored on receipt. The high
    nibble is the message type.

    Handles the Start (S, 0x02) and End (E, 0x01) flags and encapsulates
    BPv7 bundles.
    """

    TYPE_NIBBLE = 0x1

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v3 Data Segment message.

        Accepts the same arguments as the parent ``TCPCLv3Message``;
        ``s_flag``, ``e_flag``, ``payload``, and ``bpv7`` default before
        super-init, so decoded or passed values replace them.

        """
        super().__init__(*args, **kwargs)
        self.s_flag = False
        self.e_flag = False
        self.payload = b""
        self.bpv7: BPv7 | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v3 Data Segment.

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
    """TCPCL v3 Ack Segment message (RFC 7242, Section 5.3).

    Wire format: ``0x20`` followed by the SDNV-encoded cumulative number
    of bytes acknowledged. The cumulative length is expected to be
    segment-boundary aligned; this codec does not enforce that (it is
    codec-only, mirroring the v4 posture).
    """

    TYPE_NIBBLE = 0x2

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v3 Ack message."""
        super().__init__(*args, **kwargs)
        self.acknowledged_length = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v3 Ack message.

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
    """TCPCL v3 Refuse Bundle message (RFC 7242, Section 5.4).

    Wire format: ``0x30 | reason_code`` where the reason code occupies the
    low nibble. Codes: 0x0 unknown, 0x1 complete, 0x2 resources exhausted,
    0x3 retransmit-all, 0x4-0x7 unassigned, 0x8-0xf reserved.
    """

    TYPE_NIBBLE = 0x3

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v3 Refuse Bundle message."""
        self.reason_code = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v3 Refuse Bundle message.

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
    """TCPCL v3 Keepalive message (RFC 7242, Section 5.6).

    Wire format: single byte ``0x40``. Reserved low-nibble bits are ignored
    on receipt.
    """

    TYPE_NIBBLE = 0x4

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v3 Keepalive message."""
        super().__init__(*args, **kwargs)
        self.payload = b""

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
    """TCPCL v3 Shutdown message (RFC 7242, Section 6.1).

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
        """Initialize a TCPCL v3 Shutdown message."""
        self.reason: int | None = None
        self.reconnection_delay: int | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v3 Shutdown message.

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
    """TCPCL v3 Length message (RFC 7242, Section 5.5).

    Wire format: ``0x60`` followed by the SDNV-encoded total bundle
    length. Only legal when the LENGTH_REQUEST flag was negotiated in the
    contact header, and only immediately before the first segment of a
    bundle (S=1 DATA_SEGMENT).
    """

    TYPE_NIBBLE = 0x6

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v3 Length message."""
        super().__init__(*args, **kwargs)
        self.bundle_length = 0
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v3 Length message.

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


class TCPCLv4Message(TCPCLMessage):
    """Base class for TCPCL v4 messages."""

    version = TCPCLVersion.V4


class TCPCLv4SessInit(TCPCLv4Message):
    """TCPCL v4 Session Initialization message."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v4 Session Initialization message."""
        super().__init__(*args, **kwargs)
        self.payload = b""

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the session init message payload."""
        self.payload = buf

    def __bytes__(self) -> bytes:
        """Serialize the session init message back into bytes.

        Returns:
            byte string of the session init message

        """
        return self.payload


class TCPCLv4Keepalive(TCPCLv4Message):
    """TCPCL v4 Keepalive message."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v4 Keepalive message."""
        super().__init__(*args, **kwargs)
        self.payload = b""

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the keepalive message payload."""
        self.payload = buf

    def __bytes__(self) -> bytes:
        """Serialize the keepalive message back into bytes.

        Returns:
            byte string of the keepalive message

        """
        return self.payload


class TCPCLv4SessTerm(TCPCLv4Message):
    """TCPCL v4 Session Termination message."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v4 Session Termination message."""
        super().__init__(*args, **kwargs)
        self.payload = b""

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the session term message payload."""
        self.payload = buf

    def __bytes__(self) -> bytes:
        """Serialize the session term message back into bytes.

        Returns:
            byte string of the session term message

        """
        return self.payload


class TCPCLv4XferSegment(TCPCLv4Message):
    """TCPCL v4 Transfer Segment message.

    Handles the Start (S) and End (E) flags and encapsulates BPv7 bundles.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v4 Transfer Segment message.

        Accepts the same arguments as the parent ``TCPCLv4Message``;
        ``s_flag``, ``e_flag``, ``transfer_id``, ``transfer_extension_items``,
        ``payload``, and ``bpv7`` are set after super-init with sensible
        defaults.

        ``data_length_override`` and ``ext_items_length_override`` are
        optional V&V-testing hooks: when set to an ``int``, ``__bytes__``
        emits that value as the declared Data length / Transfer Extension
        Items Length instead of the actual length of the real data, letting
        callers deliberately construct wire-malformed segments per
        ``AGENTS.md``'s testing philosophy. They default to ``None`` and are
        ignored in that case.

        """
        super().__init__(*args, **kwargs)
        self.s_flag = False
        self.e_flag = False
        self.transfer_id = 0
        self.transfer_extension_items: bytes = b""
        self.payload = b""
        self.bpv7: BPv7 | None = None
        self.data_length_override: int | None = None
        self.ext_items_length_override: int | None = None

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v4 Transfer Segment (RFC 9174 Sec 5.2.2).

        Raises:
            ValueError: Buffer too short for the transfer segment header,
                or the declared Data length does not exactly match the
                actual remaining buffer length.

        """
        if len(buf) < TCPCLV4_DATA_SEG_HEADER_SIZE:
            err_msg = "Buffer too short for TCPCLv4XferSegment header"
            raise ValueError(err_msg)

        # RFC 9174 Table 5: START = 0x02, END = 0x01.
        self.s_flag = bool(buf[0] & 0x02)
        self.e_flag = bool(buf[0] & 0x01)

        self.transfer_id = struct.unpack(">Q", buf[1:9])[0]

        offset = 9
        if self.s_flag:
            if len(buf) < offset + 4:
                err_msg = "Buffer too short for TCPCLv4XferSegment header"
                raise ValueError(err_msg)
            ext_len = struct.unpack(">I", buf[offset : offset + 4])[0]
            offset += 4
            if len(buf) < offset + ext_len:
                err_msg = "Buffer too short for TCPCLv4XferSegment header"
                raise ValueError(err_msg)
            self.transfer_extension_items = buf[offset : offset + ext_len]
            offset += ext_len
        else:
            self.transfer_extension_items = b""

        if len(buf) < offset + 8:
            err_msg = "Buffer too short for TCPCLv4XferSegment header"
            raise ValueError(err_msg)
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

        Returns:
            byte string of the transfer segment

        """
        # RFC 9174 Table 5: START = 0x02, END = 0x01.
        flags = 0
        if self.s_flag:
            flags |= 0x02
        if self.e_flag:
            flags |= 0x01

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
    """TCPCL v4 Transfer Ack message."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize a TCPCL v4 Transfer Ack message."""
        super().__init__(*args, **kwargs)
        self.s_flag = False
        self.e_flag = False
        self.transfer_id = 0
        self.acknowledged_length = 0

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a TCPCL v4 Transfer Ack message (RFC 9174 Sec 5.2.3).

        Raises:
            ValueError: Buffer too short for the transfer ack header.

        """
        if len(buf) < TCPCLV4_XFER_ACK_HEADER_SIZE:
            err_msg = "Buffer too short for TCPCLv4XferAck"
            raise ValueError(err_msg)
        # RFC 9174 Table 5: START = 0x02, END = 0x01.
        self.s_flag = bool(buf[0] & 0x02)
        self.e_flag = bool(buf[0] & 0x01)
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
        return struct.pack(">BQQ", flags, self.transfer_id, self.acknowledged_length)
