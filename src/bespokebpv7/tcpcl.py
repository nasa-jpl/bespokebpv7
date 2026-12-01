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
 Title: TCP Convergence Layer Main Parser
 Author: Nate Richard
 Modified: 11/24/2026
 Company: JPL
 Date:   11/24/2026

 File: tcpcl.py
 Description:
           Main parser and stream handler for TCPCLv3 and TCPCLv4.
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
from typing import Any

import dpkt

from bespokebpv7.bpv7 import BPv7
from bespokebpv7.tcpcl_enum import (
    TCPCLv3MessageType,
    TCPCLv4MessageType,
    TCPCLVersion,
)
from bespokebpv7.tcpcl_messages import (
    _MAX_SDNV_LEN,
    TCPCLV4_CONTACT_HEADER_SIZE,
    TCPCLV4_DATA_SEG_HEADER_SIZE,
    TCPCLV4_SESS_INIT_FIXED_SIZE,
    TCPCLV4_XFER_ACK_HEADER_SIZE,
    TCPCLMessage,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLv3Keepalive,
    TCPCLv3Length,
    TCPCLv3RefuseBundle,
    TCPCLv3Shutdown,
    TCPCLv4ContactHeader,
    TCPCLv4Keepalive,
    TCPCLv4MsgReject,
    TCPCLv4SessInit,
    TCPCLv4SessTerm,
    TCPCLv4XferAck,
    TCPCLv4XferRefuse,
    TCPCLv4XferSegment,
    _scan_sdnv,
)

__all__ = ["TCPCLStreamParser", "TCPCLv4"]

# Version/Type mapping for TCPCLv4 only (RFC 9174). v3 dispatch happens in
# TCPCLStreamParser on the one-byte type nibble; the contact header is not a
# message and is never in this map.
MESSAGE_MAP: dict[tuple[TCPCLVersion, int], type[TCPCLMessage]] = {
    (TCPCLVersion.V4, TCPCLv4MessageType.XFER_SEGMENT): TCPCLv4XferSegment,
    (TCPCLVersion.V4, TCPCLv4MessageType.XFER_ACK): TCPCLv4XferAck,
    (TCPCLVersion.V4, TCPCLv4MessageType.XFER_REFUSE): TCPCLv4XferRefuse,
    (TCPCLVersion.V4, TCPCLv4MessageType.KEEPALIVE): TCPCLv4Keepalive,
    (TCPCLVersion.V4, TCPCLv4MessageType.SESS_TERM): TCPCLv4SessTerm,
    (TCPCLVersion.V4, TCPCLv4MessageType.MSG_REJECT): TCPCLv4MsgReject,
    (TCPCLVersion.V4, TCPCLv4MessageType.SESS_INIT): TCPCLv4SessInit,
}

MAGIC = b"dtn!"
# Offset of the version octet within the contact header.
_VERSION_OCTET_INDEX = len(MAGIC)


# Conservative cap on an in-progress multi-segment transfer buffer.
MAX_TRANSFER_BUFFER_SIZE = 64 * 1024 * 1024
# Hard cap on the contact-header buffer for v3 streams. A peer advertising a
# larger SDNV EID length than this is treated as malformed.
_CONTACT_HEADER_FIXED_LEN = 8
MAX_CONTACT_HEADER_SIZE = 64 * 1024
# Implementation limit: RFC 9174 sets no maximum on the Session and Transfer
# Extension Items lists. The stream parser checks the declared length as soon
# as it is readable, so an oversized list is rejected before its bytes are
# buffered.
MAX_EXTENSION_ITEMS_LENGTH = 64 * 1024

# v3 high nibble -> message class, used by the stream parser.
_V3_MESSAGE_CLASSES: dict[int, type[TCPCLMessage]] = {
    TCPCLv3MessageType.DATA_SEGMENT: TCPCLv3DataSegment,
    TCPCLv3MessageType.ACK_SEGMENT: TCPCLv3DataAck,
    TCPCLv3MessageType.REFUSE_BUNDLE: TCPCLv3RefuseBundle,
    TCPCLv3MessageType.KEEPALIVE: TCPCLv3Keepalive,
    TCPCLv3MessageType.SHUTDOWN: TCPCLv3Shutdown,
    TCPCLv3MessageType.LENGTH: TCPCLv3Length,
}


XFER_SEGMENT_START_FLAG = 0x02
_FIXED_V4_LEN = {
    TCPCLv4MessageType.KEEPALIVE: 1,
    TCPCLv4MessageType.SESS_TERM: 3,
    TCPCLv4MessageType.MSG_REJECT: 3,
    TCPCLv4MessageType.XFER_ACK: 1 + TCPCLV4_XFER_ACK_HEADER_SIZE,
    TCPCLv4MessageType.XFER_REFUSE: 10,
}


def _v4_sess_init_len(
    buf: bytes | bytearray,
    offset: int,
    body_offset: int,
) -> int | None:
    """Return the SESS_INIT element length at ``offset``, or None if truncated.

    Returns:
        Total element length (type byte included), or None when the buffer is too short.

    Raises:
        ValueError: If the declared Session Extension Items Length exceeds
            ``MAX_EXTENSION_ITEMS_LENGTH``. Raised as soon as the length field
            is readable, before the caller waits for those bytes.

    """
    if len(buf) < body_offset + TCPCLV4_SESS_INIT_FIXED_SIZE:
        return None
    node_id_len = int(struct.unpack(">H", buf[body_offset + 18 : body_offset + 20])[0])
    ext_items_len_offset = body_offset + TCPCLV4_SESS_INIT_FIXED_SIZE + node_id_len
    if len(buf) < ext_items_len_offset + 4:
        return None
    ext_items_len = int(
        struct.unpack(">I", buf[ext_items_len_offset : ext_items_len_offset + 4])[0]
    )
    if ext_items_len > MAX_EXTENSION_ITEMS_LENGTH:
        msg = (
            f"TCPCLv4: SESS_INIT Session Extension Items Length {ext_items_len} "
            f"at offset {ext_items_len_offset} exceeds MAX_EXTENSION_ITEMS_LENGTH "
            f"{MAX_EXTENSION_ITEMS_LENGTH}"
        )
        raise ValueError(msg)
    return ext_items_len_offset + 4 + ext_items_len - offset


def _v4_xfer_segment_len(
    buf: bytes | bytearray,
    offset: int,
    body_offset: int,
) -> int | None:
    """Return the XFER_SEGMENT element length at ``offset``, or None if truncated.

    Returns:
        Total element length (type byte included), or None when the buffer is too short.

    Raises:
        ValueError: If the declared data length exceeds
            ``MAX_TRANSFER_BUFFER_SIZE``. Raised before the caller waits for
            those bytes.

    """
    if len(buf) < body_offset + TCPCLV4_DATA_SEG_HEADER_SIZE:
        return None
    flags = buf[body_offset]
    pos = body_offset + TCPCLV4_DATA_SEG_HEADER_SIZE
    if flags & XFER_SEGMENT_START_FLAG:
        if len(buf) < pos + 4:
            return None
        ext_len = int(struct.unpack(">I", buf[pos : pos + 4])[0])
        if ext_len > MAX_EXTENSION_ITEMS_LENGTH:
            msg = (
                f"TCPCLv4: XFER_SEGMENT Transfer Extension Items Length {ext_len} "
                f"at offset {pos} exceeds MAX_EXTENSION_ITEMS_LENGTH "
                f"{MAX_EXTENSION_ITEMS_LENGTH}"
            )
            raise ValueError(msg)
        pos += 4 + ext_len
        if len(buf) < pos:
            return None
    if len(buf) < pos + 8:
        return None
    data_len = int(struct.unpack(">Q", buf[pos : pos + 8])[0])
    # Reject before the caller waits for data_len more bytes. This is an
    # implementation limit: RFC 9174 sets no maximum segment length.
    if data_len > MAX_TRANSFER_BUFFER_SIZE:
        msg = (
            f"TCPCLv4: XFER_SEGMENT data length {data_len} exceeds "
            f"MAX_TRANSFER_BUFFER_SIZE {MAX_TRANSFER_BUFFER_SIZE}"
        )
        raise ValueError(msg)
    return pos + 8 + data_len - offset


def _v4_message_len(buf: bytes | bytearray, offset: int) -> int | None:
    """Return the total length of the v4 element at ``offset``, or None.

    The total length includes the one-octet message type at ``buf[offset]``.
    Three phases, in order: (1) check the type octet against
    ``TCPCLv4MessageType``; (2) return the fixed length from ``_FIXED_V4_LEN``
    for types that have one; (3) otherwise derive the length from the body
    with ``_v4_sess_init_len`` (SESS_INIT) or ``_v4_xfer_segment_len``
    (XFER_SEGMENT). Returns ``None`` (not an error) when ``buf`` ends before
    the length is determinable; ``buf`` must cover at least the octet at
    ``offset``.

    Returns:
        The element's total length in bytes, or ``None`` if the buffer ends
        before the length is determinable.

    Raises:
        ValueError: On an unknown message type at ``offset`` (offset named,
            like v3 errors), or on an XFER_SEGMENT whose declared data length
            exceeds ``MAX_TRANSFER_BUFFER_SIZE``.

    """
    if len(buf) <= offset:
        return None
    msg_type = buf[offset]
    try:
        msg_type_enum = TCPCLv4MessageType(msg_type)
    except ValueError:
        msg = f"TCPCLv4: unknown message type 0x{msg_type:02x} at offset {offset}"
        raise ValueError(msg) from None

    fixed = _FIXED_V4_LEN.get(msg_type_enum)
    if fixed is not None:
        return fixed
    body_offset = offset + 1
    if msg_type_enum is TCPCLv4MessageType.SESS_INIT:
        return _v4_sess_init_len(buf, offset, body_offset)
    return _v4_xfer_segment_len(buf, offset, body_offset)


class TCPCLv4(dpkt.Packet):  # type: ignore[misc]
    """
    TCP Convergence Layer v4 (RFC 9174) element packet.

    Holds exactly one RFC 9174 v4 element per buffer: either the 6-byte
    contact header (``dtn!`` + 0x04 + flags) or exactly one complete message
    (one-octet type, not self-delimiting). Lengths are derived from the
    element's own bytes by ``_v4_message_len`` (total element length, type
    byte included); trailing bytes after the element raise ``ValueError``.
    v3 buffers raise ``ValueError`` directing callers to
    ``TCPCLStreamParser``. ``__bytes__`` emits the bare RFC 9174 bytes of
    the element — never a ``dtn!``/length wrapper. v4 stream parsing goes
    through ``TCPCLStreamParser``.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize TCPCLv4 with optional version and message attributes."""
        self.version: TCPCLVersion | None = None
        self.message_type: int | None = None
        self.message: TCPCLMessage | TCPCLv4ContactHeader | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into a single RFC 9174 v4 element.

        Raises:
            ValueError: Buffer too short, a v3 buffer (v3 streams must be
                parsed with ``TCPCLStreamParser``), bad contact header,
                unknown message type, or trailing bytes after the element
                (offset named).

        """
        if buf[:4] == MAGIC:
            if len(buf) >= _VERSION_OCTET_INDEX + 1 and buf[4] == TCPCLVersion.V3:
                err_msg = (
                    "TCPCLv3 uses RFC 7242 framing without per-message length "
                    "prefixes; parse v3 streams with TCPCLStreamParser"
                )
                raise ValueError(err_msg)
            # Fixed 6-octet contact header (RFC 9174, Section 4.2, Figure 16).
            header = TCPCLv4ContactHeader()
            header.unpack(buf)
            self.version = TCPCLVersion.V4
            self.message_type = None
            self.message = header
            return

        total = _v4_message_len(buf, 0)
        if total is None:
            err_msg = "Buffer too short for TCPCLv4 message at offset 0"
            raise ValueError(err_msg)
        if total < len(buf):
            err_msg = (
                f"Trailing bytes after TCPCLv4 element: element ends at "
                f"offset {total}, buffer has {len(buf)} bytes"
            )
            raise ValueError(err_msg)
        # total == len(buf): exactly one complete message element.
        msg_type = buf[0]
        msg_cls = MESSAGE_MAP[TCPCLVersion.V4, msg_type]
        msg: TCPCLMessage = msg_cls()
        msg.unpack(buf[1:])
        self.version = TCPCLVersion.V4
        self.message_type = msg_type
        self.message = msg

    def __bytes__(self) -> bytes:
        """Serialize the TCPCLv4 element back into bytes.

        Returns:
            byte string of the bare RFC 9174 element (contact header or
                type byte + message bytes)

        Raises:
            AttributeError: Could not determine the v4 message type

        """
        if self.message is None:
            return b""

        if isinstance(self.message, TCPCLv4ContactHeader):
            return bytes(self.message)

        version = getattr(self.message, "version", self.version)
        if version is None:
            err_msg = "TCPCLv4 version not set"
            raise AttributeError(err_msg)
        if version == TCPCLVersion.V3:
            err_msg = (
                "TCPCLv3 messages have no per-message framing; serialize "
                "them directly and use TCPCLStreamParser to parse streams"
            )
            raise AttributeError(err_msg)

        # Reverse-lookup: classes don't store their type.
        msg_type = None
        for (v, t), cls in MESSAGE_MAP.items():
            if v == version and isinstance(self.message, cls):
                msg_type = t
                break

        if msg_type is None:
            err_msg = "Could not determine TCPCLv4 message type"
            raise AttributeError(err_msg)

        return bytes([int(msg_type)]) + bytes(self.message)

    def __str__(self) -> str:
        """Human-readable string representation of the TCPCLv4 element.

        Returns:
            string representation of the TCPCLv4 element

        """
        if self.message is None:
            return "TCPCLv4 Element (Empty)"
        return (
            f"TCPCLv4 Element - Version: "
            f"{self.version.name if self.version else 'None'}, "
            f"Type: {self.message_type}, Msg: {self.message!r}"
        )

    def __repr__(self) -> str:
        """Return a developer-friendly string representation of the TCPCLv4 element.

        Returns:
            string representation of the TCPCLv4 element

        """
        return f"TCPCLv4(version={self.version}, message={self.message!r})"


def _v3_contact_header_len(buf: bytes | bytearray) -> int | None:
    """Return the total contact-header length, or None if undetermined.

    Returns:
        The total header length in bytes, or None if more bytes are needed.

    Raises:
        ValueError: If the claimed EID length exceeds the cap.

    """
    if len(buf) < _CONTACT_HEADER_FIXED_LEN:
        return None
    scanned = _scan_sdnv(buf, _CONTACT_HEADER_FIXED_LEN)
    if scanned is None:
        return None
    eid_len, sdnv_len = scanned
    total = _CONTACT_HEADER_FIXED_LEN + sdnv_len + eid_len
    if total > MAX_CONTACT_HEADER_SIZE:
        msg = (
            f"TCPCLv3 ContactHeader: declared EID length {eid_len} exceeds "
            f"the {MAX_CONTACT_HEADER_SIZE}-byte cap"
        )
        raise ValueError(msg)
    return total


def _sdnv_or_none(
    buf: bytes | bytearray,
    off: int,
    offset: int,
    what: str,
) -> tuple[int, int] | None:
    if len(buf) - off >= _MAX_SDNV_LEN and _scan_sdnv(buf, off) is None:
        msg = f"{what} at offset {offset}: SDNV exceeds {_MAX_SDNV_LEN} bytes"
        raise ValueError(msg)
    return _scan_sdnv(buf, off)


def _v3_shutdown_len(buf: bytes | bytearray, offset: int, header: int) -> int | None:
    pos = offset + 1
    if header & 0x02:
        if len(buf) < pos + 1:
            return None
        pos += 1
    if header & 0x01:
        sdnv = _sdnv_or_none(buf, pos, offset, "TCPCLv3 Shutdown")
        if sdnv is None:
            return None
        pos += sdnv[1]
    return pos - offset


def _v3_message_len(buf: bytes | bytearray, offset: int) -> int | None:
    """Return the total length of the v3 message at ``offset``.

    Returns:
        The total message length in bytes, or None if more bytes are needed.

    Raises:
        ValueError: On a structurally invalid message (unknown type, bad SDNV).

    """
    if len(buf) <= offset:
        return None
    header = buf[offset]
    type_nibble = header >> 4
    try:
        msg_cls = _V3_MESSAGE_CLASSES[type_nibble]
    except KeyError:
        msg = (
            f"TCPCLv3: unknown message type nibble 0x{type_nibble:x} at offset {offset}"
        )
        raise ValueError(msg) from None

    if msg_cls in {TCPCLv3RefuseBundle, TCPCLv3Keepalive}:
        return 1
    if msg_cls is TCPCLv3Shutdown:
        return _v3_shutdown_len(buf, offset, header)
    # All remaining types lead with an SDNV whose value occupies the rest.
    sdnv = _sdnv_or_none(buf, offset + 1, offset, f"TCPCLv3 {msg_cls.__name__}")
    if sdnv is None:
        return None
    _, sdnv_len = sdnv
    if msg_cls is TCPCLv3DataSegment:
        return 1 + sdnv_len + sdnv[0]
    return 1 + sdnv_len


# A parsed stream element (contact header or a bare message).
StreamElement = TCPCLv4 | TCPCLMessage | TCPCLv3ContactHeader | TCPCLv4ContactHeader
StreamElements = list[StreamElement]


class TCPCLStreamParser:
    """Helper class for extracting TCPCLv3/TCPCLv4 messages from a byte stream.

    Detects the TCPCLv3/TCPCLv4 version from the leading ``dtn!`` magic (RFC 7242 for
    v3, RFC 9174 for v4). v4 streams yield the ``TCPCLv4ContactHeader``
    (once) followed by bare v4 message instances; v3 streams yield a
    ``TCPCLv3ContactHeader`` (once) followed by bare v3 message instances.
    v3 parse errors are fatal: ``feed()`` raises ``ValueError`` naming the
    offset and offending byte, and the connection must be torn down (v3 has
    no resynchronisation). v4 parse errors are equally fatal: ``feed()``
    raises ``ValueError`` naming the offset (fail-fast, no resync, no silent
    skipping).

    Also reassembles BPv7 bundles split across multiple data/transfer
    segments; see docs/guides/tcpcl_parsing.md#bpv7-bundle-extraction for
    the full reassembly contract and its known limitations.
    """

    def __init__(self) -> None:
        """Initialize the stream parser with an empty buffer."""
        self.buffer = bytearray()
        self._transfer_buffer: bytearray | None = None
        self._mode: str | None = None  # None (undecided), "v3", or "v4"
        self._v3_header_parsed = False
        self._v4_header_parsed = False

    def _handle_segment(self, message: TCPCLv3DataSegment | TCPCLv4XferSegment) -> None:
        """Feed one data/transfer segment into the reassembly state machine.

        See docs/guides/tcpcl_parsing.md#bpv7-bundle-extraction for the
        full set of edge-case rules (stale-transfer abort, orphan
        discard, buffer cap) this implements.
        """
        if message.s_flag and message.e_flag:
            # Single-segment case already handled by unpack(); nothing to do.
            return

        if message.s_flag:
            # New transfer starting; discard any stale in-progress buffer.
            self._transfer_buffer = bytearray(message.payload)
            return

        if not message.e_flag:
            # Middle segment with no transfer in progress is an orphan.
            if self._transfer_buffer is not None:
                self._transfer_buffer.extend(message.payload)
                if len(self._transfer_buffer) > MAX_TRANSFER_BUFFER_SIZE:
                    self._transfer_buffer = None
            return

        # Terminal (e_flag-only) segment.
        if self._transfer_buffer is not None:
            self._transfer_buffer.extend(message.payload)
            if len(self._transfer_buffer) > MAX_TRANSFER_BUFFER_SIZE:
                self._transfer_buffer = None
                return
            full_bytes = bytes(self._transfer_buffer)
            self._transfer_buffer = None
            with contextlib.suppress(ValueError, TypeError):
                message.bpv7 = BPv7(full_bytes)
        else:
            # Degenerate case: terminal segment with no preceding start.
            with contextlib.suppress(ValueError, TypeError):
                message.bpv7 = BPv7(message.payload)

    def _feed_v3(
        self,
        out: StreamElements,
    ) -> None:
        if not self._v3_header_parsed:
            total = _v3_contact_header_len(self.buffer)
            if total is None or len(self.buffer) < total:
                return
            header_bytes = bytes(self.buffer[:total])
            header = TCPCLv3ContactHeader()
            header.unpack(header_bytes)
            # Only consume the header bytes once it decoded successfully.
            del self.buffer[:total]
            self._v3_header_parsed = True
            out.append(header)

        while True:
            if not self.buffer:
                return
            offset = 0
            msg_len = _v3_message_len(self.buffer, offset)
            if msg_len is None:
                return
            if len(self.buffer) < msg_len:
                return
            msg_bytes = bytes(self.buffer[:msg_len])
            msg_type_byte = msg_bytes[0]
            msg_cls = _V3_MESSAGE_CLASSES[msg_type_byte >> 4]
            msg = msg_cls()
            msg.unpack(msg_bytes)
            # Only consume bytes once the message decoded successfully, so a
            # failed parse leaves the offending bytes in the buffer.
            del self.buffer[:msg_len]

            if isinstance(msg, TCPCLv3DataSegment):
                self._handle_segment(msg)
            elif isinstance(msg, TCPCLv3Shutdown):
                self._transfer_buffer = None

            out.append(msg)

    def _detect_mode(self) -> None:
        """Decide v3 vs v4 from the leading bytes, or raise if invalid.

        Raises:
            ValueError: If the stream does not start with the ``dtn!`` magic
                or the version byte is not 3 or 4.

        """
        if self.buffer and self.buffer[0] != ord("d"):
            byte = self.buffer[0]
            msg = f"TCPCLStreamParser: bad magic at offset 0: 0x{byte:02x}"
            raise ValueError(msg)
        prefix = MAGIC
        if len(self.buffer) < len(prefix) + 1:
            # Not enough bytes to decide yet; validate what we have.
            for i, b in enumerate(self.buffer):
                if b != prefix[i]:
                    byte = b
                    msg = f"TCPCLStreamParser: bad magic at offset {i}: 0x{byte:02x}"
                    raise ValueError(msg)
            return
        for i, b in enumerate(prefix):
            if self.buffer[i] != b:
                byte = self.buffer[i]
                msg = f"TCPCLStreamParser: bad magic at offset {i}: 0x{byte:02x}"
                raise ValueError(msg)
        version = self.buffer[4]
        if version == TCPCLVersion.V3:
            self._mode = "v3"
        elif version == TCPCLVersion.V4:
            self._mode = "v4"
        else:
            msg = f"TCPCLStreamParser: unsupported version 0x{version:02x} at offset 4"
            raise ValueError(msg)

    def _feed_v4(self, packets: StreamElements) -> None:
        # v4 path: contact header once, then fail-fast messages. No resync.
        if not self._v4_header_parsed:
            if len(self.buffer) < TCPCLV4_CONTACT_HEADER_SIZE:
                return
            header_bytes = bytes(self.buffer[:TCPCLV4_CONTACT_HEADER_SIZE])
            header = TCPCLv4ContactHeader()
            header.unpack(header_bytes)
            # Only consume the header bytes once it decoded successfully.
            del self.buffer[:TCPCLV4_CONTACT_HEADER_SIZE]
            self._v4_header_parsed = True
            packets.append(header)

        while True:
            if not self.buffer:
                return
            offset = 0
            msg_len = _v4_message_len(self.buffer, offset)
            if msg_len is None:
                return
            if len(self.buffer) < msg_len:
                return
            msg_bytes = bytes(self.buffer[:msg_len])
            msg_type_byte = msg_bytes[0]
            msg_cls = MESSAGE_MAP[TCPCLVersion.V4, msg_type_byte]
            msg = msg_cls()
            msg.unpack(msg_bytes[1:])
            # Only consume bytes once the message decoded successfully, so a
            # failed parse leaves the offending bytes in the buffer.
            del self.buffer[:msg_len]

            if isinstance(msg, TCPCLv4XferSegment):
                self._handle_segment(msg)
            elif isinstance(msg, TCPCLv4SessTerm):
                # A terminated session cannot continue a transfer.
                self._transfer_buffer = None

            packets.append(msg)

    def feed(self, data: bytes) -> StreamElements:
        """Add data to the buffer and return any complete messages found.

        v4 streams yield ``TCPCLv4ContactHeader`` (once) followed by bare
        v4 message instances; v3 streams yield ``TCPCLv3ContactHeader``
        (once) followed by bare v3 message instances.

        Returns:
            The list of parsed messages found in ``data``.

        """
        self.buffer.extend(data)
        packets: StreamElements = []

        if self._mode is None:
            self._detect_mode()
            if self._mode is None:
                # Not enough bytes yet to decide; wait for more.
                return packets

        if self._mode == "v3":
            self._feed_v3(packets)
            return packets

        self._feed_v4(packets)
        return packets
