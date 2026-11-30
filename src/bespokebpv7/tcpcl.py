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
           Main parser and stream handler for TCPCL v3 and v4.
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
    TCPCLMessage,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLv3Keepalive,
    TCPCLv3Length,
    TCPCLv3RefuseBundle,
    TCPCLv3Shutdown,
    TCPCLv4Keepalive,
    TCPCLv4SessInit,
    TCPCLv4SessTerm,
    TCPCLv4XferAck,
    TCPCLv4XferSegment,
    _scan_sdnv,
)

__all__ = ["TCPCL", "TCPCLStreamParser"]

# Version/Type mapping for TCPCL v4 only (RFC 9174). v3 dispatch happens in
# TCPCLStreamParser on the one-byte type nibble; the contact header is not a
# message and is never in this map.
MESSAGE_MAP: dict[tuple[TCPCLVersion, int], type[TCPCLMessage]] = {
    (TCPCLVersion.V4, TCPCLv4MessageType.SESS_INIT): TCPCLv4SessInit,
    (TCPCLVersion.V4, TCPCLv4MessageType.KEEPALIVE): TCPCLv4Keepalive,
    (TCPCLVersion.V4, TCPCLv4MessageType.SESS_TERM): TCPCLv4SessTerm,
    (TCPCLVersion.V4, TCPCLv4MessageType.XFER_SEGMENT): TCPCLv4XferSegment,
    (TCPCLVersion.V4, TCPCLv4MessageType.XFER_ACK): TCPCLv4XferAck,
}

MAGIC = b"dtn!"

# TCPCL header minimum sizes (v4 framing).
TCPCL_HEADER_SIZE = 10
TCPCL_STREAM_SEARCH_MIN = 3
TCPCL_STREAM_HEADER_SIZE = 9

# Conservative cap on an in-progress multi-segment transfer buffer
MAX_TRANSFER_BUFFER_SIZE = 64 * 1024 * 1024
# Hard cap on the contact-header buffer for v3 streams. A peer advertising a
# larger SDNV EID length than this is treated as malformed.
_CONTACT_HEADER_FIXED_LEN = 8
MAX_CONTACT_HEADER_SIZE = 64 * 1024

# v3 high nibble -> message class, used by the stream parser.
_V3_MESSAGE_CLASSES: dict[int, type[TCPCLMessage]] = {
    TCPCLv3MessageType.DATA_SEGMENT: TCPCLv3DataSegment,
    TCPCLv3MessageType.ACK_SEGMENT: TCPCLv3DataAck,
    TCPCLv3MessageType.REFUSE_BUNDLE: TCPCLv3RefuseBundle,
    TCPCLv3MessageType.KEEPALIVE: TCPCLv3Keepalive,
    TCPCLv3MessageType.SHUTDOWN: TCPCLv3Shutdown,
    TCPCLv3MessageType.LENGTH: TCPCLv3Length,
}


class TCPCL(dpkt.Packet):  # type: ignore[misc]
    """
    TCP Convergence Layer packet.

    v4 (RFC 9174) framing: ``dtn!`` + 4-byte big-endian length + 1-byte
    type + payload. v3 (RFC 7242) has no per-message framing; use
    ``TCPCLStreamParser`` for v3 streams. ``unpack`` on a v3 buffer raises
    ``ValueError`` directing the caller to the stream parser.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize TCPCL with optional version and message attributes."""
        self.version: TCPCLVersion | None = None
        self.message_type: int | None = None
        self.message: TCPCLMessage | None = None
        super().__init__(*args, **kwargs)

    def unpack(self, buf: bytes) -> None:
        """Unpack raw bytes into the appropriate TCPCL message.

        Raises:
            ValueError: Invalid magic string, unsupported version, buffer too
                short, or a v3 buffer (v3 streams must be parsed with
                ``TCPCLStreamParser``).

        """
        if len(buf) < TCPCL_HEADER_SIZE:
            err_msg = "Buffer too short for TCPCL header"
            raise ValueError(err_msg)

        if buf[:4] != MAGIC:
            err_msg = "Invalid TCPCL magic string"
            raise ValueError(err_msg)

        if buf[4] == TCPCLVersion.V3:
            err_msg = (
                "TCPCLv3 uses RFC 7242 framing without per-message length "
                "prefixes; parse v3 streams with TCPCLStreamParser"
            )
            raise ValueError(err_msg)

        self.version = TCPCLVersion(buf[4])
        length = struct.unpack(">I", buf[5:9])[0]
        self.message_type = buf[9]

        # The length counts the message type byte, so zero cannot be a valid message.
        if length < 1:
            err_msg = "TCPCL length must include the message type byte"
            raise ValueError(err_msg)

        # Payload length excludes the message type byte per RFC.
        payload = buf[10 : 10 + length - 1]

        if len(payload) < length - 1:
            err_msg = "Buffer too short for TCPCL payload"
            raise ValueError(err_msg)

        if self.version is None or self.message_type is None:
            err_msg = "TCPCL version or message type not set"
            raise ValueError(err_msg)

        msg_cls = MESSAGE_MAP.get((self.version, self.message_type))
        if msg_cls is None:
            err_msg = "Unsupported TCPCL version or type"
            raise ValueError(err_msg)

        msg: TCPCLMessage = msg_cls()
        self.message = msg
        msg.unpack(payload)

    def __bytes__(self) -> bytes:
        """Serialize the TCPCL packet back into bytes.

        Returns:
            byte string of the TCPCL packet

        Raises:
            AttributeError: Could not determine TCPCL message type

        """
        if self.message is None:
            return b""

        # Determine version and type from the message object
        version = getattr(self.message, "version", self.version)
        if version is None:
            err_msg = "TCPCL version not set"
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
            err_msg = "Could not determine TCPCL message type"
            raise AttributeError(err_msg)

        payload_bytes = bytes(self.message)
        length = 1 + len(payload_bytes)

        header = MAGIC + struct.pack(">B I B", int(version), length, int(msg_type))
        return header + payload_bytes

    def __str__(self) -> str:
        """Human-readable string representation of the TCPCL packet.

        Returns:
            string representation of the TCPCL packet

        """
        if self.message is None:
            return "TCPCL Packet (Empty)"
        return (
            f"TCPCL Packet - Version: "
            f"{self.version.name if self.version else 'None'}, "
            f"Type: {self.message_type}, Msg: {self.message!r}"
        )

    def __repr__(self) -> str:
        """Return a developer-friendly string representation of the TCPCL packet.

        Returns:
            string representation of the TCPCL packet

        """
        return f"TCPCL(version={self.version}, message={self.message!r})"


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


class TCPCLStreamParser:
    """Helper class for extracting TCPCL messages from a byte stream.

    Detects the TCPCL version from the leading ``dtn!`` magic (RFC 7242 for
    v3, RFC 9174 for v4). v4 frames are returned wrapped in ``TCPCL``;
    v3 messages are returned as bare message instances, prefixed by a
    single ``TCPCLv3ContactHeader``. v3 parse errors are fatal: ``feed()``
    raises ``ValueError`` naming the offset and offending byte, and the
    connection must be torn down (v3 has no resynchronisation). v4 parse
    errors are skipped silently, as before.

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

    def _feed_v3(self, out: list[TCPCL | TCPCLMessage | TCPCLv3ContactHeader]) -> None:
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
            msg = f"TCPCL: bad magic at offset 0: 0x{byte:02x}"
            raise ValueError(msg)
        prefix = MAGIC
        if len(self.buffer) < len(prefix) + 1:
            # Not enough bytes to decide yet; validate what we have.
            for i, b in enumerate(self.buffer):
                if b != prefix[i]:
                    byte = b
                    msg = f"TCPCL: bad magic at offset {i}: 0x{byte:02x}"
                    raise ValueError(msg)
            return
        for i, b in enumerate(prefix):
            if self.buffer[i] != b:
                byte = self.buffer[i]
                msg = f"TCPCL: bad magic at offset {i}: 0x{byte:02x}"
                raise ValueError(msg)
        version = self.buffer[4]
        if version == TCPCLVersion.V3:
            self._mode = "v3"
        elif version == TCPCLVersion.V4:
            self._mode = "v4"
        else:
            msg = f"TCPCL: unsupported version 0x{version:02x} at offset 4"
            raise ValueError(msg)

    def _feed_v4(
        self, packets: list["TCPCL | TCPCLMessage | TCPCLv3ContactHeader"]
    ) -> None:
        # v4 path: resync on magic, silently skip undecodable frames.
        while True:
            start_idx = self.buffer.find(MAGIC)
            if start_idx == -1:
                # Retain partial magic for split packets.
                if len(self.buffer) > TCPCL_STREAM_SEARCH_MIN:
                    del self.buffer[: len(self.buffer) - TCPCL_STREAM_SEARCH_MIN]
                return

            if start_idx > 0:
                del self.buffer[:start_idx]

            if len(self.buffer) < TCPCL_STREAM_HEADER_SIZE:
                return

            length = struct.unpack(">I", self.buffer[5:9])[0]
            total_len = TCPCL_STREAM_HEADER_SIZE + length

            if len(self.buffer) < total_len:
                return

            packet_bytes = bytes(self.buffer[:total_len])
            del self.buffer[:total_len]

            try:
                packet = TCPCL()
                packet.unpack(packet_bytes)
            except (ValueError, struct.error):
                continue

            message = packet.message
            if isinstance(message, (TCPCLv3DataSegment, TCPCLv4XferSegment)):
                self._handle_segment(message)
            elif isinstance(message, (TCPCLv3Shutdown, TCPCLv4SessTerm)):
                # A terminated session cannot continue a transfer.
                self._transfer_buffer = None

            packets.append(packet)

    def feed(self, data: bytes) -> list["TCPCL | TCPCLMessage | TCPCLv3ContactHeader"]:
        """Add data to the buffer and return any complete messages found.

        v4 streams yield ``TCPCL`` instances; v3 streams yield
        ``TCPCLv3ContactHeader`` (once) followed by bare v3 message
        instances.

        Returns:
            The list of parsed messages/packets found in ``data``.

        """
        self.buffer.extend(data)
        packets: list[TCPCL | TCPCLMessage | TCPCLv3ContactHeader] = []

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
