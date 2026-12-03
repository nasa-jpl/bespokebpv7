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
 Title: TCP Convergence Layer Tests
 Author: Nate Richard
 Modified: 09/22/2026
 Company: JPL
 Date:   09/22/2026

 File: test_tcpcl.py
 Description:
          Property-based tests for TCPCL v3/v4 parsing and serialization
          using Hypothesis.  Strategies are shared via tests/strategies.py.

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

import struct
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from strategies import (
    st_bpv7_bundle,
    st_tcpcl_packet,
    st_tcpclv3_data_segment,
    st_tcpclv4_xfer_ack,
    st_tcpclv4_xfer_segment,
)

from bespokebpv7 import (
    TCPCL,
    BPv7,
    TCPCLStreamParser,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLVersion,
)
from bespokebpv7 import tcpcl as tcpcl_module
from bespokebpv7.tcpcl import MAGIC, MESSAGE_MAP
from bespokebpv7.tcpcl_enum import TCPCLv4MessageType
from bespokebpv7.tcpcl_messages import (
    TCPCLMessage,
    TCPCLv3ContactHeader,
    TCPCLv3Keepalive,
    TCPCLv3Length,
    TCPCLv3RefuseBundle,
    TCPCLv3Shutdown,
    TCPCLv4Keepalive,
    TCPCLv4SessTerm,
    TCPCLv4XferAck,
    TCPCLv4XferSegment,
)
from bespokebpv7.utils import encode_sdnv

_MIN_V4_PACKET_HEADER = 10
_UINT64_MAX = 0xFFFFFFFFFFFFFFFF
_REFUSED_RESOURCES_EXHAUSTED = 0x2
_LENGTH_1024 = 1024
_DATA_ACK_NIBBLE = 0x20
_MULTI_BYTE_SDNV_LEN = 2


def _v3_messages(packets: list[Any]) -> list[Any]:
    """Drop the contact header from a parsed v3 feed() result.

    Returns:
        The parsed messages without the leading contact header.

    """
    return [p for p in packets if not isinstance(p, TCPCLv3ContactHeader)]


def _segment_bpv7(message: object) -> BPv7 | None:
    """Narrow a parsed segment message and return its .bpv7 attribute.

    Accepts either a bare message or a v4 TCPCL wrapper and returns the
    segment's extracted bpv7 attribute (None if unset).

    Returns:
        The extracted BPv7 bundle, or None if absent.

    """
    if isinstance(message, TCPCL):
        message = message.message
    assert isinstance(message, (TCPCLv3DataSegment, TCPCLv4XferSegment))
    return message.bpv7  # type: ignore[union-attr]


def _build_simple_bpv7_bundle() -> BPv7:
    """Build a small, deterministic valid BPv7 bundle for reassembly tests.

    Returns:
        A fully-populated BPv7 bundle.

    """
    bundle = BPv7()
    bundle.primary_block.route.source_eid = "ipn:2.1"
    bundle.primary_block.route.dest_eid = "ipn:3.1"
    bundle.primary_block.set_creation(1000, 0)
    bundle.add_payload_block(b"reassembly-test-payload")
    return bundle


def _build_v3_segment_bytes(
    *,
    s_flag: bool,
    e_flag: bool,
    payload: bytes,
) -> bytes:
    """Build raw wire bytes for a single v3 DATA_SEGMENT message (RFC 7242).

    Returns:
        The serialized DATA_SEGMENT bytes.

    """
    seg = TCPCLv3DataSegment()
    seg.s_flag = s_flag
    seg.e_flag = e_flag
    seg.payload = payload
    return bytes(seg)


def _build_segment_packet_bytes(
    *,
    version: TCPCLVersion,
    s_flag: bool,
    e_flag: bool,
    sequence_number: int,
    payload: bytes,
) -> bytes:
    """Build raw wire bytes for a single v4 XFER_SEGMENT packet (RFC 9174).

    v4 XFER_SEGMENT uses the RFC 9174 Sec 5.2.2 layout (1-byte flags
    S=0x02/E=0x01 + 8-byte Transfer ID + 8-byte Data length, with no
    Transfer Extension Items since these tests never need them);
    `sequence_number` is reused as the Transfer ID.

    Returns:
        The serialized TCPCL packet bytes.

    Raises:
        ValueError: If `version` is not TCPCLVersion.V4.

    """
    if version != TCPCLVersion.V4:
        msg = "v3 streams have no per-message framing; use _build_v3_segment_bytes"
        raise ValueError(msg)
    seg_payload = struct.pack(
        ">BQ", (0x02 if s_flag else 0) | (0x01 if e_flag else 0), sequence_number
    )
    if s_flag:
        # Transfer Extension Items Length (0, no items) -- only present
        # on START segments per RFC 9174 Sec 5.2.2.
        seg_payload += struct.pack(">I", 0)
    seg_payload += struct.pack(">Q", len(payload)) + payload
    length = 1 + len(seg_payload)
    return (
        MAGIC
        + struct.pack(">B I B", version, length, TCPCLv4MessageType.XFER_SEGMENT)
        + seg_payload
    )


def _v3_stream_bytes(*messages: bytes) -> bytes:
    """Prepend a contact header to v3 message bytes to form a full v3 stream.

    Returns:
        The full v3 stream bytes.

    """
    return _v3_contact_header_bytes() + b"".join(messages)


def _v3_contact_header_bytes(
    flags: int = 0x01, keepalive: int = 60, eid: str = "ipn:3.0"
) -> bytes:
    """Canonical serialized v3 contact header used across parser tests.

    Returns:
        The serialized contact header bytes.

    """
    header = TCPCLv3ContactHeader()
    header.flags = flags
    header.keepalive_interval = keepalive
    header.local_eid = eid
    return bytes(header)


TCPV3SHORT = 5
THREE_SEGMENT_PACKETS = 3
TWO_SEGMENT_PACKETS = 2

# ==========================================
# Version detection
# ==========================================


@given(st_tcpcl_packet())
@settings(max_examples=50)
def test_version_detection_pbt(pkt: TCPCL) -> None:
    """Unpacking a generated packet yields the correct version."""
    serialized = bytes(pkt)
    result = TCPCL()
    result.unpack(serialized)
    assert result.version == pkt.version


# ==========================================
# Malformed input
# ==========================================


@given(st.binary(min_size=4, max_size=20).filter(lambda b: b[:4] != MAGIC))
def test_malformed_magic_pbt(data: bytes) -> None:
    """A bad magic string raises ValueError('Invalid TCPCL magic')."""
    padded = data + b"\x00" * max(0, 10 - len(data))
    pkt = TCPCL()
    with pytest.raises(ValueError, match="Invalid TCPCL magic string"):
        pkt.unpack(padded)


@given(st.binary(max_size=9))
def test_short_buffer_pbt(buf: bytes) -> None:
    """Buffers shorter than 10 bytes raise ValueError('Buffer too short')."""
    if len(buf) < _MIN_V4_PACKET_HEADER:
        pkt = TCPCL()
        with pytest.raises(ValueError, match="Buffer too short"):
            pkt.unpack(buf)


# ==========================================
# Data segment flags round-trip
# ==========================================


@given(st_tcpclv3_data_segment())
@settings(max_examples=100)
def test_data_segment_flags_pbt(msg: TCPCLv3DataSegment) -> None:
    """Round-trip preserves s_flag, e_flag, and payload."""
    serialized = bytes(msg)
    result = TCPCLv3DataSegment()
    result.unpack(serialized)

    assert result.s_flag == msg.s_flag
    assert result.e_flag == msg.e_flag
    assert result.payload == msg.payload


# ==========================================
# RFC compliance for v3 data segments
# ==========================================


@given(
    s_flag=st.booleans(),
    e_flag=st.booleans(),
    payload=st.binary(max_size=512),
)
def test_rfc_compliance_v3_pbt(
    *,
    s_flag: bool,
    e_flag: bool,
    payload: bytes,
) -> None:
    """bytes(msg) matches the expected RFC 7242 wire layout.

    Layout: 1-byte header (0x10 | S<<1 | E) + SDNV data length + payload.
    """
    msg = TCPCLv3DataSegment()
    msg.s_flag = s_flag
    msg.e_flag = e_flag
    msg.payload = payload

    header_byte = 0x10 | (0x02 if s_flag else 0) | (0x01 if e_flag else 0)
    expected = bytes([header_byte]) + encode_sdnv(len(payload)) + payload
    assert bytes(msg) == expected


# ==========================================
# Serialization round-trip
# ==========================================


@given(st_tcpcl_packet())
@settings(max_examples=100)
def test_serialization_roundtrip_pbt(pkt: TCPCL) -> None:
    """bytes(pkt) round-trips through TCPCL().unpack() preserving all fields."""
    serialized = bytes(pkt)

    result = TCPCL()
    result.unpack(serialized)

    assert result.version == pkt.version
    assert result.message_type == pkt.message_type

    # Verify the inner message type matches
    assert pkt.version is not None
    assert pkt.message_type is not None
    expected_cls = MESSAGE_MAP.get((pkt.version, pkt.message_type))  # type: ignore[arg-type]
    assert expected_cls is not None
    assert isinstance(result.message, expected_cls)

    # Verify inner message serialization round-trips
    assert result.message is not None
    assert pkt.message is not None
    assert bytes(result.message) == bytes(pkt.message)


# ==========================================
# Invalid dispatch
# ==========================================


@given(
    version=st.sampled_from([TCPCLVersion.V4]),
    invalid_type=st.integers(min_value=6, max_value=255),
)
def test_invalid_dispatch_pbt(version: TCPCLVersion, invalid_type: int) -> None:
    """An unsupported v4 message type raises ValueError."""
    msg = TCPCLv4Keepalive()
    payload = bytes(msg)
    length = 1 + len(payload)
    buf = MAGIC + struct.pack(">B I B", version, length, invalid_type) + payload

    pkt = TCPCL()
    with pytest.raises(ValueError, match="Unsupported TCPCL version or type"):
        pkt.unpack(buf)


# ==========================================
# BPv7 extraction (positive)
# ==========================================


@given(st_bpv7_bundle())
def test_bpv7_extraction_v3_positive_pbt(bundle_bytes: bytes) -> None:
    """A valid BPv7 bundle embedded in a v3 DataSegment (S=1, E=1) is extracted."""
    seg = TCPCLv3DataSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.payload = bundle_bytes

    serialized = bytes(seg)
    result = TCPCLv3DataSegment()
    result.unpack(serialized)

    assert result.bpv7 is not None
    assert bytes(result.bpv7) == bundle_bytes


@given(st_bpv7_bundle())
def test_bpv7_extraction_v3_non_bundle_payload_pbt(bundle_bytes: bytes) -> None:
    """When S=1/E=0 (not single-segment), bpv7 stays None even with valid
    bundle bytes.
    """
    seg = TCPCLv3DataSegment()
    seg.s_flag = True
    seg.e_flag = False
    seg.payload = bundle_bytes

    serialized = bytes(seg)
    result = TCPCLv3DataSegment()
    result.unpack(serialized)

    assert result.bpv7 is None
    assert result.payload == bundle_bytes


# ==========================================
# Stream parser
# ==========================================


@given(st.lists(st_tcpcl_packet(), max_size=5))
@settings(max_examples=20)
def test_stream_parser_fragmented_pbt(packets: list[Any]) -> None:
    """The stream parser recovers packets from a fragmented byte stream.

    Concatenates bytes(p) for all packets, then feeds the concatenation
    to TCPCLStreamParser in 1-byte chunks.  All packets are recovered in order.
    """
    raw = b"".join(bytes(p) for p in packets)
    parser = TCPCLStreamParser()

    recovered = []
    for i in range(len(raw)):
        recovered.extend(parser.feed(raw[i : i + 1]))
    recovered.extend(parser.feed(b""))

    assert len(recovered) == len(packets)
    for orig, rec in zip(packets, recovered, strict=True):
        assert isinstance(orig, TCPCL)
        assert isinstance(rec, TCPCL)
        assert rec.version == orig.version
        assert rec.message_type == orig.message_type
        assert rec.message is not None
        assert orig.message is not None
        assert bytes(rec.message) == bytes(orig.message)


@given(
    st.lists(st_tcpcl_packet(), min_size=1, max_size=5),
    st.lists(
        st.binary(max_size=5).filter(lambda b: MAGIC not in b),
        min_size=0,
        max_size=5,
    ),
)
@settings(max_examples=20)
def test_stream_parser_with_noise_pbt(
    packets: list[Any], noise_chunks: list[Any]
) -> None:
    """The stream parser recovers v4 packets interleaved with random noise.

    Noise bytes are placed between packets (never before the first, since a
    v4 stream must begin with ``dtn!``). Noise that doesn't form valid TCPCL
    packets is silently skipped via the v4 resync path in feed().
    """
    padded_noise = noise_chunks + [b""] * (len(packets) + 1 - len(noise_chunks))
    stream_parts: list[bytes] = []
    for i, pkt in enumerate(packets):
        stream_parts.extend((bytes(pkt), padded_noise[i]))
    stream_parts.append(padded_noise[len(packets)])  # trailing noise

    raw = b"".join(stream_parts)

    parser = TCPCLStreamParser()
    recovered = []
    for i in range(len(raw)):
        recovered.extend(parser.feed(raw[i : i + 1]))
    recovered.extend(parser.feed(b""))

    assert len(recovered) == len(packets)
    for orig, rec in zip(packets, recovered, strict=True):
        assert isinstance(orig, TCPCL)
        assert isinstance(rec, TCPCL)
        assert rec.version == orig.version
        assert rec.message_type == orig.message_type


# ==========================================
# Preserved static edge cases
# ==========================================


def test_v3_contact_header_minimal() -> None:
    """A minimal v3 contact header round-trips with an empty EID."""
    msg = TCPCLv3ContactHeader()
    msg.flags = 0
    msg.keepalive_interval = 0
    msg.local_eid = ""

    serialized = bytes(msg)
    result = TCPCLv3ContactHeader()
    result.unpack(serialized)

    assert result.flags == 0
    assert result.keepalive_interval == 0
    assert not result.local_eid


def test_v4_keepalive_zero_length() -> None:
    """A v4 Keepalive with an empty body."""
    msg = TCPCLv4Keepalive()
    msg.payload = b""

    pkt = TCPCL()
    pkt.version = TCPCLVersion.V4
    pkt.message_type = TCPCLv4MessageType.KEEPALIVE
    pkt.message = msg

    serialized = bytes(pkt)
    result = TCPCL()
    result.unpack(serialized)

    assert result.version == TCPCLVersion.V4
    assert result.message_type == TCPCLv4MessageType.KEEPALIVE
    assert isinstance(result.message, TCPCLv4Keepalive)
    assert result.message.payload == b""


def test_v3_data_ack_large_length() -> None:
    """A TCPCLv3DataAck with a large acknowledged_length round-trips."""
    msg = TCPCLv3DataAck()
    msg.acknowledged_length = _UINT64_MAX

    serialized = bytes(msg)
    result = TCPCLv3DataAck()
    result.unpack(serialized)

    assert result.acknowledged_length == _UINT64_MAX


# ==========================================
# Coverage for edge cases and error paths
# ==========================================


@given(st_tcpcl_packet())
@settings(max_examples=50)
def test_tcpcl_str_repr_pbt(pkt: TCPCL) -> None:
    """__str__ and __repr__ produce non-empty output for populated packets.

    The packet must first be round-tripped through bytes/unpack so that
    inner message objects have __hdr_len__ set (required by dpkt.__bool__).
    """
    serialized = bytes(pkt)
    result = TCPCL()
    result.unpack(serialized)
    assert str(result)
    assert repr(result)


def test_tcpcl_str_empty_message() -> None:
    """__str__ handles a TCPCL with no message (empty packet case)."""
    pkt = TCPCL()
    assert "Empty" in str(pkt)


def test_tcpcl_bytes_version_not_set() -> None:
    """__bytes__ raises AttributeError when version is not set.

    Uses _UnknownMessage which has no class-level version attribute,
    so getattr falls through to self.version (None).
    """
    msg = _UnknownMessage()

    pkt = TCPCL()
    pkt.message = msg
    pkt.version = None  # type: ignore[assignment]

    with pytest.raises(AttributeError, match="TCPCL version not set"):
        bytes(pkt)


class _UnknownMessage(TCPCLMessage):
    """An unknown message type that is not in MESSAGE_MAP."""

    def __bytes__(self) -> bytes:
        return b""

    def unpack(self, buf: bytes) -> None:
        pass


def test_tcpcl_bytes_unknown_message_type() -> None:
    """__bytes__ raises AttributeError for a message not in MESSAGE_MAP."""
    pkt = TCPCL()
    pkt.version = TCPCLVersion.V4
    pkt.message_type = 0x7F  # type: ignore[assignment]
    pkt.message = _UnknownMessage()

    with pytest.raises(AttributeError, match="Could not determine TCPCL message type"):
        bytes(pkt)


@given(st.binary(min_size=10, max_size=20))
def test_tcpcl_payload_length_mismatch_pbt(data: bytes) -> None:
    """A length field larger than the actual payload raises ValueError."""
    # Build a valid MAGIC + version + type, but set length to a huge value
    # that exceeds the actual payload.
    payload = data[:10]
    fake_length = 9999
    buf = (
        MAGIC
        + struct.pack(
            ">B I B", TCPCLVersion.V4, fake_length, TCPCLv4MessageType.KEEPALIVE
        )
        + payload
    )
    pkt = TCPCL()
    with pytest.raises(ValueError, match="Buffer too short for TCPCL payload"):
        pkt.unpack(buf)


@given(st.binary(max_size=4))
def test_tcpcl_v3_data_segment_short_buffer_pbt(buf: bytes) -> None:
    """TCPCLv3DataSegment.unpack rejects every 0-4 byte input it cannot parse.

    Only the empty buffer is guaranteed to hit the "buffer too short" message;
    a 1-4 byte input may fail on the type nibble or a truncated SDNV instead.
    """
    msg = TCPCLv3DataSegment()
    if not buf:
        with pytest.raises(ValueError, match="buffer too short"):
            msg.unpack(buf)
        return
    try:
        msg.unpack(buf)
    except ValueError:
        return


@given(st.binary(max_size=4))
def test_tcpcl_v3_data_ack_short_buffer_pbt(buf: bytes) -> None:
    """TCPCLv3DataAck.unpack rejects every 0-4 byte input it cannot parse.

    Only the empty buffer is guaranteed to hit the "buffer too short" message;
    a 1-4 byte input may instead fail on the type nibble or a truncated SDNV,
    or may be a complete 1-4 byte ack and parse successfully.
    """
    msg = TCPCLv3DataAck()
    if not buf:
        with pytest.raises(ValueError, match="buffer too short"):
            msg.unpack(buf)
        return
    try:
        msg.unpack(buf)
    except ValueError:
        return


def _not_ack_nibble(buf: bytes) -> bool:
    return buf[0] & 0xF0 != _DATA_ACK_NIBBLE


@given(st.binary(min_size=1, max_size=8).filter(_not_ack_nibble))
def test_tcpcl_v3_data_ack_wrong_nibble_pbt(buf: bytes) -> None:
    """TCPCLv3DataAck.unpack raises ValueError for a wrong type nibble."""
    msg = TCPCLv3DataAck()
    with pytest.raises(ValueError, match="wrong message type nibble"):
        msg.unpack(buf)


@given(st.binary(max_size=8))
def test_tcpcl_v4_xfer_segment_short_header_pbt(buf: bytes) -> None:
    """TCPCLv4XferSegment.unpack raises ValueError for buffers < 9 bytes.

    9 bytes is the RFC 9174 Sec 5.2.2 flags(1) + Transfer ID(8) prefix.
    """
    msg = TCPCLv4XferSegment()
    with pytest.raises(ValueError, match="Buffer too short for TCPCLv4XferSegment"):
        msg.unpack(buf)


@given(st.binary(max_size=16))
def test_tcpcl_v4_xfer_ack_short_buffer_pbt(buf: bytes) -> None:
    """TCPCLv4XferAck.unpack raises ValueError for buffers < 17 bytes.

    17 bytes is the RFC 9174 Sec 5.2.3 flags(1) + Transfer ID(8) +
    Acknowledged length(8).
    """
    msg = TCPCLv4XferAck()
    with pytest.raises(ValueError, match="Buffer too short for TCPCLv4XferAck"):
        msg.unpack(buf)


def test_v4_xfer_segment_rfc9174_wire_format() -> None:
    """A hand-built RFC 9174 Figure 22 buffer unpacks into expected fields.

    Direct regression test for the non-compliant 5-byte header previously
    used by TCPCLv4XferSegment (see the issue at
    https://github.com/nasa-jpl/bespokebpv7/issues/61): flags=0x03 (S=1,E=1), 8-byte
    Transfer ID, 4-byte ext-items-length=0, 8-byte data length, data.
    """
    transfer_id = 0x0123456789ABCDEF
    # Not valid CBOR-encoded bundle data (decodes to a bare int, not a
    # list), so BPv7 auto-extraction raises and is suppressed -- this test
    # only cares about the TCPCLv4XferSegment framing fields.
    data = b"\x00" * 14
    buf = (
        struct.pack(">B", 0x03)
        + struct.pack(">Q", transfer_id)
        + struct.pack(">I", 0)
        + struct.pack(">Q", len(data))
        + data
    )

    result = TCPCLv4XferSegment()
    result.unpack(buf)

    assert result.s_flag is True
    assert result.e_flag is True
    assert result.transfer_id == transfer_id
    assert result.transfer_extension_items == b""
    assert result.payload == data


@given(st.binary(max_size=32), st.integers(min_value=1, max_value=16))
def test_v4_xfer_segment_rejects_truncated_data_length(data: bytes, extra: int) -> None:
    """Unpack rejects a declared Data length longer than the remaining buffer."""
    buf = (
        struct.pack(">B", 0x01)
        + struct.pack(">Q", 1)
        + struct.pack(">Q", len(data) + extra)
        + data
    )
    msg = TCPCLv4XferSegment()
    with pytest.raises(
        ValueError,
        match="TCPCLv4XferSegment declared Data length does not match",
    ):
        msg.unpack(buf)


@given(st.binary(min_size=1, max_size=32), st.integers(min_value=1, max_value=16))
def test_v4_xfer_segment_rejects_undersized_declared_length(
    data: bytes, shrink: int
) -> None:
    """Unpack rejects a declared Data length shorter than the remaining buffer.

    This proves trailing bytes are not silently dropped on a short declared
    length -- malformed/non-compliant input must surface as an error rather
    than being masked, consistent with this library's testing philosophy.
    """
    declared = max(len(data) - shrink, 0)
    buf = (
        struct.pack(">B", 0x01)
        + struct.pack(">Q", 1)
        + struct.pack(">Q", declared)
        + data
    )
    msg = TCPCLv4XferSegment()
    with pytest.raises(
        ValueError,
        match="TCPCLv4XferSegment declared Data length does not match",
    ):
        msg.unpack(buf)


def test_v4_xfer_segment_override_lengths_are_rejected_on_unpack() -> None:
    """data_length_override/ext_items_length_override build V&V-malformed segments.

    Setting either override produces a buffer whose declared length lies
    about the actual data; feeding that buffer back into unpack() must
    raise ValueError, demonstrating the library can still construct and
    correctly reject non-compliant v4 transfer segments.
    """
    seg = TCPCLv4XferSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.transfer_id = 42
    seg.payload = b"abc"
    seg.data_length_override = len(seg.payload) + 5

    malformed = bytes(seg)
    result = TCPCLv4XferSegment()
    with pytest.raises(
        ValueError,
        match="TCPCLv4XferSegment declared Data length does not match",
    ):
        result.unpack(malformed)

    seg2 = TCPCLv4XferSegment()
    seg2.s_flag = True
    seg2.e_flag = True
    seg2.transfer_id = 42
    seg2.transfer_extension_items = b"xx"
    seg2.payload = b"abc"
    seg2.ext_items_length_override = len(seg2.transfer_extension_items) + 5

    malformed2 = bytes(seg2)
    result2 = TCPCLv4XferSegment()
    with pytest.raises(
        ValueError,
        match="Buffer too short for TCPCLv4XferSegment header",
    ):
        result2.unpack(malformed2)


def test_tcpcl_v3_update_length_noop() -> None:
    """TCPCLMessage.update_length is a no-op in the base class."""
    msg = TCPCLMessage()
    msg.update_length()  # base class no-op, should not raise


@given(st_bpv7_bundle())
def test_bpv7_extraction_v4_positive_pbt(bundle_bytes: bytes) -> None:
    """A valid BPv7 bundle embedded in a v4 XferSegment (S=1, E=1) is extracted."""
    seg = TCPCLv4XferSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.transfer_id = 1
    seg.payload = bundle_bytes

    serialized = bytes(seg)
    result = TCPCLv4XferSegment()
    result.unpack(serialized)

    assert result.bpv7 is not None
    assert bytes(result.bpv7) == bundle_bytes


@given(st_tcpclv3_data_segment())
def test_data_segment_bpv7_serialization_pbt(msg: TCPCLv3DataSegment) -> None:
    """__bytes__ of a v3 DataSegment with bpv7 set uses bytes(bpv7) for data."""
    # Only test single-segment case (S=1, E=1) where bpv7 extraction triggers
    msg.s_flag = True
    msg.e_flag = True

    serialized = bytes(msg)
    result = TCPCLv3DataSegment()
    result.unpack(serialized)

    # The payload should round-trip, and if it was a valid bundle, bpv7 is set
    assert result.payload == msg.payload


@given(st_tcpclv4_xfer_segment())
def test_v4_xfer_segment_bpv7_serialization_pbt(msg: TCPCLv4XferSegment) -> None:
    """__bytes__ of a v4 XferSegment with bpv7 set uses bytes(bpv7) for data."""
    serialized = bytes(msg)
    result = TCPCLv4XferSegment()
    result.unpack(serialized)

    assert result.payload == msg.payload
    assert result.s_flag == msg.s_flag
    assert result.e_flag == msg.e_flag
    assert result.transfer_id == msg.transfer_id
    if msg.s_flag:
        assert result.transfer_extension_items == msg.transfer_extension_items


@given(
    st.lists(st_tcpcl_packet(), min_size=1, max_size=5),
    st.binary(max_size=20).filter(lambda b: MAGIC not in b),
)
@settings(max_examples=20)
def test_stream_parser_noise_before_packets_pbt(
    packets: list[Any], noise: bytes
) -> None:
    """Trailing garbage after valid v4 packets does not corrupt them.

    A v4 stream must begin with ``dtn!``; noise before the first magic
    is rejected, so this test places the noise after the packets. The
    v4 resync path recovers the framed packets and ignores the tail.
    """
    raw = b"".join(bytes(p) for p in packets) + noise

    parser = TCPCLStreamParser()
    recovered = parser.feed(raw)

    assert len(recovered) == len(packets)
    for orig, rec in zip(packets, recovered, strict=True):
        assert isinstance(rec, TCPCL)
        assert bytes(rec) == bytes(orig)


def test_stream_parser_invalid_packet_skipped() -> None:
    """A v4 frame with an unknown message type is skipped, not fatal."""
    # A v4 frame whose type byte is not a known v4 message type: the v4
    # resync path silently skips it and recovers the following frames.
    unknown_type = 0x7F
    payload = b""
    length = 1 + len(payload)
    bad = MAGIC + struct.pack(">B I B", TCPCLVersion.V4, length, unknown_type) + payload

    good = TCPCL()
    good.version = TCPCLVersion.V4
    good.message_type = TCPCLv4MessageType.KEEPALIVE
    good.message = TCPCLv4Keepalive()
    raw = bad + bytes(good)

    parser = TCPCLStreamParser()
    recovered = parser.feed(raw)
    assert len(recovered) == 1
    assert isinstance(recovered[0], TCPCL)
    assert recovered[0].message_type == TCPCLv4MessageType.KEEPALIVE


@given(st_tcpclv4_xfer_ack())
def test_v4_xfer_ack_roundtrip(msg: TCPCLv4XferAck) -> None:
    """A v4 XferAck round-trips s_flag, e_flag, transfer_id, acknowledged_length."""
    serialized = bytes(msg)
    result = TCPCLv4XferAck()
    result.unpack(serialized)

    assert result.s_flag == msg.s_flag
    assert result.e_flag == msg.e_flag
    assert result.transfer_id == msg.transfer_id
    assert result.acknowledged_length == msg.acknowledged_length


@given(st_bpv7_bundle())
def test_data_segment_v3_bpv7_serialization_path_pbt(bundle_bytes: bytes) -> None:
    """Calling bytes() on a v3 DataSegment with .bpv7 set uses bytes(bpv7).

    Exercises the __bytes__ path that serializes .bpv7 via bytes(self.bpv7).
    """
    seg = TCPCLv3DataSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.payload = bundle_bytes

    # Unpack to set .bpv7
    seg.unpack(bytes(seg))
    assert seg.bpv7 is not None

    # Now __bytes__ should use bytes(self.bpv7) since bpv7 is truthy
    expected = bytes([0x13]) + encode_sdnv(len(bundle_bytes)) + bundle_bytes
    assert bytes(seg) == expected


@given(st_bpv7_bundle())
def test_xfer_segment_v4_bpv7_serialization_path_pbt(bundle_bytes: bytes) -> None:
    """Calling bytes() on a v4 XferSegment with .bpv7 set uses bytes(bpv7).

    Exercises the __bytes__ path that serializes .bpv7 via bytes(self.bpv7).
    """
    seg = TCPCLv4XferSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.transfer_id = 1
    seg.payload = bundle_bytes

    # Unpack to set .bpv7
    seg.unpack(bytes(seg))
    assert seg.bpv7 is not None

    # Now __bytes__ should use bytes(self.bpv7) since bpv7 is truthy
    # RFC 9174 Table 5: START = 0x02, END = 0x01.
    flags_byte = 0x02 | 0x01
    expected = (
        struct.pack(">BQ", flags_byte, 1)
        + struct.pack(">I", 0)
        + struct.pack(">Q", len(bundle_bytes))
        + bundle_bytes
    )
    assert bytes(seg) == expected


# ==========================================
# Direct coverage of remaining edge-case lines
# ==========================================


def test_tcpcl_bytes_no_message() -> None:
    """__bytes__ returns empty bytes when no message is set."""
    pkt = TCPCL()
    assert bytes(pkt) == b""


def test_stream_parser_leading_garbage_raises() -> None:
    """A stream whose first byte is not 'd' is rejected immediately."""
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="bad magic"):
        parser.feed(b"\x00\x00\x00dtn!")


# ==========================================
# Multi-segment BPv7 reassembly
# ==========================================


@given(st_bpv7_bundle())
@settings(max_examples=20)
def test_stream_parser_reassembles_multi_segment_v3_bundle(
    bundle_bytes: bytes,
) -> None:
    """A bundle split across 3 v3 DATA_SEGMENT messages reassembles correctly."""
    third = max(1, len(bundle_bytes) // 3)
    chunks = [
        bundle_bytes[:third],
        bundle_bytes[third : 2 * third],
        bundle_bytes[2 * third :],
    ]

    raw = _v3_stream_bytes(
        _build_v3_segment_bytes(
            s_flag=True,
            e_flag=False,
            payload=chunks[0],
        ),
        _build_v3_segment_bytes(
            s_flag=False,
            e_flag=False,
            payload=chunks[1],
        ),
        _build_v3_segment_bytes(
            s_flag=False,
            e_flag=True,
            payload=chunks[2],
        ),
    )

    parser = TCPCLStreamParser()
    packets = parser.feed(raw)
    segments = _v3_messages(packets)
    assert len(segments) == THREE_SEGMENT_PACKETS
    assert _segment_bpv7(segments[0]) is None
    assert _segment_bpv7(segments[1]) is None
    final_bpv7 = _segment_bpv7(segments[2])
    assert final_bpv7 is not None
    assert bytes(final_bpv7) == bundle_bytes


@given(st_bpv7_bundle())
@settings(max_examples=20)
def test_stream_parser_reassembles_multi_segment_v4_bundle(
    bundle_bytes: bytes,
) -> None:
    """A bundle split across 3 v4 XFER_SEGMENT messages reassembles correctly."""
    third = max(1, len(bundle_bytes) // 3)
    chunks = [
        bundle_bytes[:third],
        bundle_bytes[third : 2 * third],
        bundle_bytes[2 * third :],
    ]

    raw = (
        _build_segment_packet_bytes(
            version=TCPCLVersion.V4,
            s_flag=True,
            e_flag=False,
            sequence_number=0,
            payload=chunks[0],
        )
        + _build_segment_packet_bytes(
            version=TCPCLVersion.V4,
            s_flag=False,
            e_flag=False,
            sequence_number=1,
            payload=chunks[1],
        )
        + _build_segment_packet_bytes(
            version=TCPCLVersion.V4,
            s_flag=False,
            e_flag=True,
            sequence_number=2,
            payload=chunks[2],
        )
    )

    parser = TCPCLStreamParser()
    packets = parser.feed(raw)
    assert len(packets) == THREE_SEGMENT_PACKETS
    assert _segment_bpv7(packets[0]) is None
    assert _segment_bpv7(packets[1]) is None
    final_bpv7 = _segment_bpv7(packets[2])
    assert final_bpv7 is not None
    assert bytes(final_bpv7) == bundle_bytes


def test_stream_parser_discards_orphan_middle_segment() -> None:
    """A middle segment with no transfer in progress is discarded."""
    raw = _v3_stream_bytes(
        _build_v3_segment_bytes(
            s_flag=False,
            e_flag=False,
            payload=b"orphan",
        )
    )
    parser = TCPCLStreamParser()
    packets = _v3_messages(parser.feed(raw))
    assert len(packets) == 1
    assert _segment_bpv7(packets[0]) is None
    assert parser._transfer_buffer is None


def test_stream_parser_new_start_aborts_stale_transfer() -> None:
    """An S=1 segment mid-transfer discards the stale buffer and restarts."""
    parser = TCPCLStreamParser()

    start1 = _v3_stream_bytes(
        _build_v3_segment_bytes(
            s_flag=True,
            e_flag=False,
            payload=b"stale-start",
        )
    )
    parser.feed(start1)
    assert parser._transfer_buffer == bytearray(b"stale-start")

    bundle_bytes = bytes(_build_simple_bpv7_bundle())
    start2 = _build_v3_segment_bytes(
        s_flag=True,
        e_flag=False,
        payload=bundle_bytes[: len(bundle_bytes) // 2],
    )
    end2 = _build_v3_segment_bytes(
        s_flag=False,
        e_flag=True,
        payload=bundle_bytes[len(bundle_bytes) // 2 :],
    )
    packets = parser.feed(start2 + end2)
    assert len(packets) == TWO_SEGMENT_PACKETS
    final_bpv7 = _segment_bpv7(packets[1])
    assert final_bpv7 is not None
    assert bytes(final_bpv7) == bundle_bytes


def test_stream_parser_clears_on_shutdown() -> None:
    """A SHUTDOWN/SESS_TERM message clears any in-progress reassembly buffer."""
    parser = TCPCLStreamParser()
    start = _v3_stream_bytes(
        _build_v3_segment_bytes(
            s_flag=True,
            e_flag=False,
            payload=b"mid-transfer",
        )
    )
    parser.feed(start)
    assert parser._transfer_buffer is not None

    shutdown_msg = TCPCLv3Shutdown()

    parser.feed(bytes(shutdown_msg))
    assert parser._transfer_buffer is None


def test_stream_parser_sess_term_clears_v4_transfer() -> None:
    """A v4 SESS_TERM message clears any in-progress reassembly buffer."""
    parser = TCPCLStreamParser()
    start = _build_segment_packet_bytes(
        version=TCPCLVersion.V4,
        s_flag=True,
        e_flag=False,
        sequence_number=0,
        payload=b"mid-transfer",
    )
    parser.feed(start)
    assert parser._transfer_buffer is not None

    term_msg = TCPCLv4SessTerm()
    term_msg.payload = b""
    term_pkt = TCPCL()
    term_pkt.version = TCPCLVersion.V4
    term_pkt.message_type = TCPCLv4MessageType.SESS_TERM
    term_pkt.message = term_msg

    parser.feed(bytes(term_pkt))
    assert parser._transfer_buffer is None


def test_stream_parser_buffer_cap_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exceeding MAX_TRANSFER_BUFFER_SIZE aborts the in-progress transfer."""
    monkeypatch.setattr(tcpcl_module, "MAX_TRANSFER_BUFFER_SIZE", 10)

    parser = TCPCLStreamParser()
    start = _build_v3_segment_bytes(
        s_flag=True,
        e_flag=False,
        payload=b"12345",
    )
    middle = _build_v3_segment_bytes(
        s_flag=False,
        e_flag=False,
        payload=b"1234567890",
    )
    end = _build_v3_segment_bytes(
        s_flag=False,
        e_flag=True,
        payload=b"x",
    )

    packets = _v3_messages(parser.feed(_v3_stream_bytes(start, middle, end)))
    assert len(packets) == THREE_SEGMENT_PACKETS
    assert parser._transfer_buffer is None
    # The terminal segment arrives with no transfer in progress (aborted by
    # the cap), so it is treated as a degenerate single segment.
    assert _segment_bpv7(packets[2]) is None


def test_stream_parser_degenerate_end_only_segment() -> None:
    """An E=1-only segment with no prior transfer parses directly as single-segment."""
    bundle_bytes = bytes(_build_simple_bpv7_bundle())
    raw = _v3_stream_bytes(
        _build_v3_segment_bytes(
            s_flag=False,
            e_flag=True,
            payload=bundle_bytes,
        )
    )
    parser = TCPCLStreamParser()
    packets = _v3_messages(parser.feed(raw))
    assert len(packets) == 1
    final_bpv7 = _segment_bpv7(packets[0])
    assert final_bpv7 is not None
    assert bytes(final_bpv7) == bundle_bytes


def test_tcpcl_zero_length_raises() -> None:
    """A TCPCL length of zero cannot include the message type byte."""
    buf = MAGIC + struct.pack(">B I B", 4, 0, 0x01)
    with pytest.raises(ValueError, match="message type byte"):
        TCPCL().unpack(buf)


# ==========================================
# Golden wire vectors (RFC 7242)
# ==========================================


def test_v3_contact_header_golden() -> None:
    """Contact header matches RFC 7242 Figure 3 byte layout."""
    header = TCPCLv3ContactHeader()
    header.flags = 0x01
    header.keepalive_interval = 60
    header.local_eid = "ipn:3.0"
    # dtn! | version 3 | flags 0x01 | keepalive 0x003c | SDNV(7) | "ipn:3.0"
    assert bytes(header) == b"dtn!" + b"\x03\x01\x00\x3c\x07ipn:3.0"


@given(keepalive=st.integers(min_value=0, max_value=0xFFFF))
def test_v3_contact_header_keepalive_is_big_endian_u16(keepalive: int) -> None:
    """Any 16-bit keepalive interval is serialized big-endian after the flags byte."""
    header = TCPCLv3ContactHeader()
    header.flags = 0x01
    header.keepalive_interval = keepalive
    header.local_eid = "ipn:3.0"
    wire = bytes(header)
    assert wire[:6] == b"dtn!\x03\x01"
    assert wire[6:8] == struct.pack(">H", keepalive)


def test_v3_contact_header_roundtrip_and_rejects() -> None:
    """Contact header round-trips; bad magic/version/truncation raise ValueError."""
    header = TCPCLv3ContactHeader()
    header.flags = 0x05
    header.keepalive_interval = 0xABCD
    header.local_eid = "ipn:42.7"
    raw = bytes(header)
    parsed = TCPCLv3ContactHeader()
    parsed.unpack(raw)
    assert (parsed.flags, parsed.keepalive_interval, parsed.local_eid) == (
        0x05,
        0xABCD,
        "ipn:42.7",
    )

    bad_magic = b"dtn?" + raw[4:]
    with pytest.raises(ValueError, match=r"bad magic b'dtn\?'"):
        TCPCLv3ContactHeader().unpack(bad_magic)

    bad_version = raw[:4] + b"\x04" + raw[5:]
    with pytest.raises(ValueError, match=r"unsupported version 0x04"):
        TCPCLv3ContactHeader().unpack(bad_version)

    with pytest.raises(ValueError, match=r"truncated EID"):
        TCPCLv3ContactHeader().unpack(raw[:-2])


def test_v3_data_segment_golden() -> None:
    """DATA_SEGMENT wire bytes: 0x1X | SDNV(len) | payload."""
    s_only = TCPCLv3DataSegment()
    s_only.s_flag = True
    s_only.e_flag = False
    s_only.payload = b"abc"
    assert bytes(s_only) == b"\x12" + encode_sdnv(3) + b"abc"

    e_only = TCPCLv3DataSegment()
    e_only.s_flag = False
    e_only.e_flag = True
    e_only.payload = b"abc"
    assert bytes(e_only) == b"\x11" + encode_sdnv(3) + b"abc"

    both = TCPCLv3DataSegment()
    both.s_flag = True
    both.e_flag = True
    both.payload = b"abc"
    assert bytes(both) == b"\x13" + encode_sdnv(3) + b"abc"


def test_v3_data_ack_golden() -> None:
    """ACK_SEGMENT is 0x20 followed by SDNV cumulative length."""
    msg = TCPCLv3DataAck()
    msg.acknowledged_length = 300
    assert bytes(msg) == b"\x20" + encode_sdnv(300)


def test_v3_shutdown_golden() -> None:
    """SHUTDOWN flag combinations: 0x50, 0x52+reason, 0x51+delay, 0x53+both."""
    shutdown_type_byte = 0x50
    reason_flag = 0x02
    reason_value = 0x02

    plain = TCPCLv3Shutdown()
    assert bytes(plain) == bytes([shutdown_type_byte])

    reason = TCPCLv3Shutdown()
    reason.reason = reason_value
    assert bytes(reason) == bytes([shutdown_type_byte | reason_flag, reason_value])

    delay = TCPCLv3Shutdown()
    delay.reconnection_delay = 5
    assert bytes(delay) == b"\x51" + encode_sdnv(5)

    both = TCPCLv3Shutdown()
    both.reason = 0x01
    both.reconnection_delay = 300
    assert bytes(both) == b"\x53\x01" + encode_sdnv(300)

    for msg in (plain, reason, delay, both):
        parsed = TCPCLv3Shutdown()
        parsed.unpack(bytes(msg))
        assert (parsed.reason, parsed.reconnection_delay) == (
            msg.reason,
            msg.reconnection_delay,
        )


def test_v3_refuse_bundle_golden() -> None:
    """REFUSE_BUNDLE is 0x30 | reason_code."""
    msg = TCPCLv3RefuseBundle()
    msg.reason_code = _REFUSED_RESOURCES_EXHAUSTED
    assert bytes(msg) == b"\x32"
    parsed = TCPCLv3RefuseBundle()
    parsed.unpack(bytes(msg))
    assert parsed.reason_code == _REFUSED_RESOURCES_EXHAUSTED


@given(value=st.integers(min_value=120, max_value=135))
def test_v3_sdnv_one_to_two_byte_boundary_roundtrip(value: int) -> None:
    """Ack lengths around 127/128 round-trip, and the SDNV grows to 2 bytes at 128."""
    msg = TCPCLv3DataAck()
    msg.acknowledged_length = value
    wire = bytes(msg)
    one_byte_sdnv_max = 127
    expected_sdnv_len = 1 if value <= one_byte_sdnv_max else 2
    assert len(wire) == 1 + expected_sdnv_len
    parsed = TCPCLv3DataAck()
    parsed.unpack(wire)
    assert parsed.acknowledged_length == value


def test_v3_length_golden() -> None:
    """LENGTH is 0x60 followed by SDNV total bundle length."""
    msg = TCPCLv3Length()
    msg.bundle_length = _LENGTH_1024
    assert bytes(msg) == b"\x60" + encode_sdnv(_LENGTH_1024)
    parsed = TCPCLv3Length()
    parsed.unpack(bytes(msg))
    assert parsed.bundle_length == _LENGTH_1024


def test_v3_keepalive_golden() -> None:
    """KEEPALIVE is exactly one byte 0x40."""
    assert bytes(TCPCLv3Keepalive()) == b"\x40"


# ==========================================
# v3 stream parser error-message contract
# ==========================================


def test_v3_parser_bad_magic_error_names_offset() -> None:
    """Bad magic raises ValueError naming offset and offending byte."""
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match=r"offset 0.*0x44"):
        parser.feed(b"D")


def test_v3_parser_unknown_nibble_error_names_offset_and_byte() -> None:
    """Unknown v3 message type nibble raises ValueError naming offset/byte."""
    parser = TCPCLStreamParser()
    stream = _v3_stream_bytes() + b"\x70"  # type nibble 0x7 is unassigned
    with pytest.raises(ValueError, match=r"nibble 0x7 at offset 0"):
        parser.feed(stream)


def test_v3_parser_overlong_sdnv_raises() -> None:
    """An SDNV longer than 10 bytes raises ValueError."""
    parser = TCPCLStreamParser()
    stream = _v3_stream_bytes() + b"\x11" + b"\x80" * 10 + b"\x01" + b"x"
    with pytest.raises(ValueError, match="exceeds the 10-byte maximum"):
        parser.feed(stream)


@given(length=st.integers(min_value=128, max_value=2000))
def test_v3_parser_incomplete_sdnv_waits_for_more_bytes(length: int) -> None:
    """A truncated SDNV at end-of-buffer is not an error; parser waits.

    Samples payload lengths whose SDNV is two bytes, split after its first byte.
    """
    sdnv = encode_sdnv(length)
    assert len(sdnv) == _MULTI_BYTE_SDNV_LEN  # first byte has continuation bit
    payload = b"y" * length
    parser = TCPCLStreamParser()
    # Feed everything except the final SDNV byte: parser must wait, not error.
    part1 = _v3_stream_bytes() + b"\x11" + sdnv[:1]
    parser.feed(part1)
    packets = _v3_messages(parser.feed(sdnv[1:] + payload))
    assert len(packets) == 1
    assert isinstance(packets[0], TCPCLv3DataSegment)
    assert packets[0].payload == payload
