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
  Title: TCPCLv3 Example Outbound Bytes Roundtrip Test
  Author: Nate Richard
  Modified: 11/24/2026
  Company: JPL
  Date:   11/24/2026

  File: test_tcpcl_v3_wire.py
  Description:
          Verifies that the outbound byte sequence produced by the
          examples/tcpcl_ion/tcpcl_test.py helpers parses cleanly through
          bespokebpv7.TCPCLStreamParser. This anchors the example's wire
          format to the library's parser without requiring an ION node.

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

import sys
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_DIR = REPO_ROOT / "examples" / "tcpcl_ion"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import tcpcl_test  # type: ignore[import-not-found]  # ruff: ignore[module-import-not-at-top-of-file]

from bespokebpv7 import (  # ruff: ignore[module-import-not-at-top-of-file]
    BPv7,
    TCPCLStreamParser,
    TCPCLv3ContactFlags,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLv3Shutdown,
)

_CH_PREFIX = b"dtn!" + bytes([0x03, 0x00]) + b"\x00\x00"


def _parse_header(buf: bytes) -> TCPCLv3ContactHeader:
    """Build a contact header and unpack ``buf`` into it.

    Returns:
        The unpacked contact header.

    """
    hdr = TCPCLv3ContactHeader()
    hdr.unpack(buf)
    return hdr


def test_v3_contact_header_rejects_short_buffer() -> None:
    """A buffer shorter than the fixed 8-byte prefix is rejected."""
    with pytest.raises(ValueError, match="buffer too short for contact header"):
        _parse_header(b"dtn!\x03")


def test_v3_contact_header_rejects_bad_magic() -> None:
    """Magic other than b'dtn!' is rejected with the offending bytes shown."""
    buf = b"xxxx" + bytes([0x03, 0x00]) + b"\x00\x00" + b"\x00"
    with pytest.raises(ValueError, match=r"bad magic b'xxxx'"):
        _parse_header(buf)


def test_v3_contact_header_rejects_unsupported_version() -> None:
    """Only version 0x03 is accepted."""
    buf = b"dtn!" + bytes([0x02, 0x00]) + b"\x00\x00" + b"\x00"
    with pytest.raises(ValueError, match=r"unsupported version 0x02"):
        _parse_header(buf)


def test_v3_contact_header_rejects_truncated_sdnv() -> None:
    """An EID-length SDNV that runs off the end of the buffer is rejected."""
    with pytest.raises(ValueError, match=r"truncated SDNV at offset 8"):
        _parse_header(_CH_PREFIX + b"\x80")


def test_v3_contact_header_rejects_oversized_sdnv() -> None:
    """An EID-length SDNV longer than 10 bytes is rejected."""
    with pytest.raises(ValueError, match=r"exceeds the 10-byte maximum"):
        _parse_header(_CH_PREFIX + b"\x80" * 12)


def test_v3_contact_header_rejects_truncated_eid() -> None:
    """Declared EID length larger than the bytes present is rejected."""
    buf = _CH_PREFIX + bytes([5]) + b"ab"
    with pytest.raises(ValueError, match=r"truncated EID, declared 5 bytes"):
        _parse_header(buf)


def test_v3_contact_header_rejects_trailing_bytes() -> None:
    """Bytes after the declared EID are rejected rather than silently ignored."""
    buf = _CH_PREFIX + bytes([1]) + b"a" + b"zz"
    with pytest.raises(ValueError, match=r"2 trailing bytes after contact header"):
        _parse_header(buf)


def test_v3_contact_header_rejects_invalid_utf8_eid() -> None:
    """An EID that is not valid UTF-8 is rejected."""
    buf = _CH_PREFIX + bytes([2]) + b"\xff\xfe"
    with pytest.raises(ValueError, match=r"EID is not valid UTF-8"):
        _parse_header(buf)


def test_v3_contact_header_bytes_rejects_out_of_range_keepalive() -> None:
    """Serialization refuses a keepalive interval that does not fit in 16 bits."""
    hdr = TCPCLv3ContactHeader()
    hdr.keepalive_interval = 70000
    with pytest.raises(ValueError, match=r"keepalive_interval 70000 out of range"):
        bytes(hdr)


def test_v3_contact_header_bytes_rejects_out_of_range_flags() -> None:
    """Serialization refuses flags that do not fit in one byte."""
    hdr = TCPCLv3ContactHeader()
    hdr.flags = 256
    with pytest.raises(ValueError, match=r"flags 256 out of range"):
        bytes(hdr)


def test_v3_contact_header_roundtrip_preserves_fields() -> None:
    """Serialize then unpack returns the same flags, keepalive, and EID."""
    hdr = TCPCLv3ContactHeader()
    flags = 0x05
    keepalive = 1234
    eid = "dtn://node-\u03b1/svc"
    hdr.flags = flags
    hdr.keepalive_interval = keepalive
    hdr.local_eid = eid
    wire = bytes(hdr)

    parsed = _parse_header(wire)
    assert parsed.flags == flags
    assert parsed.keepalive_interval == keepalive
    assert parsed.local_eid == eid
    assert bytes(parsed) == wire


def _parse_data_segment(buf: bytes) -> TCPCLv3DataSegment:
    """Build a TCPCLv3 data segment and unpack ``buf`` into it.

    Returns:
        The unpacked data segment.

    """
    seg = TCPCLv3DataSegment()
    seg.unpack(buf)
    return seg


def test_v3_data_segment_rejects_empty_buffer() -> None:
    """An empty buffer has no segment header to read."""
    with pytest.raises(ValueError, match="buffer too short for segment header"):
        _parse_data_segment(b"")


def test_v3_data_segment_rejects_wrong_type_nibble() -> None:
    """A header whose high nibble is not the data segment type is rejected."""
    with pytest.raises(
        ValueError, match=r"wrong message type nibble 0x2, expected 0x1"
    ):
        _parse_data_segment(b"\x20\x00")


def test_v3_data_segment_rejects_length_overrun() -> None:
    """A declared data length longer than the bytes that follow is rejected."""
    buf = bytes([0x10, 0x05]) + b"ab"
    with pytest.raises(ValueError, match=r"SDNV data_len 5 exceeds remaining 2 bytes"):
        _parse_data_segment(buf)


def test_v3_data_segment_rejects_trailing_bytes() -> None:
    """Bytes after the declared payload are rejected."""
    buf = bytes([0x10, 0x01]) + b"a" + b"zz"
    with pytest.raises(ValueError, match=r"2 trailing bytes after segment"):
        _parse_data_segment(buf)


@given(
    payload=st.binary(max_size=300),
    s_flag=st.booleans(),
    e_flag=st.booleans(),
)
def test_v3_data_segment_roundtrip(payload: bytes, s_flag: bool, e_flag: bool) -> None:
    """Serialize then unpack preserves the flags and payload for any bytes."""
    seg = TCPCLv3DataSegment()
    seg.s_flag = s_flag
    seg.e_flag = e_flag
    seg.payload = payload
    wire = bytes(seg)

    parsed = _parse_data_segment(wire)
    assert parsed.s_flag is s_flag
    assert parsed.e_flag is e_flag
    assert parsed.payload == payload
    assert bytes(parsed) == wire


def test_v3_data_segment_single_segment_extracts_bundle() -> None:
    """With S=1 and E=1 the payload is parsed as an embedded BPv7 bundle."""
    bundle = BPv7()
    bundle.add_payload_block(b"hello")
    bundle_bytes = bytes(bundle)

    seg = TCPCLv3DataSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.payload = bundle_bytes
    parsed = _parse_data_segment(bytes(seg))

    assert isinstance(parsed.bpv7, BPv7)
    assert bytes(parsed.bpv7) == bundle_bytes


def test_v3_data_segment_serializes_bundle_attribute() -> None:
    """An attached bundle is serialized in place of the stale raw payload."""
    bundle = BPv7()
    bundle.add_payload_block(b"world")
    seg = TCPCLv3DataSegment()
    seg.s_flag = True
    seg.e_flag = True
    seg.payload = b"stale"
    seg.bpv7 = bundle

    parsed = _parse_data_segment(bytes(seg))
    assert parsed.payload == bytes(bundle)


def test_example_outbound_bytes_roundtrip() -> None:
    """The example's outbound bytes parse back through TCPCLStreamParser.

    Serializes contact header + S=E DATA_SEGMENT + ACK + SHUTDOWN exactly as
    examples/tcpcl_ion/tcpcl_test.py emits them, feeds the concatenated stream
    through the parser, and asserts every parsed element matches what was
    sent. Keeps the example and the library from drifting apart.
    """
    bundle_bytes = tcpcl_test.build_test_bundle()
    stream = (
        tcpcl_test.build_contact_header(local_eid="ipn:3.0")
        + tcpcl_test.build_data_segment(bundle_bytes)
        + tcpcl_test.build_ack(len(bundle_bytes))
        + tcpcl_test.build_shutdown()
    )

    parser = TCPCLStreamParser()
    events = parser.feed(stream)

    assert isinstance(events[0], TCPCLv3ContactHeader)
    assert events[0].local_eid == "ipn:3.0"
    assert events[0].flags & int(TCPCLv3ContactFlags.ACK_REQUEST)

    segments = [e for e in events if isinstance(e, TCPCLv3DataSegment)]
    assert len(segments) == 1
    assert segments[0].s_flag
    assert segments[0].e_flag
    assert segments[0].payload == bundle_bytes
    assert segments[0].bpv7 is not None

    acks = [e for e in events if isinstance(e, TCPCLv3DataAck)]
    assert len(acks) == 1
    assert acks[0].acknowledged_length == len(bundle_bytes)

    shutdowns = [e for e in events if isinstance(e, TCPCLv3Shutdown)]
    assert len(shutdowns) == 1
