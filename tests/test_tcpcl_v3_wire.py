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

import importlib.util
import struct
from pathlib import Path
from typing import Any, TypeVar

import pytest
from hypothesis import given
from hypothesis import strategies as st

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_DIR = REPO_ROOT / "examples" / "tcpcl_ion"

# Load the example by file path so sys.path is not changed at import time.
# tcpcl_test imports only the standard library and bespokebpv7.
_example_spec = importlib.util.spec_from_file_location(
    "tcpcl_test", EXAMPLE_DIR / "tcpcl_test.py"
)
assert _example_spec is not None
assert _example_spec.loader is not None
tcpcl_test = importlib.util.module_from_spec(_example_spec)
_example_spec.loader.exec_module(tcpcl_test)

from bespokebpv7 import (  # ruff: ignore[module-import-not-at-top-of-file]
    BPv7,
    TCPCLStreamParser,
    TCPCLv3ContactFlags,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLv3Keepalive,
    TCPCLv3Length,
    TCPCLv3RefuseBundle,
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


def test_v3_contact_header_empty_buffer_raises() -> None:
    """An empty buffer is rejected as too short, not treated as valid."""
    with pytest.raises(ValueError, match="buffer too short for contact header"):
        _parse_header(b"")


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


def test_v3_contact_header_accepts_max_keepalive_and_flags() -> None:
    """Keepalive and flags at their largest encodable values serialize unchanged."""
    hdr = TCPCLv3ContactHeader()
    hdr.keepalive_interval = 65535
    hdr.flags = 255
    parsed = _parse_header(bytes(hdr))
    assert parsed.keepalive_interval == 65535  # ruff: ignore[magic-value-comparison]
    assert parsed.flags == 255  # ruff: ignore[magic-value-comparison]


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


def test_bytes_precedence_payload_vs_bpv7() -> None:
    """An attached bpv7 bundle takes precedence over a stale raw payload."""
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


# --- Positional and keyword construction must preserve decoded fields. ---
#
# dpkt's Packet.__init__ calls unpack() on a positional buffer and applies
# keyword arguments only when no buffer is given. Defaults must therefore be
# assigned before super().__init__ so that decoded values are not replaced.

_TEXT = st.text(max_size=40)  # default alphabet excludes surrogates, so UTF-8 encodes
_U32 = st.integers(min_value=0, max_value=2**32 - 1)
_U40 = st.integers(min_value=0, max_value=2**40 - 1)
_M = TypeVar("_M")

# Distinct nonzero values so a default overwriting a decoded field is visible.
_CH_FLAGS = 0x5A
_CH_KEEPALIVE = 0x1234
_CH_KW_FLAGS = 0x07
_CH_KW_KEEPALIVE = 300
_ACK_MULTIBYTE = 128
_ACK_KW = 77
_REFUSE_NONZERO = 0x2
_REFUSE_KW = 3
_SHUTDOWN_REASON = 0x02
_SHUTDOWN_DELAY = 0x10
_SHUTDOWN_KW_REASON = 1
_SHUTDOWN_KW_DELAY = 9
_LENGTH_MULTIBYTE = 656
_LENGTH_KW = 4096


def _with(msg: _M, **fields: Any) -> _M:
    """Assign fields by attribute after no-arg construction.

    Returns:
        The same message object with the fields set.

    """
    for name, value in fields.items():
        setattr(msg, name, value)
    return msg


@given(
    flags=st.integers(min_value=0, max_value=255),
    keepalive=st.integers(min_value=0, max_value=65535),
    eid=_TEXT,
)
def test_contact_header_positional_construction_preserves_fields(
    flags: int, keepalive: int, eid: str
) -> None:
    """Positional construction from random valid bytes keeps every field."""
    raw = bytes(
        _with(
            TCPCLv3ContactHeader(),
            flags=flags,
            keepalive_interval=keepalive,
            local_eid=eid,
        )
    )
    hdr = TCPCLv3ContactHeader(raw)
    assert hdr.flags == flags
    assert hdr.keepalive_interval == keepalive
    assert hdr.local_eid == eid
    assert bytes(hdr) == raw


def test_contact_header_positional_preserves_nonzero_fixed_fields() -> None:
    """Nonzero flags and keepalive survive positional construction."""
    eid = b"ipn:1.0"
    raw = b"dtn!" + bytes([0x03, _CH_FLAGS]) + struct.pack(">H", _CH_KEEPALIVE)
    raw += bytes([len(eid)]) + eid  # single-byte SDNV for a length below 128
    hdr = TCPCLv3ContactHeader(raw)
    assert hdr.flags == _CH_FLAGS
    assert hdr.keepalive_interval == _CH_KEEPALIVE
    assert hdr.local_eid == "ipn:1.0"


def test_contact_header_keyword_construction_preserves_fields() -> None:
    """Keyword arguments set every field of a contact header."""
    hdr = TCPCLv3ContactHeader(
        flags=_CH_KW_FLAGS, keepalive_interval=_CH_KW_KEEPALIVE, local_eid="dtn://a"
    )
    assert hdr.flags == _CH_KW_FLAGS
    assert hdr.keepalive_interval == _CH_KW_KEEPALIVE
    assert hdr.local_eid == "dtn://a"


def test_contact_header_no_arg_defaults() -> None:
    """A contact header built with no arguments has zeroed defaults."""
    hdr = TCPCLv3ContactHeader()
    assert hdr.flags == 0
    assert hdr.keepalive_interval == 0
    assert not hdr.local_eid


@given(s_flag=st.booleans(), e_flag=st.booleans(), payload=st.binary(max_size=200))
def test_data_segment_positional_construction_preserves_fields(
    s_flag: bool, e_flag: bool, payload: bytes
) -> None:
    """Positional construction from random valid bytes keeps S, E, and payload."""
    raw = bytes(
        _with(TCPCLv3DataSegment(), s_flag=s_flag, e_flag=e_flag, payload=payload)
    )
    seg = TCPCLv3DataSegment(raw)
    assert seg.s_flag is s_flag
    assert seg.e_flag is e_flag
    assert seg.payload == payload


def test_data_segment_positional_preserves_start_end_flags() -> None:
    """Start and end flags decoded from a single-segment buffer are kept."""
    seg = TCPCLv3DataSegment(b"\x13\x01x")
    assert seg.s_flag is True
    assert seg.e_flag is True
    assert seg.payload == b"x"


def test_data_segment_keyword_construction_preserves_fields() -> None:
    """Keyword arguments set the S and E flags and the payload."""
    seg = TCPCLv3DataSegment(s_flag=True, e_flag=True, payload=b"x")
    assert seg.s_flag is True
    assert seg.e_flag is True
    assert seg.payload == b"x"


def test_data_segment_no_arg_defaults() -> None:
    """A data segment built with no arguments has empty defaults."""
    seg = TCPCLv3DataSegment()
    assert seg.s_flag is False
    assert seg.e_flag is False
    assert seg.payload == b""
    assert seg.bpv7 is None


@given(length=_U40)
def test_data_ack_positional_construction_preserves_fields(length: int) -> None:
    """Positional construction from random valid bytes keeps the ack length."""
    raw = bytes(_with(TCPCLv3DataAck(), acknowledged_length=length))
    ack = TCPCLv3DataAck(raw)
    assert ack.acknowledged_length == length
    assert bytes(ack) == raw


def test_data_ack_positional_preserves_nonzero_length() -> None:
    """A multi-byte acknowledged length survives positional construction."""
    assert TCPCLv3DataAck(b"\x20\x81\x00").acknowledged_length == _ACK_MULTIBYTE


def test_data_ack_keyword_construction_preserves_fields() -> None:
    """Keyword argument sets the acknowledged length."""
    assert TCPCLv3DataAck(acknowledged_length=_ACK_KW).acknowledged_length == _ACK_KW


def test_data_ack_no_arg_default() -> None:
    """An ack built with no arguments acknowledges zero bytes."""
    assert TCPCLv3DataAck().acknowledged_length == 0


@given(reason=st.integers(min_value=0, max_value=15))
def test_refuse_bundle_positional_construction_preserves_fields(reason: int) -> None:
    """Positional construction from random valid bytes keeps the reason code."""
    raw = bytes(_with(TCPCLv3RefuseBundle(), reason_code=reason))
    msg = TCPCLv3RefuseBundle(raw)
    assert msg.reason_code == reason
    assert bytes(msg) == raw


def test_refuse_bundle_positional_preserves_nonzero_reason() -> None:
    """A nonzero reason code survives positional construction."""
    assert TCPCLv3RefuseBundle(b"\x32").reason_code == _REFUSE_NONZERO


def test_refuse_bundle_keyword_construction_preserves_fields() -> None:
    """Keyword argument sets the reason code."""
    assert TCPCLv3RefuseBundle(reason_code=_REFUSE_KW).reason_code == _REFUSE_KW


def test_refuse_bundle_no_arg_default() -> None:
    """A refuse message built with no arguments has reason code zero."""
    assert TCPCLv3RefuseBundle().reason_code == 0


def test_keepalive_positional_construction_round_trips() -> None:
    """A keepalive byte decodes to an empty payload and re-encodes unchanged."""
    msg = TCPCLv3Keepalive(b"\x40")
    assert msg.payload == b""
    assert bytes(msg) == b"\x40"


def test_keepalive_keyword_construction_preserves_payload() -> None:
    """Keyword argument sets the payload."""
    assert TCPCLv3Keepalive(payload=b"p").payload == b"p"


def test_keepalive_no_arg_default() -> None:
    """A keepalive built with no arguments has an empty payload."""
    assert TCPCLv3Keepalive().payload == b""


@given(
    reason=st.one_of(st.none(), st.integers(min_value=0, max_value=255)),
    delay=st.one_of(st.none(), _U32),
)
def test_shutdown_positional_construction_preserves_fields(
    reason: int | None, delay: int | None
) -> None:
    """Positional construction from random valid bytes keeps reason and delay."""
    raw = bytes(_with(TCPCLv3Shutdown(), reason=reason, reconnection_delay=delay))
    msg = TCPCLv3Shutdown(raw)
    assert msg.reason == reason
    assert msg.reconnection_delay == delay
    assert bytes(msg) == raw


def test_shutdown_positional_preserves_reason_and_delay() -> None:
    """Reason and reconnection delay decoded from bytes are kept."""
    msg = TCPCLv3Shutdown(b"\x53\x02\x10")
    assert msg.reason == _SHUTDOWN_REASON
    assert msg.reconnection_delay == _SHUTDOWN_DELAY


def test_shutdown_keyword_construction_preserves_fields() -> None:
    """Keyword arguments set reason and reconnection delay."""
    msg = TCPCLv3Shutdown(
        reason=_SHUTDOWN_KW_REASON, reconnection_delay=_SHUTDOWN_KW_DELAY
    )
    assert msg.reason == _SHUTDOWN_KW_REASON
    assert msg.reconnection_delay == _SHUTDOWN_KW_DELAY


def test_shutdown_no_arg_defaults() -> None:
    """A shutdown built with no arguments has no reason or delay."""
    msg = TCPCLv3Shutdown()
    assert msg.reason is None
    assert msg.reconnection_delay is None


@given(length=_U40)
def test_length_positional_construction_preserves_fields(length: int) -> None:
    """Positional construction from random valid bytes keeps the bundle length."""
    raw = bytes(_with(TCPCLv3Length(), bundle_length=length))
    msg = TCPCLv3Length(raw)
    assert msg.bundle_length == length
    assert bytes(msg) == raw


def test_length_positional_preserves_nonzero_bundle_length() -> None:
    """A multi-byte bundle length survives positional construction."""
    assert TCPCLv3Length(b"\x60\x85\x10").bundle_length == _LENGTH_MULTIBYTE


def test_length_keyword_construction_preserves_fields() -> None:
    """Keyword argument sets the bundle length."""
    assert TCPCLv3Length(bundle_length=_LENGTH_KW).bundle_length == _LENGTH_KW


def test_length_no_arg_default() -> None:
    """A length message built with no arguments has zero bundle length."""
    assert TCPCLv3Length().bundle_length == 0


# --- Malformed-input and out-of-range branches of the v3 codecs. ---


def test_data_ack_bytes_rejects_negative_length() -> None:
    """Serializing an ack with a negative length raises ValueError."""
    msg = TCPCLv3DataAck()
    msg.acknowledged_length = -1
    with pytest.raises(ValueError, match="must be non-negative"):
        bytes(msg)


def test_refuse_bundle_rejects_empty_buffer() -> None:
    """An empty buffer cannot be decoded as a refuse message."""
    with pytest.raises(ValueError, match="buffer too short"):
        TCPCLv3RefuseBundle(b"")


def test_refuse_bundle_rejects_wrong_type_nibble() -> None:
    """A header with the wrong message type nibble is rejected."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3RefuseBundle(b"\x40")


def test_refuse_bundle_rejects_trailing_bytes() -> None:
    """Bytes after the one-byte refuse header are rejected."""
    with pytest.raises(ValueError, match="trailing bytes"):
        TCPCLv3RefuseBundle(b"\x31\x00")


def test_refuse_bundle_bytes_rejects_out_of_range_reason() -> None:
    """A reason code above 15 cannot be serialized."""
    msg = TCPCLv3RefuseBundle()
    msg.reason_code = 16
    with pytest.raises(ValueError, match="out of range"):
        bytes(msg)


def test_keepalive_rejects_empty_buffer() -> None:
    """An empty buffer cannot be decoded as a keepalive."""
    with pytest.raises(ValueError, match="buffer too short"):
        TCPCLv3Keepalive(b"")


def test_keepalive_rejects_wrong_type_nibble() -> None:
    """A keepalive header with the wrong type nibble is rejected."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3Keepalive(b"\x50")


def test_keepalive_rejects_trailing_bytes() -> None:
    """Bytes after the one-byte keepalive are rejected."""
    with pytest.raises(ValueError, match="trailing bytes"):
        TCPCLv3Keepalive(b"\x40\x00")


def test_shutdown_rejects_empty_buffer() -> None:
    """An empty buffer cannot be decoded as a shutdown message."""
    with pytest.raises(ValueError, match="buffer too short"):
        TCPCLv3Shutdown(b"")


def test_shutdown_rejects_wrong_type_nibble() -> None:
    """A shutdown header with the wrong type nibble is rejected."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3Shutdown(b"\x40")


def test_shutdown_rejects_truncated_reason_byte() -> None:
    """A header that sets the reason flag with no following byte is rejected."""
    with pytest.raises(ValueError, match="truncated reason byte"):
        TCPCLv3Shutdown(b"\x52")


def test_shutdown_rejects_trailing_bytes() -> None:
    """Bytes after the declared shutdown fields are rejected."""
    with pytest.raises(ValueError, match="trailing bytes"):
        TCPCLv3Shutdown(b"\x50\x00")


def test_shutdown_bytes_rejects_out_of_range_reason() -> None:
    """A reason above 255 cannot be serialized."""
    msg = TCPCLv3Shutdown()
    msg.reason = 256
    with pytest.raises(ValueError, match="out of range"):
        bytes(msg)


def test_shutdown_bytes_rejects_negative_delay() -> None:
    """A negative reconnection delay cannot be serialized."""
    msg = TCPCLv3Shutdown()
    msg.reconnection_delay = -1
    with pytest.raises(ValueError, match="must be non-negative"):
        bytes(msg)


def test_length_rejects_empty_buffer() -> None:
    """An empty buffer cannot be decoded as a length message."""
    with pytest.raises(ValueError, match="buffer too short"):
        TCPCLv3Length(b"")


def test_length_rejects_wrong_type_nibble() -> None:
    """A length header with the wrong type nibble is rejected."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3Length(b"\x50\x01")


def test_length_rejects_trailing_bytes() -> None:
    """Bytes after the declared SDNV length are rejected."""
    with pytest.raises(ValueError, match="trailing bytes"):
        TCPCLv3Length(b"\x60\x01\x00")


def test_length_bytes_rejects_negative_length() -> None:
    """A negative bundle length cannot be serialized."""
    msg = TCPCLv3Length()
    msg.bundle_length = -1
    with pytest.raises(ValueError, match="must be non-negative"):
        bytes(msg)
