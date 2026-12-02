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
 Title: TCP Convergence Layer v3 Error-Path Tests
 Author: Nate Richard
 Modified: 12/01/2026
 Company: JPL
 Date:   12/01/2026

 File: test_tcpcl_v3_error_paths.py
 Description:
          Error-path tests for the TCPCLv3 codec and stream framing.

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

Error-path tests for the TCPCLv3 codec and stream framing.

Covers the structural checks in the v3 message classes and the v3 stream
framing helpers. The helpers reached only through guards the public API
cannot trigger are called directly, and each such call says why.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bespokebpv7 import (
    TCPCLStreamParser,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3Keepalive,
    TCPCLv3Length,
    TCPCLv3RefuseBundle,
    TCPCLv3Shutdown,
)
from bespokebpv7 import tcpcl as tcpcl_mod
from bespokebpv7.utils import encode_sdnv

# Fixed part of a v3 contact header: magic (4), version (1), flags (1),
# keepalive interval (2). The EID-length SDNV follows.
_V3_FIXED = b"dtn!\x03\x00\x00\x3c"


def _v3_header_bytes() -> bytes:
    header = TCPCLv3ContactHeader(
        flags=0x01, keepalive_interval=60, local_eid="ipn:3.0"
    )
    return bytes(header)


# ---------------------------------------------------------------------------
# Stream framing: contact header
# ---------------------------------------------------------------------------


def test_v3_stream_waits_on_partial_contact_header() -> None:
    """A contact header shorter than its fixed part yields no events yet."""
    parser = TCPCLStreamParser()
    assert parser.feed(_v3_header_bytes()[:5]) == []


def test_v3_stream_waits_on_unterminated_eid_length() -> None:
    """A fixed header followed by an unterminated EID-length SDNV yields nothing."""
    parser = TCPCLStreamParser()
    assert parser.feed(_V3_FIXED + b"\x81") == []


def test_v3_stream_waits_on_partial_eid() -> None:
    """A header whose declared EID is not yet fully received yields nothing."""
    parser = TCPCLStreamParser()
    assert parser.feed(_V3_FIXED + encode_sdnv(5) + b"ipn") == []


@given(eid_len=st.integers(min_value=65536, max_value=2**20))
@settings(max_examples=50)
def test_v3_stream_rejects_oversized_eid_length(eid_len: int) -> None:
    """A declared EID length beyond the contact-header cap raises ValueError."""
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="exceeds the 65536-byte cap"):
        parser.feed(_V3_FIXED + encode_sdnv(eid_len))


# ---------------------------------------------------------------------------
# Stream framing: messages after the contact header
# ---------------------------------------------------------------------------


def test_v3_stream_waits_on_partial_message() -> None:
    """A DATA_SEGMENT whose declared payload has not fully arrived yields nothing."""
    parser = TCPCLStreamParser()
    parser.feed(_v3_header_bytes())
    assert parser.feed(b"\x10\x05ab") == []


def test_v3_message_len_none_past_end() -> None:
    """Asking for a message length at or past the buffer end returns None.

    _feed_v3 checks for an empty buffer before calling this helper, so the
    stream parser never reaches this branch. Calling the helper directly is
    the only way to exercise it.
    """
    assert tcpcl_mod._v3_message_len(b"", 0) is None
    assert tcpcl_mod._v3_message_len(b"\x40", 1) is None


# ---------------------------------------------------------------------------
# Shutdown length helper (tcpcl.py)
# ---------------------------------------------------------------------------


def test_v3_shutdown_len_waits_for_reason_byte() -> None:
    """A REASON-flagged SHUTDOWN with no reason byte yet returns None."""
    assert tcpcl_mod._v3_shutdown_len(b"\x60", 0, 0x02) is None


def test_v3_shutdown_len_waits_for_delay_sdnv() -> None:
    """A DELAY-flagged SHUTDOWN with an unterminated delay SDNV returns None."""
    assert tcpcl_mod._v3_shutdown_len(b"\x60\x81", 0, 0x01) is None


def test_v3_shutdown_len_counts_delay_sdnv() -> None:
    """A DELAY-flagged SHUTDOWN with a complete delay SDNV returns its length."""
    delay_sdnv_length = 1
    assert tcpcl_mod._v3_shutdown_len(b"\x60\x05", 0, 0x01) == 1 + delay_sdnv_length


@given(tail=st.binary(min_size=10, max_size=16))
@settings(max_examples=50)
def test_sdnv_or_none_reports_over_long_sdnv(tail: bytes) -> None:
    """An SDNV that never terminates within 10 bytes is rejected.

    The inner scanner already raises before the wrapper's own check can fire
    with a scanned ``None``. This keeps the wrapper's contract for any input
    that is at least 10 bytes long.
    """
    buf = b"\x80" * 12 + tail
    with pytest.raises(ValueError, match=r"exceeds (10 bytes|the 10-byte maximum)"):
        tcpcl_mod._sdnv_or_none(buf, 0, 0, "TCPCLv3 Shutdown")


# ---------------------------------------------------------------------------
# TCPCLv3 message classes: unpack structural checks
# ---------------------------------------------------------------------------


def test_v3_ack_unpack_rejects_wrong_nibble() -> None:
    """An ACK_SEGMENT with the wrong type nibble raises."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3DataAck().unpack(b"\x00\x00")


def test_v3_refuse_unpack_rejects_empty() -> None:
    """An empty REFUSE_BUNDLE buffer raises."""
    with pytest.raises(ValueError, match="buffer too short for refuse header"):
        TCPCLv3RefuseBundle().unpack(b"")


def test_v3_refuse_unpack_rejects_wrong_nibble() -> None:
    """A REFUSE_BUNDLE with the wrong type nibble raises."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3RefuseBundle().unpack(b"\x20")


def test_v3_refuse_unpack_rejects_trailing_bytes() -> None:
    """Bytes after a REFUSE_BUNDLE header raise."""
    with pytest.raises(ValueError, match="1 trailing bytes"):
        TCPCLv3RefuseBundle().unpack(b"\x31\x00")


def test_v3_refuse_serialize_rejects_out_of_range_reason() -> None:
    """A refuse reason code above the 4-bit field raises on serialize."""
    msg = TCPCLv3RefuseBundle()
    msg.reason_code = 16
    with pytest.raises(ValueError, match="reason_code 16 out of range"):
        bytes(msg)


def test_v3_keepalive_unpack_rejects_empty() -> None:
    """An empty KEEPALIVE buffer raises."""
    with pytest.raises(ValueError, match="buffer too short for keepalive"):
        TCPCLv3Keepalive().unpack(b"")


def test_v3_keepalive_unpack_rejects_wrong_nibble() -> None:
    """A KEEPALIVE with the wrong type nibble raises."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3Keepalive().unpack(b"\x00")


def test_v3_keepalive_unpack_rejects_trailing_bytes() -> None:
    """Bytes after a KEEPALIVE header raise."""
    with pytest.raises(ValueError, match="1 trailing bytes"):
        TCPCLv3Keepalive().unpack(b"\x40\x00")


def test_v3_shutdown_unpack_rejects_empty() -> None:
    """An empty SHUTDOWN buffer raises."""
    with pytest.raises(ValueError, match="buffer too short for shutdown header"):
        TCPCLv3Shutdown().unpack(b"")


def test_v3_shutdown_unpack_rejects_wrong_nibble() -> None:
    """A SHUTDOWN with the wrong type nibble raises."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3Shutdown().unpack(b"\x00")


def test_v3_shutdown_unpack_rejects_truncated_reason() -> None:
    """A REASON-flagged SHUTDOWN without its reason byte raises."""
    with pytest.raises(ValueError, match="truncated reason byte"):
        TCPCLv3Shutdown().unpack(b"\x52")


def test_v3_shutdown_unpack_rejects_trailing_bytes() -> None:
    """Bytes after a SHUTDOWN with no optional fields raise."""
    with pytest.raises(ValueError, match="1 trailing bytes"):
        TCPCLv3Shutdown().unpack(b"\x50\x01")


def test_v3_shutdown_serialize_rejects_out_of_range_reason() -> None:
    """A SHUTDOWN reason above one octet raises on serialize."""
    msg = TCPCLv3Shutdown()
    msg.reason = 256
    with pytest.raises(ValueError, match="reason 256 out of range"):
        bytes(msg)


def test_v3_shutdown_serialize_rejects_negative_delay() -> None:
    """A negative reconnection delay raises on serialize."""
    msg = TCPCLv3Shutdown()
    msg.reconnection_delay = -1
    with pytest.raises(ValueError, match="reconnection_delay -1 must be non-negative"):
        bytes(msg)


def test_v3_length_unpack_rejects_empty() -> None:
    """An empty LENGTH buffer raises."""
    with pytest.raises(ValueError, match="buffer too short for length header"):
        TCPCLv3Length().unpack(b"")


def test_v3_length_unpack_rejects_wrong_nibble() -> None:
    """A LENGTH message with the wrong type nibble raises."""
    with pytest.raises(ValueError, match="wrong message type nibble"):
        TCPCLv3Length().unpack(b"\x00\x01")


def test_v3_length_unpack_rejects_trailing_bytes() -> None:
    """Bytes after a LENGTH message's SDNV raise."""
    with pytest.raises(ValueError, match="1 trailing bytes"):
        TCPCLv3Length().unpack(b"\x60\x01\x00")


def test_v3_length_serialize_rejects_negative() -> None:
    """A negative bundle length raises on serialize."""
    msg = TCPCLv3Length()
    msg.bundle_length = -1
    with pytest.raises(ValueError, match="bundle_length -1 must be non-negative"):
        bytes(msg)


def test_v3_ack_serialize_rejects_negative() -> None:
    """A negative acknowledged length raises on serialize."""
    msg = TCPCLv3DataAck()
    msg.acknowledged_length = -1
    with pytest.raises(ValueError, match="acknowledged_length -1 must be non-negative"):
        bytes(msg)
