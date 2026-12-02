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
 Title: TCP Convergence Layer v4 Wire Tests
 Author: Nate Richard
 Modified: 11/30/2026
 Company: JPL
 Date:   11/30/2026

 File: test_tcpcl_v4_wire.py
 Description:
          Wire-format (golden vector) tests for the RFC 9174-conformant
          TCPCLv4 message codecs and stream parser.  Each golden vector is
          built by hand from the RFC 9174 figures, so a byte-level layout
          regression fails loudly instead of silently round-tripping.
          Property-based round-trip tests (hypothesis) are included for
          every new/rewritten message class.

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
from collections.abc import Sequence

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from strategies import (
    st_tcpclv4_contact_header,
    st_tcpclv4_ext_item,
    st_tcpclv4_keepalive,
    st_tcpclv4_msg_reject,
    st_tcpclv4_sess_init,
    st_tcpclv4_sess_term,
    st_tcpclv4_transfer_ext_item,
    st_tcpclv4_xfer_ack,
    st_tcpclv4_xfer_refuse,
    st_tcpclv4_xfer_segment,
)

import bespokebpv7.tcpcl as tcpcl_mod
import bespokebpv7.tcpcl_messages as messages_mod
from bespokebpv7 import TCPCLStreamParser, TCPCLv4, TCPCLVersion
from bespokebpv7.bpv7 import BPv7
from bespokebpv7.tcpcl_messages import (
    TCPCLv3Keepalive,
    TCPCLv4ContactHeader,
    TCPCLv4Keepalive,
    TCPCLv4MsgReject,
    TCPCLv4SessInit,
    TCPCLv4SessionExtensionItem,
    TCPCLv4SessTerm,
    TCPCLv4TransferExtensionItem,
    TCPCLv4XferAck,
    TCPCLv4XferRefuse,
    TCPCLv4XferSegment,
)

# Wire values that the golden-vector assertions compare against. Named here so
# the assertions read as intent rather than bare literals.
_SESS_TERM_REASON = 0x04
_MSG_REJECT_REASON = 0x01
_REJECTED_SESS_INIT_HEADER = 0x07
_XFER_REFUSE_REASON = 0x02
_XFER_REFUSE_TRANSFER_ID = 0xDEADBEEF
_SESS_INIT_KEEPALIVE = 10
_SESS_INIT_SEGMENT_MRU = 1024
_SESS_INIT_TRANSFER_MRU = 65536
_SESS_INIT_ALT_KEEPALIVE = 30
_SESS_INIT_ALT_SEGMENT_MRU = 2048
_SESS_INIT_ALT_TRANSFER_MRU = 131072
_UNASSIGNED_ITEM_TYPE = 0x00EE
_EXPECTED_STREAM_MESSAGES = 2
_OVERRIDE_DATA_LENGTH = 999
_OVERRIDE_EXT_ITEMS_LENGTH = 123
_NON_ITEM_OPERAND = 5
_WIRE_RESERVED_FLAGS = 0x04


def _v4_contact_header_bytes(flags: int = 0x00) -> bytes:
    return b"dtn!\x04" + bytes([flags])


def _v4_stream_bytes(*messages: bytes) -> bytes:
    return _v4_contact_header_bytes() + b"".join(messages)


def _v4_messages(packets: Sequence[object]) -> list[object]:
    return [p for p in packets if not isinstance(p, TCPCLv4ContactHeader)]


# ---------------------------------------------------------------------------
# Golden wire vectors - contact header and system messages
# ---------------------------------------------------------------------------


def test_v4_contact_header_wire() -> None:
    """RFC 9174 Figure 16: dtn! + 0x04 + flags (CAN_TLS=0x01)."""
    expected = b"dtn!\x04\x01"
    header = TCPCLv4ContactHeader()
    header.flags = 0x01
    assert bytes(header) == expected

    parsed = TCPCLv4ContactHeader()
    parsed.unpack(expected)
    assert parsed.flags == 0x01
    assert parsed.can_tls


def test_v4_contact_header_reserved_bits_ignored_on_receipt() -> None:
    """Reserved flag bits are ignored on receipt but cleared on serialize."""
    header = TCPCLv4ContactHeader()
    header.unpack(b"dtn!\x04\xf3")  # CAN_TLS + reserved bits set
    assert header.can_tls
    assert bytes(header) == b"dtn!\x04\x01"  # reserved bits cleared on wire


def test_v4_contact_header_rejects_bad_magic() -> None:
    """A contact header with the wrong magic raises ValueError."""
    header = TCPCLv4ContactHeader()
    with pytest.raises(ValueError, match="magic"):
        header.unpack(b"dtn%\x04\x00")


def test_v4_contact_header_rejects_wrong_version() -> None:
    """A contact header with the wrong version octet raises ValueError."""
    header = TCPCLv4ContactHeader()
    with pytest.raises(ValueError, match="unsupported version 0x03, expected 0x04"):
        header.unpack(b"dtn!\x03\x00")


def test_v4_contact_header_rejects_trailing_bytes() -> None:
    """Trailing bytes after a contact header raise ValueError."""
    header = TCPCLv4ContactHeader()
    with pytest.raises(ValueError, match="1 trailing bytes after contact header"):
        header.unpack(b"dtn!\x04\x00\x00")


def test_v4_keepalive_wire() -> None:
    """RFC 9174 Section 5.1.1: KEEPALIVE is a bare type octet, no body."""
    assert bytes(TCPCLv4Keepalive()) == b""


def test_v4_keepalive_rejects_body() -> None:
    """A KEEPALIVE with a body raises ValueError."""
    msg = TCPCLv4Keepalive()
    with pytest.raises(
        ValueError, match="KEEPALIVE carries no body, got 1 trailing bytes"
    ):
        msg.unpack(b"\x00")


def test_v4_sess_term_wire() -> None:
    """RFC 9174 Figure 27: Message Flags (U8) | Reason Code (U8)."""
    expected = bytes([0x01, 0x04])  # REPLY + Contact Failure
    msg = TCPCLv4SessTerm()
    msg.flags = 0x01
    msg.reason = 0x04
    assert bytes(msg) == expected

    parsed = TCPCLv4SessTerm()
    parsed.unpack(expected)
    assert parsed.reply
    assert parsed.reason == _SESS_TERM_REASON


def test_v4_sess_term_rejects_wrong_length() -> None:
    """A SESS_TERM body that is not exactly 2 bytes raises ValueError."""
    msg = TCPCLv4SessTerm()
    with pytest.raises(ValueError, match="buffer too short for SESS_TERM"):
        msg.unpack(b"\x00")
    with pytest.raises(ValueError, match="1 trailing bytes after SESS_TERM"):
        msg.unpack(b"\x00\x00\x00")


def test_v4_msg_reject_wire() -> None:
    """RFC 9174 Figure 21: Reason Code (U8) | Rejected Message Header (U8)."""
    expected = bytes([0x01, 0x07])  # Message Type Unknown, rejected SESS_INIT (0x07)
    msg = TCPCLv4MsgReject()
    msg.reason = 0x01
    msg.rejected_message_header = 0x07
    assert bytes(msg) == expected

    parsed = TCPCLv4MsgReject()
    parsed.unpack(expected)
    assert parsed.reason == _MSG_REJECT_REASON
    assert parsed.rejected_message_header == _REJECTED_SESS_INIT_HEADER


def test_v4_msg_reject_rejects_wrong_length() -> None:
    """A MSG_REJECT body that is not exactly 2 bytes raises ValueError."""
    msg = TCPCLv4MsgReject()
    with pytest.raises(ValueError, match="buffer too short for MSG_REJECT"):
        msg.unpack(b"\x01")
    with pytest.raises(ValueError, match="1 trailing bytes after MSG_REJECT"):
        msg.unpack(b"\x01\x07\x00")


def test_v4_xfer_refuse_wire() -> None:
    """RFC 9174 Figure 24: Reason Code (U8) | Transfer ID (U64)."""
    expected = b"\x02" + struct.pack(">Q", 0xDEADBEEF)  # No Resources
    msg = TCPCLv4XferRefuse()
    msg.reason = 0x02
    msg.transfer_id = 0xDEADBEEF
    assert bytes(msg) == expected

    parsed = TCPCLv4XferRefuse()
    parsed.unpack(expected)
    assert parsed.reason == _XFER_REFUSE_REASON
    assert parsed.transfer_id == _XFER_REFUSE_TRANSFER_ID


def test_v4_xfer_refuse_rejects_wrong_length() -> None:
    """An XFER_REFUSE body that is not exactly 9 bytes raises ValueError."""
    msg = TCPCLv4XferRefuse()
    with pytest.raises(ValueError, match="buffer too short for XFER_REFUSE"):
        msg.unpack(b"\x02" + b"\x00" * 7)  # short transfer_id
    with pytest.raises(ValueError, match="1 trailing bytes after XFER_REFUSE"):
        msg.unpack(b"\x02" + struct.pack(">Q", 1) + b"\x00")  # trailing


# ---------------------------------------------------------------------------
# Golden wire vectors - XFER_SEGMENT / XFER_ACK
# ---------------------------------------------------------------------------


def test_v4_xfer_segment_wire() -> None:
    """RFC 9174 Figure 22: Flags|TransferID|[ExtItemsLen|Items if START]|DataLen|Data"""
    # Non-START segment: no Transfer Extension Items fields on the wire.
    seg = TCPCLv4XferSegment()
    seg.s_flag = False
    seg.e_flag = True  # END
    seg.transfer_id = 0x1234
    seg.payload = b"\xaa\xbb"
    body = bytes(seg)
    assert body == (
        b"\x01" + struct.pack(">Q", 0x1234) + struct.pack(">Q", 2) + b"\xaa\xbb"
    )

    # START segment carries Transfer Extension Items Length (zero items here).
    seg2 = TCPCLv4XferSegment()
    seg2.s_flag = True
    seg2.e_flag = False
    seg2.transfer_id = 0x99
    seg2.transfer_extension_items = b""
    seg2.payload = b"hi"
    body2 = bytes(seg2)
    assert body2 == (
        b"\x02"
        + struct.pack(">Q", 0x99)
        + struct.pack(">I", 0)  # Transfer Extension Items Length = 0
        + struct.pack(">Q", 2)
        + b"hi"
    )


def test_v4_xfer_ack_wire() -> None:
    """RFC 9174 Figure 23: Flags|TransferID|Acknowledged length."""
    ack = TCPCLv4XferAck()
    ack.s_flag = True
    ack.e_flag = False
    ack.transfer_id = 0x0102030405060708
    ack.acknowledged_length = 42
    assert bytes(ack) == (
        b"\x02" + struct.pack(">Q", 0x0102030405060708) + struct.pack(">Q", 42)
    )


# ---------------------------------------------------------------------------
# Golden wire vectors - extension items
# ---------------------------------------------------------------------------


def test_v4_ext_items_wire() -> None:
    """RFC 9174 Figures 20/25: Flags(U8)|ItemType(U16)|ItemLength(U16)|Value."""
    item = TCPCLv4SessionExtensionItem()
    item.flags = 0x01  # CRITICAL
    item.item_type = 0x0001  # Transfer Length Extension code point (Table 13)
    item.item_value = struct.pack(">Q", 1024)
    expected = (
        b"\x01"
        + struct.pack(">H", 0x0001)
        + struct.pack(">H", 8)
        + struct.pack(">Q", 1024)
    )
    assert bytes(item) == expected

    parsed = TCPCLv4SessionExtensionItem()
    parsed.unpack(expected)
    assert parsed.critical
    assert parsed.item_type == 0x0001
    assert parsed.item_value == struct.pack(">Q", 1024)


def test_v4_transfer_ext_item_wire_roundtrip() -> None:
    """A transfer extension item round-trips byte-exact."""
    item = TCPCLv4TransferExtensionItem()
    item.flags = 0x01
    item.item_type = 0x00F1  # private/experimental
    item.item_value = b"\xde\xad\xbe\xef"
    raw = bytes(item)
    parsed = TCPCLv4TransferExtensionItem()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(item=st_tcpclv4_transfer_ext_item())
@settings(max_examples=50)
def test_v4_transfer_ext_item_roundtrip(item: TCPCLv4TransferExtensionItem) -> None:
    """Any transfer extension item serializes and parses back byte-exact."""
    raw = bytes(item)
    parsed = TCPCLv4TransferExtensionItem()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(item=st_tcpclv4_transfer_ext_item(), cut=st.integers(min_value=1, max_value=4))
@settings(max_examples=50)
def test_v4_transfer_ext_item_rejects_truncation(
    item: TCPCLv4TransferExtensionItem, cut: int
) -> None:
    """Dropping trailing bytes from a transfer extension item raises ValueError."""
    raw = bytes(item)
    if cut >= len(raw):
        cut = len(raw) - 1
    with pytest.raises(ValueError, match=r"too short|truncated"):
        TCPCLv4TransferExtensionItem().unpack(raw[:-cut])


@given(item=st_tcpclv4_transfer_ext_item(), extra=st.binary(min_size=1, max_size=8))
@settings(max_examples=50)
def test_v4_transfer_ext_item_rejects_trailing(
    item: TCPCLv4TransferExtensionItem, extra: bytes
) -> None:
    """Bytes appended after a transfer extension item raise ValueError."""
    raw = bytes(item) + extra
    with pytest.raises(ValueError, match="trailing bytes after extension item"):
        TCPCLv4TransferExtensionItem().unpack(raw)


def test_v4_ext_item_rejects_truncated_value() -> None:
    """An extension item value shorter than declared raises ValueError."""
    item = TCPCLv4SessionExtensionItem()
    with pytest.raises(ValueError, match="truncated item value, declared 8 bytes"):
        item.unpack(b"\x01\x00\x01\x00\x08\x00")  # declares 8, only 1 present


def test_v4_ext_item_rejects_trailing_bytes() -> None:
    """Trailing bytes after a declared extension item raise ValueError."""
    item = TCPCLv4SessionExtensionItem()
    with pytest.raises(ValueError, match="1 trailing bytes after extension item"):
        item.unpack(b"\x01\x00\x01\x00\x00\x00")  # declared 0 value, 1 trailing


# ---------------------------------------------------------------------------
# Golden wire vectors - SESS_INIT (Figure 19)
# ---------------------------------------------------------------------------


def test_v4_sess_init_fields() -> None:
    """RFC 9174 Figure 19 field layout round-trips byte-exact."""
    msg = TCPCLv4SessInit()
    msg.keepalive_interval = 10
    msg.segment_mru = 1024
    msg.transfer_mru = 65536
    msg.node_id = b"ipn:2.1"
    msg.session_extension_items = []

    body = bytes(msg)
    assert body == (
        struct.pack(">H", 10)
        + struct.pack(">Q", 1024)
        + struct.pack(">Q", 65536)
        + struct.pack(">H", len(b"ipn:2.1"))
        + b"ipn:2.1"
        + struct.pack(">I", 0)
    )

    parsed = TCPCLv4SessInit()
    parsed.unpack(body)
    assert parsed.keepalive_interval == _SESS_INIT_KEEPALIVE
    assert parsed.segment_mru == _SESS_INIT_SEGMENT_MRU
    assert parsed.transfer_mru == _SESS_INIT_TRANSFER_MRU
    assert parsed.node_id == b"ipn:2.1"
    assert parsed.node_id_str == "ipn:2.1"
    assert parsed.session_extension_items == []


def test_v4_sess_init_from_wire_bytes() -> None:
    """Unpack a hand-built wire buffer (not a round-trip)."""
    node_id = b"dtn:none"
    ext_val = b"\x00\x00\x01\x00\x00"  # flags=0, type=0x0001, len=0 (no value)
    body = (
        struct.pack(">H", 30)  # keepalive
        + struct.pack(">Q", 2048)  # segment MRU
        + struct.pack(">Q", 131072)  # transfer MRU
        + struct.pack(">H", len(node_id))
        + node_id
        + struct.pack(">I", len(ext_val))
        + ext_val
    )
    parsed = TCPCLv4SessInit()
    parsed.unpack(body)
    assert parsed.keepalive_interval == _SESS_INIT_ALT_KEEPALIVE
    assert parsed.segment_mru == _SESS_INIT_ALT_SEGMENT_MRU
    assert parsed.transfer_mru == _SESS_INIT_ALT_TRANSFER_MRU
    assert parsed.node_id == node_id
    assert len(parsed.session_extension_items) == 1
    assert parsed.session_extension_items[0].item_type == 0x0001


def test_v4_sess_init_unknown_ext_item_roundtrip() -> None:
    """Unknown extension items round-trip byte-exact (passthrough TLV)."""
    item = TCPCLv4SessionExtensionItem()
    item.flags = 0x01  # CRITICAL set on an unknown type — must survive
    item.item_type = 0x00EE  # unassigned/private
    item.item_value = b"\xca\xfe\xba\xbe"
    msg = TCPCLv4SessInit()
    msg.keepalive_interval = 15
    msg.segment_mru = 4096
    msg.transfer_mru = 8192
    msg.node_id = b"ipn:5.5"
    msg.session_extension_items = [item]

    raw = bytes(msg)
    parsed = TCPCLv4SessInit()
    parsed.unpack(raw)
    assert len(parsed.session_extension_items) == 1
    out = parsed.session_extension_items[0]
    assert out.flags == 0x01
    assert out.item_type == _UNASSIGNED_ITEM_TYPE
    assert out.item_value == b"\xca\xfe\xba\xbe"
    assert bytes(parsed) == raw


def test_v4_sess_init_length_mismatch_raises() -> None:
    """Session Extension Items Length disagreeing with the buffer raises ValueError."""
    node_id = b"ipn:2.1"
    body = (
        struct.pack(">H", 10)
        + struct.pack(">Q", 1024)
        + struct.pack(">Q", 65536)
        + struct.pack(">H", len(node_id))
        + node_id
        + struct.pack(">I", 99)  # declares 99 ext item bytes
        + b"\x00"  # only 1 present
    )
    with pytest.raises(ValueError, match=r"(?i)Session Extension Items"):
        TCPCLv4SessInit().unpack(body)


@given(present=st.binary(max_size=32), extra=st.integers(min_value=1, max_value=2**16))
@settings(max_examples=100)
def test_v4_sess_init_length_mismatch_property(present: bytes, extra: int) -> None:
    """Declared ext-items length beyond the buffer raises ValueError."""
    node_id = b"ipn:2.1"
    body = (
        struct.pack(">H", 10)
        + struct.pack(">Q", 1024)
        + struct.pack(">Q", 65536)
        + struct.pack(">H", len(node_id))
        + node_id
        + struct.pack(">I", len(present) + extra)
        + present
    )
    with pytest.raises(ValueError, match=r"(?i)Session Extension Items"):
        TCPCLv4SessInit().unpack(body)


# ---------------------------------------------------------------------------
# Property-based round-trips
# ---------------------------------------------------------------------------


@given(st_tcpclv4_contact_header())
@settings(max_examples=50)
def test_v4_contact_header_roundtrip(msg: TCPCLv4ContactHeader) -> None:
    """Property round-trip: contact header bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4ContactHeader()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(st_tcpclv4_sess_init())
@settings(max_examples=50)
def test_v4_sess_init_roundtrip(msg: TCPCLv4SessInit) -> None:
    """Property round-trip: SESS_INIT bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4SessInit()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(st_tcpclv4_sess_term())
@settings(max_examples=50)
def test_v4_sess_term_roundtrip(msg: TCPCLv4SessTerm) -> None:
    """Property round-trip: SESS_TERM bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4SessTerm()
    parsed.unpack(raw)
    # Reserved flag bits are cleared on serialize; compare against the wire form.
    assert raw == bytes([msg.flags & 0x01, msg.reason])


@given(st_tcpclv4_keepalive())
@settings(max_examples=10)
def test_v4_keepalive_roundtrip(msg: TCPCLv4Keepalive) -> None:
    """Property round-trip: KEEPALIVE is the empty body."""
    raw = bytes(msg)
    parsed = TCPCLv4Keepalive()
    parsed.unpack(raw)
    assert bytes(parsed) == raw == b""


@given(st_tcpclv4_msg_reject())
@settings(max_examples=50)
def test_v4_msg_reject_roundtrip(msg: TCPCLv4MsgReject) -> None:
    """Property round-trip: MSG_REJECT bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4MsgReject()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(st_tcpclv4_xfer_refuse())
@settings(max_examples=50)
def test_v4_xfer_refuse_roundtrip(msg: TCPCLv4XferRefuse) -> None:
    """Property round-trip: XFER_REFUSE bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4XferRefuse()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(st_tcpclv4_xfer_ack())
@settings(max_examples=50)
def test_v4_xfer_ack_roundtrip(msg: TCPCLv4XferAck) -> None:
    """Property round-trip: XFER_ACK bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4XferAck()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(st_tcpclv4_xfer_segment())
@settings(max_examples=50)
def test_v4_xfer_segment_roundtrip(msg: TCPCLv4XferSegment) -> None:
    """Property round-trip: XFER_SEGMENT bytes survive unpack/repack."""
    raw = bytes(msg)
    parsed = TCPCLv4XferSegment()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


@given(st_tcpclv4_ext_item())
@settings(max_examples=50)
def test_v4_ext_item_roundtrip(item: TCPCLv4SessionExtensionItem) -> None:
    """Property round-trip: session extension item bytes survive unpack/repack."""
    raw = bytes(item)
    parsed = TCPCLv4SessionExtensionItem()
    parsed.unpack(raw)
    assert bytes(parsed) == raw


# ---------------------------------------------------------------------------
# Stream parser tests
# ---------------------------------------------------------------------------


def _canned_v4_session() -> bytes:
    """Build a canned v4 session stream.

    Returns:
        The concatenated bytes of a contact header, SESS_INIT, two XFER_SEGMENT
        messages (START then END), XFER_ACK, KEEPALIVE and SESS_TERM.

    """
    sess_init = TCPCLv4SessInit()
    sess_init.keepalive_interval = 20
    sess_init.segment_mru = 1024
    sess_init.transfer_mru = 4096
    sess_init.node_id = b"ipn:1.1"
    sess_init_bytes = b"\x07" + bytes(sess_init)

    seg_start = TCPCLv4XferSegment()
    seg_start.s_flag = True
    seg_start.e_flag = False
    seg_start.transfer_id = 7
    seg_start.transfer_extension_items = b""
    seg_start.payload = b"hello "
    seg_start_bytes = b"\x01" + bytes(seg_start)

    seg_end = TCPCLv4XferSegment()
    seg_end.s_flag = False
    seg_end.e_flag = True
    seg_end.transfer_id = 7
    seg_end.payload = b"world"
    seg_end_bytes = b"\x01" + bytes(seg_end)

    ack = TCPCLv4XferAck()
    ack.s_flag = True
    ack.e_flag = True
    ack.transfer_id = 7
    ack.acknowledged_length = 11
    ack_bytes = b"\x02" + bytes(ack)

    keepalive_bytes = b"\x04"

    sess_term = TCPCLv4SessTerm()
    sess_term.flags = 0x01  # REPLY
    sess_term.reason = 0x00  # Unknown
    sess_term_bytes = b"\x05" + bytes(sess_term)

    return (
        _v4_contact_header_bytes()
        + sess_init_bytes
        + seg_start_bytes
        + seg_end_bytes
        + ack_bytes
        + keepalive_bytes
        + sess_term_bytes
    )


def test_v4_stream_contact_header_first() -> None:
    """The contact header is the first element emitted on a v4 stream."""
    raw = _canned_v4_session()
    parser = TCPCLStreamParser()
    out = parser.feed(raw)
    assert isinstance(out[0], TCPCLv4ContactHeader)
    assert out[0].flags == 0x00


@given(data=st.data())
@settings(max_examples=100)
def test_v4_stream_chunk_split(data: st.DataObject) -> None:
    """Splitting a v4 session into two chunks at any point yields the same messages."""
    raw = _canned_v4_session()
    reference = _v4_messages(TCPCLStreamParser().feed(raw))
    reference_types = [type(m) for m in reference]

    split = data.draw(st.integers(min_value=1, max_value=len(raw) - 1))
    parser = TCPCLStreamParser()
    out = parser.feed(raw[:split]) + parser.feed(raw[split:])
    msgs = _v4_messages(out)
    assert [type(m) for m in msgs] == reference_types, f"split at {split}"


def test_v4_stream_bpv7_reassembly() -> None:
    """A valid BPv7 bundle split across two XFER_SEGMENTs reassembles on the parser."""
    bundle = BPv7()
    bundle.primary_block.route.source_eid = "ipn:2.1"
    bundle.primary_block.route.dest_eid = "ipn:3.1"
    bundle.add_payload_block(b"reassembled payload")
    bundle_bytes = bytes(bundle)
    split = len(bundle_bytes) // 2

    seg_start = TCPCLv4XferSegment()
    seg_start.s_flag = True
    seg_start.e_flag = False
    seg_start.transfer_id = 3
    seg_start.transfer_extension_items = b""
    seg_start.payload = bundle_bytes[:split]

    seg_end = TCPCLv4XferSegment()
    seg_end.s_flag = False
    seg_end.e_flag = True
    seg_end.transfer_id = 3
    seg_end.payload = bundle_bytes[split:]

    raw = _v4_stream_bytes(b"\x01" + bytes(seg_start), b"\x01" + bytes(seg_end))
    out = _v4_messages(TCPCLStreamParser().feed(raw))
    assert len(out) == _EXPECTED_STREAM_MESSAGES
    final = out[-1]
    assert isinstance(final, TCPCLv4XferSegment)
    assert final.bpv7 is not None
    assert bytes(final.bpv7) == bundle_bytes


def test_v4_sess_term_clears_transfer() -> None:
    """SESS_TERM discards a partial transfer; a later END does not reuse it."""
    bundle = BPv7()
    bundle.primary_block.route.source_eid = "ipn:2.1"
    bundle.primary_block.route.dest_eid = "ipn:3.1"
    bundle.add_payload_block(b"after terminate")
    bundle_bytes = bytes(bundle)

    seg_start = TCPCLv4XferSegment()
    seg_start.s_flag = True
    seg_start.e_flag = False
    seg_start.transfer_id = 9
    seg_start.transfer_extension_items = b""
    seg_start.payload = b"partial"

    sess_term = TCPCLv4SessTerm()
    sess_term.flags = 0x00
    sess_term.reason = 0x05  # Resource Exhaustion

    seg_end = TCPCLv4XferSegment()
    seg_end.s_flag = False
    seg_end.e_flag = True
    seg_end.transfer_id = 9
    seg_end.payload = bundle_bytes

    raw = _v4_stream_bytes(
        b"\x01" + bytes(seg_start),
        b"\x05" + bytes(sess_term),
        b"\x01" + bytes(seg_end),
    )
    out = _v4_messages(TCPCLStreamParser().feed(raw))
    final = out[-1]
    # With the stale "partial" prefix kept, the joined bytes would not parse
    # as a bundle; a cleared buffer lets the END segment parse on its own.
    assert isinstance(final, TCPCLv4XferSegment)
    assert final.bpv7 is not None
    assert bytes(final.bpv7) == bundle_bytes


def test_v4_unknown_message_type_raises() -> None:
    """Unknown v4 message type on the stream raises ValueError naming the offset."""
    raw = _v4_stream_bytes(b"\x77")  # 0x77 is not a defined v4 type
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="unknown message type"):
        parser.feed(raw)


def test_v4_legacy_framing_rejected() -> None:
    """Old dtn!+0x04+4-byte-length framing is rejected as an unknown element."""
    # dtn! + 0x04 + a 4-byte length (legacy framing) followed by a type byte.
    raw = b"dtn!\x04\x00" + b"\x00\x00\x00\x03" + b"\x07"  # bogus element
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="unknown message type"):
        parser.feed(raw)


def test_v4_vv_data_length_override() -> None:
    """data_length_override yields a malformed XFER_SEGMENT."""
    seg = TCPCLv4XferSegment()
    seg.s_flag = False
    seg.e_flag = True
    seg.transfer_id = 1
    seg.payload = b"\x01\x02\x03"
    seg.data_length_override = _OVERRIDE_DATA_LENGTH  # declare far more than present
    raw = bytes(seg)
    # The declared length on the wire is 999, but the buffer only holds 3 data bytes.
    assert struct.unpack(">Q", raw[9:17])[0] == _OVERRIDE_DATA_LENGTH


def test_v4_vv_ext_items_length_override() -> None:
    """ext_items_length_override emits a bogus Transfer Extension Items Length."""
    seg = TCPCLv4XferSegment()
    seg.s_flag = True
    seg.e_flag = False
    seg.transfer_id = 2
    seg.transfer_extension_items = b""
    seg.ext_items_length_override = _OVERRIDE_EXT_ITEMS_LENGTH
    seg.payload = b"x"
    raw = bytes(seg)
    # flags(1) + transfer_id(8) = 9, then ext items length (4 bytes)
    assert struct.unpack(">I", raw[9:13])[0] == _OVERRIDE_EXT_ITEMS_LENGTH


# ---------------------------------------------------------------------------
# TCPCLv4 single-buffer envelope packet
# ---------------------------------------------------------------------------


def test_v4_envelope_wraps_single_message() -> None:
    """TCPCLv4 wraps exactly one complete v4 element."""
    env = TCPCLv4()
    env.unpack(_v4_contact_header_bytes())
    assert env.version == TCPCLVersion.V4
    assert env.message_type is None
    assert isinstance(env.message, TCPCLv4ContactHeader)
    assert bytes(env) == _v4_contact_header_bytes()


def test_v4_envelope_rejects_trailing_bytes() -> None:
    """Trailing bytes after a complete element raise ValueError."""
    env = TCPCLv4()
    with pytest.raises(ValueError, match=r"(?i)trailing|exactly|one element"):
        env.unpack(_v4_contact_header_bytes() + b"\x04")


def test_v4_envelope_rejects_v3_buffer() -> None:
    """A v3 contact header buffer raises ValueError."""
    env = TCPCLv4()
    # v3 contact header: dtn! + 0x03 ...
    with pytest.raises(ValueError, match=r"(?i)v3|version|stream parser"):
        env.unpack(b"dtn!\x03\x01" + b"\x00" * 10)


# ---------------------------------------------------------------------------
# Error-path coverage for v4 codec and stream parser
# ---------------------------------------------------------------------------


def _sess_init_bytes(
    ext: bytes = b"",
    node: bytes = b"n",
    ext_len: int | None = None,
) -> bytes:
    declared = len(ext) if ext_len is None else ext_len
    return (
        struct.pack(">HQQH", 1, 2, 3, len(node))
        + node
        + struct.pack(">I", declared)
        + ext
    )


def test_v4_contact_header_rejects_short_buffer() -> None:
    """A truncated contact header raises ValueError."""
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4ContactHeader().unpack(b"dtn!")


def test_v4_contact_header_rejects_out_of_range_flags() -> None:
    """Serializing a contact header with out-of-range flags raises."""
    header = TCPCLv4ContactHeader()
    header.flags = 256
    with pytest.raises(ValueError, match="out of range"):
        bytes(header)


def test_v4_envelope_rejects_empty_buffer() -> None:
    """An empty buffer is not a complete v4 element."""
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4().unpack(b"")


def test_v4_envelope_rejects_trailing_after_message() -> None:
    """A complete message followed by extra bytes raises ValueError."""
    with pytest.raises(ValueError, match="Trailing"):
        TCPCLv4().unpack(b"\x04\x04")


def test_v4_envelope_bytes_rejects_v3_message() -> None:
    """Serializing an envelope that wraps a v3 message raises AttributeError."""
    env = TCPCLv4()
    env.message = TCPCLv3Keepalive()
    with pytest.raises(AttributeError, match="TCPCLv3"):
        bytes(env)


def test_v4_ext_item_length_property() -> None:
    """item_length reports the length of the item value."""
    item = TCPCLv4SessionExtensionItem()
    item.item_value = b"ab"
    assert item.item_length == len(item.item_value)


def test_v4_ext_item_rejects_short_header() -> None:
    """Fewer than five header bytes raise ValueError."""
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4SessionExtensionItem().unpack(b"\x00\x00")


def test_v4_ext_item_serialize_range_checks() -> None:
    """Out-of-range flags, type, or oversized value raise on serialize."""
    item = TCPCLv4SessionExtensionItem()
    item.flags = 256
    with pytest.raises(ValueError, match="flags"):
        bytes(item)
    item.flags = 0
    item.item_type = 65536
    with pytest.raises(ValueError, match="item_type"):
        bytes(item)
    item.item_type = 1
    item.item_value = b"x" * 65536
    with pytest.raises(ValueError, match="65535"):
        bytes(item)


def test_v4_ext_item_equality_and_hash() -> None:
    """Equality with a non-item is NotImplemented; hash covers wire fields."""
    item = TCPCLv4SessionExtensionItem()
    item.flags = 1
    item.item_type = 2
    item.item_value = b"v"
    assert (item == _NON_ITEM_OPERAND) is False
    same = TCPCLv4SessionExtensionItem()
    same.flags, same.item_type, same.item_value = 1, 2, b"v"
    other = TCPCLv4SessionExtensionItem()
    other.flags, other.item_type, other.item_value = 1, 2, b"w"
    assert item == same
    assert item != other
    assert hash(item) == hash((1, 2, b"v"))


@given(msg=st_tcpclv4_sess_init(), cut=st.integers(min_value=1, max_value=8))
@settings(max_examples=100)
def test_v4_sess_init_rejects_truncated_body(msg: TCPCLv4SessInit, cut: int) -> None:
    """Any SESS_INIT body missing its trailing bytes raises ValueError."""
    raw = bytes(msg)
    cut = min(cut, len(raw))
    with pytest.raises(ValueError, match=r"buffer too short|truncated"):
        TCPCLv4SessInit().unpack(raw[:-cut] if cut < len(raw) else b"")


@given(msg=st_tcpclv4_sess_init(), extra=st.binary(min_size=1, max_size=8))
@settings(max_examples=100)
def test_v4_sess_init_rejects_trailing_body(msg: TCPCLv4SessInit, extra: bytes) -> None:
    """Bytes appended after a SESS_INIT body raise ValueError."""
    with pytest.raises(ValueError, match=r"trailing bytes after Session"):
        TCPCLv4SessInit().unpack(bytes(msg) + extra)


def test_v4_sess_init_rejects_truncated_node_id() -> None:
    """Declared Node ID length beyond the buffer raises ValueError."""
    buf = struct.pack(">HQQH", 1, 2, 3, 10) + b"ab"
    with pytest.raises(ValueError, match="truncated Node ID"):
        TCPCLv4SessInit().unpack(buf)


def test_v4_sess_init_rejects_missing_ext_items_length() -> None:
    """A SESS_INIT ending before the Ext Items length field raises ValueError."""
    buf = struct.pack(">HQQH", 1, 2, 3, 1) + b"n"
    with pytest.raises(ValueError, match="Session Extension Items"):
        TCPCLv4SessInit().unpack(buf)


def test_v4_sess_init_rejects_short_buffer() -> None:
    """A SESS_INIT shorter than its fixed fields raises ValueError."""
    with pytest.raises(ValueError, match="fixed fields"):
        TCPCLv4SessInit().unpack(b"\x00\x01")


def test_v4_sess_init_rejects_truncated_ext_items() -> None:
    """Declared Ext Items length beyond the buffer raises ValueError."""
    buf = _sess_init_bytes(ext=b"", ext_len=20)
    with pytest.raises(ValueError, match="truncated"):
        TCPCLv4SessInit().unpack(buf)


def test_v4_sess_init_rejects_trailing_after_ext_items() -> None:
    """Bytes beyond the declared Ext Items length raise ValueError."""
    buf = _sess_init_bytes(ext=b"", ext_len=0) + b"\x00"
    with pytest.raises(ValueError, match="trailing"):
        TCPCLv4SessInit().unpack(buf)


def test_v4_sess_init_rejects_truncated_ext_item_header() -> None:
    """Ext Items content shorter than an item header raises ValueError."""
    buf = _sess_init_bytes(ext=b"\x00\x00\x00", ext_len=3)
    with pytest.raises(ValueError, match="truncated"):
        TCPCLv4SessInit().unpack(buf)


@given(value_len=st.integers(min_value=1, max_value=0xFFFF))
@settings(max_examples=50)
def test_v4_sess_init_rejects_ext_item_overflow(value_len: int) -> None:
    """An ext item whose declared value length overruns the list raises."""
    ext = b"\x00" + struct.pack(">HH", 1, value_len)
    buf = _sess_init_bytes(ext=ext)
    with pytest.raises(ValueError, match="declares"):
        TCPCLv4SessInit().unpack(buf)


@given(keepalive=st.integers(min_value=65536, max_value=2**40))
@settings(max_examples=50)
def test_v4_sess_init_rejects_keepalive_out_of_range(keepalive: int) -> None:
    """A keepalive interval beyond uint16 raises on serialize."""
    base = TCPCLv4SessInit()
    base.keepalive_interval = keepalive
    with pytest.raises(ValueError, match="keepalive_interval"):
        bytes(base)


@given(segment_mru=st.integers(min_value=2**64, max_value=2**70))
@settings(max_examples=50)
def test_v4_sess_init_rejects_segment_mru_out_of_range(segment_mru: int) -> None:
    """A segment MRU beyond uint64 raises on serialize."""
    base = TCPCLv4SessInit()
    base.segment_mru = segment_mru
    with pytest.raises(ValueError, match="segment_mru"):
        bytes(base)


@given(transfer_mru=st.integers(min_value=-(2**40), max_value=-1))
@settings(max_examples=50)
def test_v4_sess_init_rejects_transfer_mru_out_of_range(transfer_mru: int) -> None:
    """A negative transfer MRU raises on serialize."""
    base = TCPCLv4SessInit()
    base.transfer_mru = transfer_mru
    with pytest.raises(ValueError, match="transfer_mru"):
        bytes(base)


@given(node_id_len=st.integers(min_value=65536, max_value=65600))
@settings(max_examples=20)
def test_v4_sess_init_rejects_oversized_node_id(node_id_len: int) -> None:
    """A node ID longer than the 16-bit length field raises on serialize."""
    base = TCPCLv4SessInit()
    base.node_id = b"x" * node_id_len
    with pytest.raises(ValueError, match="Node ID"):
        bytes(base)


@given(value=st.binary(min_size=1, max_size=64))
@settings(max_examples=50)
def test_v4_sess_init_rejects_oversized_ext_items(value: bytes) -> None:
    """Ext Items exceeding the 32-bit length field raise on serialize."""
    item = TCPCLv4SessionExtensionItem()
    item.flags = 0
    item.item_type = 1
    item.item_value = value
    msg = TCPCLv4SessInit()
    msg.session_extension_items = [item]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(messages_mod, "MAX_UINT32", 4)
        with pytest.raises(ValueError, match="Session Extension Items field"):
            bytes(msg)


@given(flags=st.integers(min_value=256, max_value=2**16))
@settings(max_examples=50)
def test_v4_sess_term_rejects_flags_out_of_range(flags: int) -> None:
    """SESS_TERM flags beyond one octet raise on serialize."""
    msg = TCPCLv4SessTerm()
    msg.flags = flags
    with pytest.raises(ValueError, match="flags"):
        bytes(msg)


@given(reason=st.integers(min_value=256, max_value=2**16))
@settings(max_examples=50)
def test_v4_sess_term_rejects_reason_out_of_range(reason: int) -> None:
    """SESS_TERM reason beyond one octet raises on serialize."""
    msg = TCPCLv4SessTerm()
    msg.reason = reason
    with pytest.raises(ValueError, match="reason"):
        bytes(msg)


@given(reason=st.integers(min_value=256, max_value=2**16))
@settings(max_examples=50)
def test_v4_msg_reject_rejects_reason_out_of_range(reason: int) -> None:
    """MSG_REJECT reason beyond one octet raises on serialize."""
    msg = TCPCLv4MsgReject()
    msg.reason = reason
    with pytest.raises(ValueError, match="reason"):
        bytes(msg)


@given(header=st.integers(min_value=256, max_value=2**16))
@settings(max_examples=50)
def test_v4_msg_reject_rejects_header_out_of_range(header: int) -> None:
    """MSG_REJECT rejected message header beyond one octet raises on serialize."""
    msg = TCPCLv4MsgReject()
    msg.rejected_message_header = header
    with pytest.raises(ValueError, match="rejected_message_header"):
        bytes(msg)


@given(reason=st.integers(min_value=256, max_value=2**16))
@settings(max_examples=50)
def test_v4_xfer_refuse_rejects_reason_out_of_range(reason: int) -> None:
    """XFER_REFUSE reason beyond one octet raises on serialize."""
    msg = TCPCLv4XferRefuse()
    msg.reason = reason
    with pytest.raises(ValueError, match="reason"):
        bytes(msg)


@given(transfer_id=st.integers(min_value=2**64, max_value=2**70))
@settings(max_examples=50)
def test_v4_xfer_refuse_rejects_transfer_id_out_of_range(transfer_id: int) -> None:
    """XFER_REFUSE transfer ID beyond uint64 raises on serialize."""
    msg = TCPCLv4XferRefuse()
    msg.transfer_id = transfer_id
    with pytest.raises(ValueError, match="transfer_id"):
        bytes(msg)


def test_v4_xfer_segment_rejects_short_buffers() -> None:
    """Truncated XFER_SEGMENT headers raise ValueError."""
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4XferSegment().unpack(b"\x00")
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4XferSegment().unpack(b"\x02" + struct.pack(">Q", 1) + b"\x00\x00")


@given(
    transfer_id=st.integers(min_value=0, max_value=2**64 - 1),
    declared=st.integers(min_value=1, max_value=2**32 - 1),
)
@settings(max_examples=50)
def test_v4_xfer_segment_rejects_ext_items_overflow(
    transfer_id: int, declared: int
) -> None:
    """A START segment declaring more ext-item bytes than remain raises ValueError."""
    buf = b"\x02" + struct.pack(">Q", transfer_id) + struct.pack(">I", declared)
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4XferSegment().unpack(buf)


@given(transfer_id=st.integers(min_value=0, max_value=2**64 - 1))
@settings(max_examples=50)
def test_v4_xfer_segment_rejects_missing_data_length(transfer_id: int) -> None:
    """A non-START segment without room for the Data length raises."""
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4XferSegment().unpack(b"\x00" + struct.pack(">Q", transfer_id))


def test_v4_stream_waits_on_partial_transfer_extension_items() -> None:
    """A START segment whose ext items are not fully received waits for more."""
    parser = TCPCLStreamParser()
    parser.feed(_v4_contact_header_bytes())
    partial = b"\x01" + b"\x02"  # XFER_SEGMENT, START
    partial += struct.pack(">Q", 1) + struct.pack(">I", 10) + b"\x00" * 3
    assert parser.feed(partial) == []


def test_v4_stream_resumes_partial_transfer_extension_items() -> None:
    """Feeding the missing tail in a second call completes the START segment."""
    parser = TCPCLStreamParser()
    parser.feed(_v4_contact_header_bytes())
    head = b"\x01" + b"\x02"  # XFER_SEGMENT, START
    head += struct.pack(">Q", 1) + struct.pack(">I", 10) + b"\x00" * 3
    assert parser.feed(head) == []
    tail = b"\x00" * 7 + struct.pack(">Q", 0)  # rest of ext items, data length 0
    out = _v4_messages(parser.feed(tail))
    assert len(out) == 1
    assert isinstance(out[0], TCPCLv4XferSegment)
    assert out[0].transfer_extension_items == b"\x00" * 10


def test_v4_stream_reassembly_buffer_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exceeding the transfer buffer cap drops the in-progress transfer."""
    monkeypatch.setattr(tcpcl_mod, "MAX_TRANSFER_BUFFER_SIZE", 10)
    start = b"".join(
        [
            b"\x01\x02",
            struct.pack(">Q", 7),
            struct.pack(">I", 0),
            struct.pack(">Q", 8),
            b"A" * 8,
        ]
    )
    end = b"".join([b"\x01\x01", struct.pack(">Q", 7), struct.pack(">Q", 8), b"B" * 8])
    parser = TCPCLStreamParser()
    parser.feed(_v4_contact_header_bytes() + start)
    out = _v4_messages(parser.feed(end))
    assert len(out) == 1
    assert isinstance(out[0], TCPCLv4XferSegment)
    assert out[0].bpv7 is None
    # The overflow cleared the buffer: a following START/END pair reassembles
    # a bundle. The cap is raised only here, because a bundle larger than the
    # 10-byte test cap would overflow again.
    monkeypatch.setattr(tcpcl_mod, "MAX_TRANSFER_BUFFER_SIZE", 1024)
    bundle = BPv7()
    bundle.primary_block.route.source_eid = "ipn:2.1"
    bundle.primary_block.route.dest_eid = "ipn:3.1"
    bundle.add_payload_block(b"after overflow")
    bundle_bytes = bytes(bundle)
    follow = (
        b"\x01\x02"
        + struct.pack(">Q", 1)
        + struct.pack(">I", 0)
        + struct.pack(">Q", len(bundle_bytes))
        + bundle_bytes
        + b"\x01\x01"
        + struct.pack(">Q", 1)
        + struct.pack(">Q", 0)
    )
    out2 = _v4_messages(parser.feed(follow))
    assert isinstance(out2[-1], TCPCLv4XferSegment)
    assert out2[-1].bpv7 is not None
    assert bytes(out2[-1].bpv7) == bundle_bytes


@pytest.mark.parametrize(
    ("msg_cls", "spec_byte"),
    [
        # RFC 9174 Section 8.5, Table 14 (type octet per Section 4.5).
        (TCPCLv4XferSegment, 0x01),
        (TCPCLv4XferAck, 0x02),
        (TCPCLv4XferRefuse, 0x03),
        (TCPCLv4Keepalive, 0x04),
        (TCPCLv4SessTerm, 0x05),
        (TCPCLv4MsgReject, 0x06),
        (TCPCLv4SessInit, 0x07),
    ],
)
def test_v4_message_type_spec_bytes(msg_cls: type, spec_byte: int) -> None:
    """Each message type maps to its literal RFC 9174 Table 14 code."""
    element = TCPCLv4()
    element.message = msg_cls()
    assert bytes(element)[0] == spec_byte


@given(reserved=st.integers(min_value=0, max_value=0xFF))
@settings(max_examples=100)
def test_v4_sess_term_reserved_bits_masked(reserved: int) -> None:
    """SESS_TERM serializes reserved flag bits as 0 (RFC 9174 Sec 6.1)."""
    msg = TCPCLv4SessTerm()
    msg.flags = reserved
    msg.reason = 0x01
    wire = bytes(msg)
    assert wire[0] == reserved & 0x01
    assert wire[1] == 0x01


@given(declared=st.integers(min_value=10 + 1, max_value=2**40))
@settings(max_examples=50)
def test_v4_stream_rejects_oversize_segment_length(
    declared: int,
) -> None:
    """An XFER_SEGMENT declaring more than MAX_TRANSFER_BUFFER_SIZE is rejected.

    The check runs before the parser waits for the declared bytes.
    """
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(tcpcl_mod, "MAX_TRANSFER_BUFFER_SIZE", 10)
        header = b"\x01\x01" + struct.pack(">Q", 1) + struct.pack(">Q", declared)
        parser = TCPCLStreamParser()
        parser.feed(_v4_contact_header_bytes())
        with pytest.raises(ValueError, match="exceeds MAX_TRANSFER_BUFFER_SIZE 10"):
            parser.feed(header)
        # A fresh parser under the same cap still accepts a small valid transfer.
        valid = (
            b"\x01\x02"
            + struct.pack(">Q", 1)
            + struct.pack(">I", 0)
            + struct.pack(">Q", 2)
            + b"ok"
            + b"\x01\x01"
            + struct.pack(">Q", 1)
            + struct.pack(">Q", 0)
        )
        fresh = TCPCLStreamParser()
        fresh.feed(_v4_contact_header_bytes())
        out = _v4_messages(fresh.feed(valid))
        assert isinstance(out[-1], TCPCLv4XferSegment)


@given(version=st.integers(min_value=5, max_value=0xFF))
@settings(max_examples=50)
def test_v4_stream_rejects_unsupported_version(version: int) -> None:
    """A stream with a version octet other than 3 or 4 raises ValueError."""
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="unsupported version"):
        parser.feed(b"dtn!" + bytes([version]))


def test_v4_stream_rejects_bad_magic_full_prefix() -> None:
    """A full-length prefix with a wrong magic byte raises ValueError."""
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="bad magic at offset 2"):
        parser.feed(b"dtx!\x04")


def test_v4_stream_rejects_bad_magic_short_prefix() -> None:
    """A short prefix with a wrong magic byte raises ValueError early."""
    parser = TCPCLStreamParser()
    with pytest.raises(ValueError, match="bad magic at offset 1"):
        parser.feed(b"dx")


@given(
    flags=st.integers(min_value=0, max_value=0xFF),
    transfer_id=st.integers(min_value=0, max_value=2**64 - 1),
    acked=st.integers(min_value=0, max_value=2**64 - 1),
)
@settings(max_examples=100)
def test_v4_xfer_ack_echoes_undecodable_flags(
    flags: int, transfer_id: int, acked: int
) -> None:
    """RFC 9174 Sec 5.2.3: an ack carries the segment's flag byte unchanged.

    Bits outside Table 5 (START/END) are echoed, not masked.
    """
    seg_wire = bytes([flags]) + struct.pack(">Q", transfer_id)
    if flags & 0x02:  # START carries Transfer Extension Items Length
        seg_wire += struct.pack(">I", 0)
    seg_wire += struct.pack(">Q", 0)  # data length 0
    seg = TCPCLv4XferSegment()
    seg.unpack(seg_wire)
    assert seg.reserved_flags == flags & 0xFC

    ack_wire = (
        bytes([flags]) + struct.pack(">Q", transfer_id) + struct.pack(">Q", acked)
    )
    ack = TCPCLv4XferAck()
    ack.unpack(ack_wire)
    assert bytes(ack)[0] == flags
    assert bytes(ack) == ack_wire


def test_v4_xfer_ack_wire_preserves_received_flags() -> None:
    """An ack parsed from the wire re-emits its flags byte exactly."""
    wire = b"\x07" + struct.pack(">Q", 3) + struct.pack(">Q", 10)
    ack = TCPCLv4XferAck()
    ack.unpack(wire)
    assert ack.reserved_flags == _WIRE_RESERVED_FLAGS
    assert bytes(ack) == wire


def _build_single_segment_bundle_bytes() -> bytes:
    bundle = BPv7()
    bundle.primary_block.route.source_eid = "ipn:2.1"
    bundle.primary_block.route.dest_eid = "ipn:3.1"
    bundle.add_payload_block(b"single-segment payload")
    return bytes(bundle)


def test_v4_xfer_segment_unpack_clears_stale_bpv7() -> None:
    """Reusing a segment across unpacks leaves no stale bundle (S+E then not S+E)."""
    bundle_bytes = _build_single_segment_bundle_bytes()
    seg = TCPCLv4XferSegment()
    seg.unpack(
        b"\x03"
        + struct.pack(">Q", 1)
        + struct.pack(">I", 0)
        + struct.pack(">Q", len(bundle_bytes))
        + bundle_bytes
    )
    assert seg.bpv7 is not None
    assert bytes(seg) == (
        b"\x03"
        + struct.pack(">Q", 1)
        + struct.pack(">I", 0)
        + struct.pack(">Q", len(bundle_bytes))
        + bundle_bytes
    )

    # Second unpack: non-final segment (no END) — the old bundle must not leak.
    wire = (
        b"\x02"
        + struct.pack(">Q", 2)
        + struct.pack(">I", 0)
        + struct.pack(">Q", 4)
        + b"data"
    )
    seg.unpack(wire)
    assert seg.bpv7 is None
    assert seg.payload == b"data"
    assert bytes(seg) == wire


def test_v4_xfer_segment_failed_unpack_clears_stale_bpv7() -> None:
    """A failed unpack on a reused segment also clears the stale bundle."""
    bundle_bytes = _build_single_segment_bundle_bytes()
    seg = TCPCLv4XferSegment()
    seg.unpack(
        b"\x03"
        + struct.pack(">Q", 1)
        + struct.pack(">I", 0)
        + struct.pack(">Q", len(bundle_bytes))
        + bundle_bytes
    )
    assert seg.bpv7 is not None

    with pytest.raises(ValueError, match="too short"):
        seg.unpack(b"\x00")
    assert seg.bpv7 is None


@given(extra=st.integers(min_value=1, max_value=64))
@settings(max_examples=50)
def test_v4_xfer_ack_rejects_trailing_bytes(extra: int) -> None:
    """An XFER_ACK buffer with trailing bytes raises ValueError."""
    wire = b"\x03" + struct.pack(">Q", 7) + struct.pack(">Q", 11) + b"\x00" * extra
    with pytest.raises(ValueError, match="trailing bytes"):
        TCPCLv4XferAck().unpack(wire)


def test_v4_xfer_ack_rejects_short_buffer() -> None:
    """A short XFER_ACK buffer raises; an exact-size buffer unpacks cleanly."""
    with pytest.raises(ValueError, match="too short"):
        TCPCLv4XferAck().unpack(b"\x03")
    exact = b"\x03" + struct.pack(">Q", 5) + struct.pack(">Q", 9)
    ack = TCPCLv4XferAck()
    ack.unpack(exact)
    assert bytes(ack) == exact


@given(
    start_end=st.integers(min_value=0, max_value=0x03),
    reserved=st.integers(min_value=0x04, max_value=0xFC).filter(lambda r: not r & 0x03),
)
@settings(max_examples=50)
def test_v4_xfer_segment_serializes_reserved_bits_as_zero(
    start_end: int, reserved: int
) -> None:
    """Decoded reserved bits are retained on the instance but cleared on the wire."""
    flags = start_end | reserved
    seg_wire = bytes([flags]) + struct.pack(">Q", 1)
    if start_end & 0x02:  # START carries Transfer Extension Items Length
        seg_wire += struct.pack(">I", 0)
    seg_wire += struct.pack(">Q", 0)
    seg = TCPCLv4XferSegment()
    seg.unpack(seg_wire)
    assert seg.reserved_flags == reserved & 0xFC
    out = bytes(seg)
    assert out[0] == start_end
    assert out[0] & 0xFC == 0


@given(override=st.integers(min_value=0, max_value=0xFF))
@settings(max_examples=50)
def test_v4_xfer_segment_reserved_flags_override_emits_bits(override: int) -> None:
    """reserved_flags_override re-emits the value into the flag byte."""
    seg = TCPCLv4XferSegment()
    seg.s_flag = True
    seg.e_flag = False
    seg.transfer_id = 1
    seg.transfer_extension_items = b""
    seg.payload = b""
    seg.reserved_flags_override = override
    out = bytes(seg)
    assert out[0] == ((0x02) | override)
