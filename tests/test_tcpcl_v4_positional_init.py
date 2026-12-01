"""
------------------------------------
     JET PROPULSION LABORATORY
------------------------------------
 CALIFORNIA INSTITUTE OF TECHNOLOGY
------------------------------------

*****************************************************************************
 Title: TCPCLv4 Positional Construction and Extension Length Tests
 Author: Nate Richard
 Company: JPL
 Date:   12/03/2026

 File: test_tcpcl_v4_positional_init.py
 Description:
          Property-based tests for positional construction of v4 messages,
          Transfer and Session Extension Item list boundaries, and the stream
          parser's extension-length limit (RFC 9174).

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

Positional construction, TLV boundary, and extension-length tests (RFC 9174).

Covers three defects in the v4 codec:

* Positional construction (``cls(buf)``) must keep the decoded fields.
  Defaults are assigned before ``super().__init__()``, so ``dpkt`` unpacks
  the buffer last.
* Transfer Extension Item and Session Extension Item lists must be walked
  item by item, so an item that overruns its list is rejected.
* The stream parser must reject an extension list whose declared length
  exceeds ``MAX_EXTENSION_ITEMS_LENGTH`` before it waits for those bytes.
"""

from __future__ import annotations

import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import bespokebpv7.tcpcl as tcpcl_mod
import bespokebpv7.tcpcl_messages as messages_mod
from bespokebpv7.tcpcl_enum import TCPCLv4ContactFlags, TCPCLv4MessageType

REFUSED_TRANSFER_ID = 7  # RFC 9174 reviewer example: XFER_REFUSE for ID 7
TLV_TYPE_SAMPLE = 5  # arbitrary extension item type for keyword construction
START_END_BITS = 0x03  # Table 5 START + END flags combined
OVERRIDE_RESERVED = 0x08  # reserved bit used to exercise the override hook
U8 = st.integers(min_value=0, max_value=0xFF)
U16 = st.integers(min_value=0, max_value=0xFFFF)
U64 = st.integers(min_value=0, max_value=2**64 - 1)
U32 = st.integers(min_value=0, max_value=2**32 - 1)

TLV_ITEM = st.builds(
    messages_mod.TCPCLv4TransferExtensionItem,
    flags=U8,
    item_type=U16,
    item_value=st.binary(max_size=32),
).map(bytes)


def _xfer_segment_start(ext: bytes, payload: bytes = b"") -> bytes:
    """Build a START XFER_SEGMENT body with the given extension list.

    Returns:
        The serialized START XFER_SEGMENT bytes.

    """
    return (
        struct.pack(">BQI", 0x02, 1, len(ext))
        + ext
        + struct.pack(">Q", len(payload))
        + payload
    )


# ==========================================
# AC.1 positional construction preserves fields
# ==========================================


def test_contact_header_positional_preserves_can_tls() -> None:
    """Reviewer example: a TLS-capable contact header keeps CAN_TLS."""
    hdr = messages_mod.TCPCLv4ContactHeader(b"dtn!\x04\x01")
    assert hdr.can_tls is True


def test_xfer_refuse_positional_preserves_transfer_id() -> None:
    """Reviewer example: XFER_REFUSE for ID 7 keeps transfer_id == 7."""
    raw = bytes([0x01]) + struct.pack(">Q", REFUSED_TRANSFER_ID)
    msg = messages_mod.TCPCLv4XferRefuse(raw)
    assert msg.transfer_id == REFUSED_TRANSFER_ID
    assert msg.reason == 0x01


def test_no_arg_defaults_and_keyword_construction() -> None:
    """Keyword values survive, and no-arg construction keeps the defaults."""
    kw = messages_mod.TCPCLv4XferRefuse(transfer_id=REFUSED_TRANSFER_ID)
    assert kw.transfer_id == REFUSED_TRANSFER_ID
    assert messages_mod.TCPCLv4XferRefuse().transfer_id == 0
    assert messages_mod.TCPCLv4ContactHeader(flags=0x01).can_tls is True
    assert messages_mod.TCPCLv4ContactHeader().flags == 0
    item = messages_mod.TCPCLv4SessionExtensionItem(item_type=TLV_TYPE_SAMPLE)
    assert item.item_type == TLV_TYPE_SAMPLE
    assert item.item_value == b""


@given(flags=U8)
def test_contact_header_positional_preserves_fields(flags: int) -> None:
    """Positional decode keeps the flags byte; serialization masks reserved bits."""
    raw = b"dtn!\x04" + bytes([flags])
    hdr = messages_mod.TCPCLv4ContactHeader(raw)
    assert hdr.flags == flags
    assert bytes(hdr) == b"dtn!\x04" + bytes([flags & TCPCLv4ContactFlags.CAN_TLS])


@given(reason=U8, transfer_id=U64)
def test_xfer_refuse_positional_construction_preserves_fields(
    reason: int, transfer_id: int
) -> None:
    """XFER_REFUSE positional, keyword, and round-trip construction agree."""
    raw = bytes([reason]) + struct.pack(">Q", transfer_id)
    msg = messages_mod.TCPCLv4XferRefuse(raw)
    assert (msg.reason, msg.transfer_id) == (reason, transfer_id)
    kw = messages_mod.TCPCLv4XferRefuse(reason=reason, transfer_id=transfer_id)
    assert bytes(kw) == raw
    assert bytes(msg) == raw


@given(flags=U8, reason=U8)
def test_sess_term_positional_construction_preserves_fields(
    flags: int, reason: int
) -> None:
    """SESS_TERM positional decode keeps the reason code."""
    msg = messages_mod.TCPCLv4SessTerm(bytes([flags, reason]))
    assert msg.reason == reason
    assert msg.flags == flags
    assert bytes(msg) == bytes([flags & 0x01, reason])


@given(reason=U8, header=U8)
def test_msg_reject_positional_construction_preserves_fields(
    reason: int, header: int
) -> None:
    """MSG_REJECT positional decode keeps both octets."""
    msg = messages_mod.TCPCLv4MsgReject(bytes([reason, header]))
    assert msg.reason == reason
    assert msg.rejected_message_header == header
    assert bytes(msg) == bytes([reason, header])


@given(flags=U8, transfer_id=U64, acked=U64)
def test_xfer_ack_positional_construction_preserves_fields(
    flags: int, transfer_id: int, acked: int
) -> None:
    """XFER_ACK positional decode keeps every field, including reserved flags."""
    raw = struct.pack(">BQQ", flags, transfer_id, acked)
    msg = messages_mod.TCPCLv4XferAck(raw)
    assert msg.transfer_id == transfer_id
    assert msg.acknowledged_length == acked
    assert msg.s_flag is bool(flags & 0x02)
    assert msg.e_flag is bool(flags & 0x01)
    assert bytes(msg) == raw


@given(keepalive=U16, seg_mru=U64, xfer_mru=U64, node_id=st.binary(max_size=16))
def test_sess_init_positional_construction_preserves_fields(
    keepalive: int, seg_mru: int, xfer_mru: int, node_id: bytes
) -> None:
    """SESS_INIT positional decode keeps every scalar and the Node ID."""
    raw = (
        struct.pack(">HQQH", keepalive, seg_mru, xfer_mru, len(node_id))
        + node_id
        + struct.pack(">I", 0)
    )
    msg = messages_mod.TCPCLv4SessInit(raw)
    assert msg.keepalive_interval == keepalive
    assert msg.segment_mru == seg_mru
    assert msg.transfer_mru == xfer_mru
    assert msg.node_id == node_id
    assert bytes(msg) == raw


@given(item_flags=U8, item_type=U16, value=st.binary(max_size=32))
def test_ext_item_positional_construction_preserves_fields(
    item_flags: int, item_type: int, value: bytes
) -> None:
    """Extension item positional decode keeps flags, type, and value."""
    raw = bytes([item_flags]) + struct.pack(">HH", item_type, len(value)) + value
    item = messages_mod.TCPCLv4SessionExtensionItem(raw)
    assert item.flags == item_flags
    assert item.item_type == item_type
    assert item.item_value == value
    assert bytes(item) == raw


@given(
    s_flag=st.booleans(),
    e_flag=st.booleans(),
    transfer_id=U64,
    payload=st.binary(max_size=64),
)
def test_xfer_segment_positional_construction_preserves_fields(
    s_flag: bool, e_flag: bool, transfer_id: int, payload: bytes
) -> None:
    """XFER_SEGMENT positional decode keeps the transfer ID and payload."""
    flags = (0x02 if s_flag else 0) | (0x01 if e_flag else 0)
    body = struct.pack(">BQ", flags, transfer_id)
    if s_flag:
        body += struct.pack(">I", 0)
    body += struct.pack(">Q", len(payload)) + payload
    seg = messages_mod.TCPCLv4XferSegment(body)
    assert seg.transfer_id == transfer_id
    assert seg.s_flag is s_flag
    assert seg.e_flag is e_flag
    assert seg.payload == payload
    assert bytes(seg) == body


# ==========================================
# AC.2 transfer extension list boundaries
# ==========================================


def test_xfer_segment_ext_item_overrun_rejected() -> None:
    """An item whose declared length exceeds the list raises ValueError."""
    overrun = bytes([0x00]) + struct.pack(">HH", 1, 10) + b"ab"
    with pytest.raises(ValueError, match="Transfer Extension Item"):
        messages_mod.TCPCLv4XferSegment(_xfer_segment_start(overrun))


def test_xfer_segment_ext_item_truncated_header_rejected() -> None:
    """A list shorter than one item header raises ValueError."""
    with pytest.raises(ValueError, match="truncated Transfer Extension Item"):
        messages_mod.TCPCLv4XferSegment(_xfer_segment_start(b"\x00\x00"))


@given(items=st.lists(TLV_ITEM, max_size=4))
def test_xfer_segment_ext_items_roundtrip(items: list[bytes]) -> None:
    """A valid TLV list decodes, and its raw bytes are preserved."""
    ext = b"".join(items)
    seg = messages_mod.TCPCLv4XferSegment(_xfer_segment_start(ext))
    assert seg.transfer_extension_items == ext
    assert bytes(seg) == _xfer_segment_start(ext)


@given(item=TLV_ITEM, cut=st.integers(min_value=1, max_value=4))
def test_xfer_segment_truncated_ext_list_rejected(item: bytes, cut: int) -> None:
    """Dropping trailing bytes from an item always raises ValueError."""
    truncated = item[:-cut]
    with pytest.raises(ValueError, match=r"Transfer Extension Item|too short"):
        messages_mod.TCPCLv4XferSegment(_xfer_segment_start(truncated))


def test_sess_init_ext_item_overrun_rejected() -> None:
    """SESS_INIT rejects a Session Extension Item whose length overruns the list."""
    overrun = bytes([0x00]) + struct.pack(">HH", 1, 10) + b"ab"
    raw = struct.pack(">HQQH", 0, 0, 0, 0) + struct.pack(">I", len(overrun)) + overrun
    with pytest.raises(ValueError, match="Session Extension Item"):
        messages_mod.TCPCLv4SessInit(raw)


# ==========================================
# AC.3 stream parser rejects oversized extension lengths before buffering
# ==========================================

_SESS_INIT_TYPE = TCPCLv4MessageType.SESS_INIT
_XFER_SEG_TYPE = TCPCLv4MessageType.XFER_SEGMENT


def _sess_init_prefix(ext_len: int) -> bytes:
    """SESS_INIT bytes up to and including the Session Extension Items Length.

    Returns:
        The SESS_INIT prefix bytes.

    """
    return (
        bytes([_SESS_INIT_TYPE])
        + struct.pack(">HQQH", 0, 0, 0, 0)
        + struct.pack(">I", ext_len)
    )


def _xfer_start_prefix(ext_len: int) -> bytes:
    """START XFER_SEGMENT bytes up to and including the extension length.

    Returns:
        The START XFER_SEGMENT prefix bytes.

    """
    return (
        bytes([_XFER_SEG_TYPE, 0x02])
        + struct.pack(">Q", 1)
        + struct.pack(">I", ext_len)
    )


def test_stream_rejects_oversized_sess_init_ext_len_before_buffering() -> None:
    """The prefix alone is enough to reject an oversized SESS_INIT list."""
    prefix = _sess_init_prefix(tcpcl_mod.MAX_EXTENSION_ITEMS_LENGTH + 1)
    with pytest.raises(ValueError, match="Session Extension Items Length"):
        tcpcl_mod._v4_message_len(prefix, 0)


def test_stream_rejects_oversized_start_xfer_ext_len_before_buffering() -> None:
    """The prefix alone is enough to reject an oversized START XFER_SEGMENT list."""
    prefix = _xfer_start_prefix(tcpcl_mod.MAX_EXTENSION_ITEMS_LENGTH + 1)
    with pytest.raises(ValueError, match="Transfer Extension Items Length"):
        tcpcl_mod._v4_message_len(prefix, 0)


@settings(max_examples=100)
@given(
    ext_len=st.integers(
        min_value=tcpcl_mod.MAX_EXTENSION_ITEMS_LENGTH + 1, max_value=2**32 - 1
    )
)
def test_oversized_ext_len_always_rejected(ext_len: int) -> None:
    """Every length above the limit is rejected for both element types."""
    with pytest.raises(ValueError, match="MAX_EXTENSION_ITEMS_LENGTH"):
        tcpcl_mod._v4_message_len(_sess_init_prefix(ext_len), 0)
    with pytest.raises(ValueError, match="MAX_EXTENSION_ITEMS_LENGTH"):
        tcpcl_mod._v4_message_len(_xfer_start_prefix(ext_len), 0)


@settings(max_examples=100)
@given(ext_len=st.integers(min_value=0, max_value=tcpcl_mod.MAX_EXTENSION_ITEMS_LENGTH))
def test_in_limit_ext_len_does_not_raise(ext_len: int) -> None:
    """At or below the limit, the length check passes (no ValueError)."""
    tcpcl_mod._v4_message_len(_sess_init_prefix(ext_len), 0)
    # The START prefix has no data length yet, so the parser must wait.
    assert tcpcl_mod._v4_message_len(_xfer_start_prefix(ext_len), 0) is None


@given(reserved=st.integers(min_value=0x04, max_value=0xFC))
@settings(max_examples=50)
def test_xfer_segment_positional_reserved_flags_preserved(reserved: int) -> None:
    """Positional construction retains decoded reserved flag bits."""
    body = (
        struct.pack(">B", 0x03 | reserved)
        + struct.pack(">Q", 42)
        + struct.pack(">I", 0)
        + struct.pack(">Q", 0)
    )
    seg = messages_mod.TCPCLv4XferSegment(body)
    assert seg.reserved_flags == reserved & 0xFC
    # Normal serialization clears the reserved bits (RFC 9174 Sec 5.2.2).
    assert bytes(seg)[0] == START_END_BITS


def test_xfer_segment_positional_reserved_flags_override() -> None:
    """The V&V override re-emits the reserved value after positional construction."""
    body = (
        struct.pack(">B", 0x03 | 0x0C)
        + struct.pack(">Q", 7)
        + struct.pack(">I", 0)
        + struct.pack(">Q", 0)
    )
    seg = messages_mod.TCPCLv4XferSegment(body)
    seg.reserved_flags_override = OVERRIDE_RESERVED
    assert seg.reserved_flags_override == OVERRIDE_RESERVED
    assert bytes(seg)[0] == (START_END_BITS | OVERRIDE_RESERVED)
