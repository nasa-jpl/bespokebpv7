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
 Title: Hypothesis custom strategies
 Author: Nate Richard
 Modified: 03/31/2026
 Company: JPL
 Date:   01/27/2026

 File: strategies
 Description:
           Shared Hypothesis strategies for BespokeBPv7 tests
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

from typing import Any

import cbor2
from hypothesis import strategies as st

from bespokebpv7 import LTPSegmentType
from bespokebpv7.block_enum import (
    AdminReasonCode,
    BCBAESVariant,
    BIBSHAVariant,
    BlockType,
)
from bespokebpv7.bpv7 import BPv7
from bespokebpv7.bundle_params import (
    BaseStatusReport,
    BundleFragmentation,
    BundleStatusInformation,
    CRBundleSequence,
    CreationTime,
    CTBundleSequence,
    StatusAssertion,
)
from bespokebpv7.tcpcl import TCPCLv4
from bespokebpv7.tcpcl_enum import (
    TCPCLv4ContactFlags,
    TCPCLv4MessageType,
    TCPCLVersion,
)
from bespokebpv7.tcpcl_messages import (
    TCPCLv3ContactHeader,
    TCPCLv3DataSegment,
    TCPCLv3Keepalive,
    TCPCLv3Shutdown,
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

st_ipn_eid = st.builds(
    lambda n, s: f"ipn:{n}.{s}",
    st.integers(min_value=1, max_value=2**32 - 1),
    st.integers(min_value=0, max_value=2**32 - 1),
)
st_dtn_eid = st.from_regex(r"dtn:[a-zA-Z0-9]+", fullmatch=True)
st_eid = st.one_of(st_ipn_eid, st_dtn_eid)

st_data = st.binary(max_size=1024)

st_creb_params = st.tuples(
    st.integers(min_value=0),  # seq_num
    st.integers(min_value=0),  # seq_id
    st.integers(min_value=0, max_value=63),  # int_flag
    st_eid,  # admin_eid
    st_eid,  # report_eid
    st.integers(min_value=1, max_value=5),  # array_len
)


def ct_sequence_strategy() -> st.SearchStrategy:
    """Generate CTBundleSequence objects.

    Returns:
        Custom Hypothesis SearchStrategy for CTBundleSequence

    """
    return st.builds(
        CTBundleSequence,
        dest_seq=st_eid,
        first_seq_num=st.integers(min_value=0),
        seq_range=st.one_of(
            st.integers(min_value=0), st.lists(st.integers(min_value=0), min_size=1)
        ),
    )


def cr_sequence_strategy() -> st.SearchStrategy:
    """Generate CRBundleSequence objects.

    Returns:
        Custom Hypothesis SearchStrategy for CRBundleSequence

    """
    return st.builds(
        CRBundleSequence,
        dest_seq=st_eid,
        first_seq_num=st.integers(min_value=0),
        seq_range=st.one_of(
            st.integers(min_value=0), st.lists(st.integers(min_value=0), min_size=1)
        ),
        block_src_admin_eid=st.one_of(st.none(), st_eid),
    )


def creation_time_strategy() -> st.SearchStrategy:
    """Generate CreationTime objects.

    Returns:
        Custom Hypothesis SearchStrategy for CreationTime

    """
    return st.builds(
        CreationTime,
        timestamp_ms=st.integers(min_value=0),
        sequence=st.integers(min_value=0),
    )


def status_assertion_strategy() -> st.SearchStrategy:
    """Generate StatusAssertion objects.

    Returns:
        Custom Hypothesis SearchStrategy for StatusAssertion

    """
    return st.builds(
        StatusAssertion,
        status_indicator=st.booleans(),
        asserted_time=st.one_of(st.none(), st.integers(min_value=0)),
    )


def bundle_status_info_strategy() -> st.SearchStrategy:
    """Generate BundleStatusInformation objects.

    Returns:
        Custom Hypothesis SearchStrategy for BundleStatusInformation

    """
    return st.builds(
        BundleStatusInformation,
        recv_bundle=status_assertion_strategy(),
        fwd_bundle=status_assertion_strategy(),
        deliv_bundle=status_assertion_strategy(),
        del_bundle=status_assertion_strategy(),
    )


def base_status_report_strategy() -> st.SearchStrategy:
    """Generate BaseStatusReport objects.

    Returns:
        Custom Hypothesis SearchStrategy for BaseStatusReport

    """
    return st.builds(
        BaseStatusReport,
        status_info=bundle_status_info_strategy(),
        reason_code=st.sampled_from(AdminReasonCode),
        status_src_eid=st_eid,
        status_creation_time=creation_time_strategy(),
    )


def fragmentation_strategy() -> st.SearchStrategy:
    """Generate BundleFragmentation objects.

    Returns:
        Custom Hypothesis SearchStrategy for BundleFragmentation

    """
    return st.builds(
        BundleFragmentation,
        fragment_offset=st.integers(min_value=0),
        total_adu_len=st.integers(min_value=0),
    )


st_crypto_key = st.one_of(
    st.binary(min_size=16, max_size=16),  # AES-128
    st.binary(min_size=32, max_size=32),  # AES-256
    st.binary(min_size=64, max_size=64),  # Extended keys
)

st_auth_tag = st.one_of(
    st.binary(min_size=16, max_size=16),  # 128-bit tags
    st.binary(min_size=32, max_size=32),  # 256-bit tags
    st.binary(min_size=64, max_size=64),  # 512-bit tags
)

st_bcb_aes_variant = st.sampled_from(BCBAESVariant)
st_bib_sha_variant = st.sampled_from(BIBSHAVariant)

st_aad_scope_flags = st.integers(min_value=0, max_value=7)
st_integrity_scope_flags = st.integers(min_value=0, max_value=7)

st_security_targets = st.lists(
    st.integers(min_value=1, max_value=10),
    min_size=1,
    max_size=5,
)

st_data_segment_types = st.sampled_from(
    [
        LTPSegmentType.DATA_RED,
        LTPSegmentType.DATA_GREEN,
        LTPSegmentType.DATA_RED_CP,
        LTPSegmentType.DATA_RED_CP_EORP,
        LTPSegmentType.DATA_RED_CP_EORP_EOB,
        LTPSegmentType.DATA_GREEN_EOB,
    ]
)

# Reception claims as a report segment carries them: each is an offset into
# the report's scope paired with a length, and a report always makes at
# least one.
st_reception_claims = st.lists(
    st.tuples(
        st.integers(min_value=0, max_value=2**16),
        st.integers(min_value=1, max_value=2**16),
    ),
    min_size=1,
    max_size=8,
)

# ==========================================
# TCPCLv3/TCPCLv4 Strategies
# ==========================================

st_tcpclv4_msg_type = st.sampled_from(TCPCLv4MessageType)


def st_eid_text() -> st.SearchStrategy[str]:
    """Generate ASCII EIDs suitable for TCPCLv3 contact headers.

    Returns:
        Strategy of EID URI strings (ASCII so byte length == character length)

    """
    return st.one_of(
        st.from_regex(r"ipn:[0-9]{1,10}\.[0-9]{1,10}", fullmatch=True),
        st.from_regex(r"dtn:[a-zA-Z0-9._-]{1,32}", fullmatch=True),
    )


def st_tcpclv3_contact_header() -> st.SearchStrategy[TCPCLv3ContactHeader]:
    """Generate TCPCLv3 contact headers with valid flag/keepalive ranges.

    Returns:
        Strategy of TCPCLv3ContactHeader instances

    """
    return st.builds(
        TCPCLv3ContactHeader,
        flags=st.integers(min_value=0, max_value=0xFF),
        keepalive_interval=st.integers(min_value=0, max_value=0xFFFF),
        local_eid=st_eid_text(),
    )


def st_tcpclv3_keepalive() -> st.SearchStrategy[TCPCLv3Keepalive]:
    """Generate TCPCLv3 Keepalive messages.

    Returns:
        Strategy of TCPCLv3 Keep Alive packets

    """
    return st.builds(TCPCLv3Keepalive)


def st_tcpclv3_shutdown() -> st.SearchStrategy[TCPCLv3Shutdown]:
    """Generate TCPCLv3 Shutdown messages covering all flag combinations.

    Returns:
        Strategy of TCPCLv3 Shutdown packets

    """
    return st.builds(
        TCPCLv3Shutdown,
        reason=st.one_of(st.none(), st.integers(min_value=0, max_value=0xFF)),
        reconnection_delay=st.one_of(
            st.none(), st.integers(min_value=0, max_value=2**32 - 1)
        ),
    )


def st_tcpclv3_data_segment() -> st.SearchStrategy[TCPCLv3DataSegment]:
    """Generate TCPCLv3 Data Segment messages honoring flag constraints.

    Returns:
        Strategy of TCPCLv3 Data Segments

    """
    return st.builds(
        TCPCLv3DataSegment,
        s_flag=st.booleans(),
        e_flag=st.booleans(),
        payload=st.binary(max_size=512),
    )


def st_tcpclv4_ext_item() -> st.SearchStrategy[TCPCLv4SessionExtensionItem]:
    """Generate TCPCLv4 session extension items.

    Returns:
        Strategy of TCPCLv4SessionExtensionItem TLVs

    """
    return st.builds(
        TCPCLv4SessionExtensionItem,
        flags=st.integers(min_value=0, max_value=0xFF),
        item_type=st.integers(min_value=0, max_value=0xFFFF),
        item_value=st.binary(max_size=32),
    )


def st_tcpclv4_transfer_ext_item() -> st.SearchStrategy[TCPCLv4TransferExtensionItem]:
    """Generate TCPCLv4 transfer extension items (RFC 9174 Sec 5.2.5).

    Returns:
        Strategy of TCPCLv4TransferExtensionItem TLVs

    """
    return st.builds(
        TCPCLv4TransferExtensionItem,
        flags=st.integers(min_value=0, max_value=0xFF),
        item_type=st.integers(min_value=0, max_value=0xFFFF),
        item_value=st.binary(max_size=32),
    )


def st_tcpclv4_sess_init() -> st.SearchStrategy[TCPCLv4SessInit]:
    """Generate TCPCLv4 Session Init messages with bounded random payloads.

    Returns:
        Strategy of TCPCLv4 Init messages

    """
    return st.builds(
        TCPCLv4SessInit,
        keepalive_interval=st.integers(min_value=0, max_value=2**16 - 1),
        segment_mru=st.integers(min_value=0, max_value=2**64 - 1),
        transfer_mru=st.integers(min_value=0, max_value=2**64 - 1),
        node_id=st.binary(max_size=64),
        session_extension_items=st.lists(st_tcpclv4_ext_item(), max_size=3),
    )


def st_tcpclv4_keepalive() -> st.SearchStrategy[TCPCLv4Keepalive]:
    """Generate TCPCLv4 Keepalive messages.

    Returns:
        Strategy of TCPCLv4 Keep Alives

    """
    return st.builds(TCPCLv4Keepalive)


def st_tcpclv4_sess_term() -> st.SearchStrategy[TCPCLv4SessTerm]:
    """Generate TCPCLv4 Session Termination messages with bounded random payloads.

    Returns:
        Strategy of TCPCLv4 Termination messages

    """
    return st.builds(
        TCPCLv4SessTerm,
        flags=st.integers(min_value=0, max_value=0xFF),
        reason=st.integers(min_value=0, max_value=0xFF),
    )


def st_tcpclv4_msg_reject() -> st.SearchStrategy[TCPCLv4MsgReject]:
    """Generate TCPCLv4 Message Rejection messages.

    Returns:
        Strategy of TCPCLv4MsgReject messages

    """
    return st.builds(
        TCPCLv4MsgReject,
        reason=st.integers(min_value=0, max_value=0xFF),
        rejected_message_header=st.integers(min_value=0, max_value=0xFF),
    )


def st_tcpclv4_xfer_refuse() -> st.SearchStrategy[TCPCLv4XferRefuse]:
    """Generate TCPCLv4 Transfer Refuse messages.

    Returns:
        Strategy of TCPCLv4XferRefuse messages

    """
    return st.builds(
        TCPCLv4XferRefuse,
        reason=st.integers(min_value=0, max_value=0xFF),
        transfer_id=st.integers(min_value=0, max_value=2**64 - 1),
    )


def st_tcpclv4_xfer_segment() -> st.SearchStrategy[TCPCLv4XferSegment]:
    """Generate TCPCLv4 Transfer Segment messages honoring RFC 9174 constraints.

    ``transfer_extension_items`` is only ever serialized by ``__bytes__`` when
    ``s_flag`` is set (RFC 9174 Sec 5.2.2 places the Transfer Extension Items
    field only in START segments); if we generated non-empty bytes while
    ``s_flag=False`` they would be silently dropped on the wire, breaking a
    straightforward round-trip assertion on that attribute. So the strategy
    forces ``transfer_extension_items`` to ``b""`` whenever ``s_flag`` is
    ``False``, via a flatmap over the flag choice.

    Returns:
        Strategy of TCPCLv4 Transfer Segments

    """

    def _build(s_flag: bool) -> st.SearchStrategy[TCPCLv4XferSegment]:
        # RFC 9174 Sec 5.2.2: the list is a sequence of whole TLV items. The
        # parser rejects a list whose item length overruns it, so generate
        # well-formed items only.
        ext_item = st.builds(
            TCPCLv4TransferExtensionItem,
            flags=st.integers(min_value=0, max_value=0xFF),
            item_type=st.integers(min_value=0, max_value=0xFFFF),
            item_value=st.binary(max_size=32),
        ).map(bytes)
        ext_items_strategy = (
            st.lists(ext_item, max_size=4).map(b"".join) if s_flag else st.just(b"")
        )
        return st.builds(
            TCPCLv4XferSegment,
            s_flag=st.just(s_flag),
            e_flag=st.booleans(),
            transfer_id=st.integers(min_value=0, max_value=2**64 - 1),
            transfer_extension_items=ext_items_strategy,
            payload=st.binary(max_size=512),
        )

    return st.booleans().flatmap(_build)


def st_tcpclv4_xfer_ack() -> st.SearchStrategy[TCPCLv4XferAck]:
    """Generate TCPCLv4 Transfer Ack messages honoring RFC 9174 constraints.

    Returns:
        Strategy of TCPCLv4 Acks

    """
    return st.builds(
        TCPCLv4XferAck,
        s_flag=st.booleans(),
        e_flag=st.booleans(),
        transfer_id=st.integers(min_value=0, max_value=2**64 - 1),
        acknowledged_length=st.integers(min_value=0, max_value=2**64 - 1),
    )


# Registry mapping v4 message type -> strategy for building the message.
_V4_MSG_STRATEGIES = {
    TCPCLv4MessageType.SESS_INIT: st_tcpclv4_sess_init,
    TCPCLv4MessageType.KEEPALIVE: st_tcpclv4_keepalive,
    TCPCLv4MessageType.SESS_TERM: st_tcpclv4_sess_term,
    TCPCLv4MessageType.XFER_SEGMENT: st_tcpclv4_xfer_segment,
    TCPCLv4MessageType.XFER_ACK: st_tcpclv4_xfer_ack,
    TCPCLv4MessageType.XFER_REFUSE: st_tcpclv4_xfer_refuse,
    TCPCLv4MessageType.MSG_REJECT: st_tcpclv4_msg_reject,
}


def st_tcpclv4_contact_header() -> st.SearchStrategy[TCPCLv4ContactHeader]:
    """Generate TCPCLv4 contact headers (CAN_TLS is the only defined flag).

    Returns:
        Strategy of TCPCLv4ContactHeader instances

    """
    return st.one_of(
        st.builds(TCPCLv4ContactHeader, flags=st.just(0)),
        st.builds(
            TCPCLv4ContactHeader,
            flags=st.just(int(TCPCLv4ContactFlags.CAN_TLS)),
        ),
    )


def st_bpv7_bundle() -> st.SearchStrategy[bytes]:
    """Build a valid CBOR-encoded BPv7 bundle as raw bytes.

    Mirrors the construction pattern in test_bpv7.py::test_bpv7_pack_unpack_roundtrip:
    sets source/dest EIDs via st_eid, calls set_creation(1000, 0), adds a payload
    block from st_data, and optionally adds a BundleAge canonical block.

    Returns:
        BPv7 Bundles as byte strings

    """
    return st.builds(
        _build_bpv7_bundle_bytes,
        src=st_eid,
        dst=st_eid,
        payload=st_data,
        age=st.integers(min_value=0, max_value=2**32 - 1),
        include_age=st.booleans(),
    )


def _build_bpv7_bundle_bytes(
    src: str,
    dst: str,
    payload: bytes,
    age: int,
    *,
    include_age: bool,
) -> bytes:
    """Construct a valid BPv7 bundle and serialize it to bytes.

    Returns:
        Bundle as byte string

    """
    bundle = BPv7()
    bundle.primary_block.route.source_eid = src
    bundle.primary_block.route.dest_eid = dst
    bundle.primary_block.set_creation(1000, 0)
    bundle.add_payload_block(payload)
    if include_age:
        bundle.add_canonical_block(
            {"block_type": BlockType.BUNDLE_AGE},
            cbor2.dumps(age),
        )
    return bytes(bundle)


@st.composite
def st_tcpcl_packet(draw: st.DrawFn) -> TCPCLv4:
    """Build a v4 TCPCLv4 packet wrapping a random valid message.

    Draws a message_type and constructs the inner message via the matching
    strategy. The resulting TCPCLv4 object round-trips through bytes() /
    unpack(). v3 messages are not wrapped (RFC 7242 has no per-message
    framing); use the v3 strategies directly instead.

    Returns:
        Constructed TCPCLv4 packet

    """
    msg_type = draw(st_tcpclv4_msg_type)
    msg = draw(_V4_MSG_STRATEGIES[msg_type]())

    pkt = TCPCLv4()
    pkt.version = TCPCLVersion.V4
    pkt.message_type = msg_type
    pkt.message = msg
    return pkt


# ==========================================
# Malformed Input Strategies
# ==========================================

st_invalid_block_type = st.integers(min_value=0).filter(
    lambda v: v not in {b.value for b in BlockType}
)

st_malformed_sdnv = st.binary(min_size=11).map(
    lambda b: bytes(byte | 0x80 for byte in b)
)


@st.composite
def st_truncated_list(draw: st.DrawFn, base: st.SearchStrategy) -> list[Any]:
    """Generate a truncated list from a base strategy.

    Args:
        draw: Hypothesis draw function.
        base: The base search strategy to truncate.

    Returns:
        A truncated version of the list.

    """
    valid_list = draw(base)
    if len(valid_list) <= 1:
        return []
    trunc_len = draw(st.integers(min_value=0, max_value=len(valid_list) - 1))
    return list(valid_list[:trunc_len])
