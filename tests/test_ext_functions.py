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
 Title: Bespoke BPv7 test suite for ext_functions.py
 Author: Nate Richard
 Modified: 07/13/2026
 Company: JPL
 Date:   01/27/2026

 File: test_ext_functions
 Description:
           Tests to verify functionality of ext_functions classes & functions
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
import pytest
from hypothesis import given
from hypothesis import strategies as st
from strategies import st_creb_params, st_eid

from bespokebpv7 import (
    BlockType,
)
from bespokebpv7.block_enum import CREBFlags
from bespokebpv7.ext_functions import (
    BPQExt,
    BundleAgeExt,
    CompressedReportingExt,
    CustodyTransferExt,
    HopCountExt,
    PreviousNodeExt,
)
from bespokebpv7.utils import (
    bundle_converter,
    format_eid,
    parse_eid_string,
)


# ==========================================
# Tests for bespokebpv7/ext_functions.py
# ==========================================
def test_bundle_age_ext() -> None:
    """Verify bundle age creation"""
    age = 5000

    bae = BundleAgeExt()
    bae.block_type = BlockType.BUNDLE_AGE
    bae.age = age

    out_list = bundle_converter.unstructure(bae)
    assert cbor2.loads(out_list[4]) == age

    data_bytes = cbor2.dumps(5000)
    in_list = [7, 2, 0, 0, data_bytes]

    bae_new = bundle_converter.structure(in_list, BundleAgeExt)
    assert bae_new.age == age
    assert bae_new.block_type == BlockType.BUNDLE_AGE


@given(st_eid)
def test_previous_node_ext(prev_eid: str) -> None:
    """Verify previous node creation"""
    expected_prev = format_eid(parse_eid_string(prev_eid))
    cbor_pn = parse_eid_string(expected_prev)

    pnb = PreviousNodeExt()
    pnb.block_type = BlockType.PREVIOUS_NODE
    pnb.previous_node = expected_prev

    out_list = bundle_converter.unstructure(pnb)

    assert cbor2.loads(out_list[4]) == bundle_converter.unstructure(cbor_pn)

    pnb_new = bundle_converter.structure(out_list, PreviousNodeExt)
    assert pnb_new.previous_node == expected_prev


@given(st.integers(min_value=0), st.integers(min_value=0))
def test_hop_count_ext(hop_limit: int, hop_count: int) -> None:
    """Verify hop count creation"""
    hcb = HopCountExt()
    hcb.block_type = BlockType.HOP_COUNT
    hcb.hop_limit = hop_limit
    hcb.hop_count = hop_count

    out_list = bundle_converter.unstructure(hcb)
    assert cbor2.loads(out_list[4]) == [hop_limit, hop_count]

    hcb_new = bundle_converter.structure(out_list, HopCountExt)
    assert hcb_new.hop_limit == hop_limit
    assert hcb_new.hop_count == hop_count


@given(st.integers(min_value=0), st.integers(min_value=0), st_eid)
def test_ct_ext(seq_num: int, seq_id: int, admin_eid: str) -> None:
    """Verify custody transfer creation"""
    expected_admin = format_eid(parse_eid_string(admin_eid))

    cteb = CustodyTransferExt(block_type=BlockType.CTEB)
    cteb.sequence_num = seq_num
    cteb.sequence_id = seq_id
    cteb.block_src_admin_eid = expected_admin

    out_list = bundle_converter.unstructure(cteb)

    wire_admin_eid = bundle_converter.unstructure(parse_eid_string(expected_admin))
    assert cbor2.loads(out_list[4]) == [seq_num, seq_id, wire_admin_eid]

    cteb_new = bundle_converter.structure(out_list, CustodyTransferExt)
    assert cteb_new.sequence_num == seq_num
    assert cteb_new.sequence_id == seq_id
    assert cteb_new.block_src_admin_eid == expected_admin


@given(st_creb_params)
def test_cr_ext(params: tuple[int, int, int, str, str, int]) -> None:
    """Verify custody report creation"""
    seq_num, seq_id, int_flag, admin_eid, report_eid, array_len = params

    expected_admin = format_eid(parse_eid_string(admin_eid))
    expected_report = format_eid(parse_eid_string(report_eid))

    obj_vals = [
        seq_num,
        seq_id,
        int_flag,
        expected_admin,
        expected_report,
    ][:array_len]

    creb = CompressedReportingExt(block_type=BlockType.CREB)

    cbor_index_map = {
        0: "sequence_num",
        1: "sequence_id",
        2: "status_report_flags",
        3: "block_src_admin_eid",
        4: "report_to_eid",
    }

    for idx, val in enumerate(obj_vals):
        setattr(creb, cbor_index_map[idx], val)

    out_list = bundle_converter.unstructure(creb)

    expected_wire = [
        bundle_converter.unstructure(parse_eid_string(v)) if isinstance(v, str) else v
        for v in obj_vals
    ]

    assert cbor2.loads(out_list[4]) == expected_wire

    creb_new = bundle_converter.structure(out_list, CompressedReportingExt)

    for idx, val in enumerate(obj_vals):
        # Assert against the public property instead of the slot
        assert getattr(creb_new, cbor_index_map[idx]) == val


def test_cr_ext_flags() -> None:
    """Verify CREB flag setting"""
    creb = CompressedReportingExt(block_type=BlockType.CREB)
    creb.ct_accept_report = True
    assert creb.status_report_flags
    assert creb.status_report_flags & CREBFlags.CT_ACCEPT_REQ

    creb.ct_accept_report = False
    assert not creb.ct_accept_report


@given(st_eid, st_eid)
def test_cr_ext_eids(admin_eid: str, report_eid: str) -> None:
    """Verify CREB EIDs are set correctly."""
    expected_admin = format_eid(parse_eid_string(admin_eid))
    expected_report = format_eid(parse_eid_string(report_eid))

    # need to fill rest of array
    seq_id = 0
    flags = 0

    creb = CompressedReportingExt(block_type=BlockType.CREB)
    creb.block_src_admin_eid = expected_admin
    creb.report_to_eid = expected_report
    creb.sequence_id = seq_id
    creb.status_report_flags = CREBFlags(flags)

    out_list = bundle_converter.unstructure(creb)
    creb_new = bundle_converter.structure(out_list, CompressedReportingExt)
    assert creb_new.block_src_admin_eid == expected_admin
    assert creb_new.report_to_eid == expected_report


def test_creb_additional_flags() -> None:
    """Verify CompressedReportingExt specific flag properties."""
    creb = CompressedReportingExt(block_type=BlockType.CREB)

    flags_to_test = [
        ("report_recv", CREBFlags.RECV_REPORT_REQ),
        ("fwd_report", CREBFlags.FWD_REPORT_REQ),
        ("deliv_report", CREBFlags.DELIV_REPORT_REQ),
        ("del_report", CREBFlags.DEL_REPORT_REQ),
        ("ct_reject_report", CREBFlags.CT_REJECT_REQ),
    ]

    for prop_name, flag_enum in flags_to_test:
        setattr(creb, prop_name, True)
        assert getattr(creb, prop_name)
        assert creb.status_report_flags
        assert creb.status_report_flags & flag_enum

        setattr(creb, prop_name, False)
        assert not getattr(creb, prop_name)


@given(
    st.integers(min_value=0, max_value=255),  # qos_flags
    st.integers(min_value=0, max_value=255),  # class_of_service
    st.integers(min_value=0),  # ordinal
    st.integers(min_value=0),  # data_label
)
def test_qos_ext(
    qos_flags: int, class_of_service: int, ordinal: int, data_label: int
) -> None:
    """Verify Quality of Service (QoS) extension creation and roundtrip."""
    qos_block = BPQExt(block_type=BlockType.QOS)
    qos_block.qos_flags = qos_flags
    qos_block.class_of_service = class_of_service
    qos_block.ordinal = ordinal
    qos_block.data_label = data_label

    out_list = bundle_converter.unstructure(qos_block)

    assert cbor2.loads(out_list[4]) == [
        qos_flags,
        class_of_service,
        ordinal,
        data_label,
    ]

    qos_new = bundle_converter.structure(out_list, BPQExt)

    assert qos_new.block_type == BlockType.QOS
    assert qos_new.qos_flags == qos_flags
    assert qos_new.class_of_service == class_of_service
    assert qos_new.ordinal == ordinal
    assert qos_new.data_label == data_label


def test_compressed_reporting_ext_structure_raises_on_overlong_list() -> None:
    """Verify CREB raises ValueError if CBOR list is longer than 5 fields."""
    # Create a CBOR list with 6 elements
    overlong_data = [1, 2, 3, 4, 5, 6]
    data_bytes = cbor2.dumps(overlong_data)

    # Mock the structure list: [block_type, flags, length, data_bytes]
    # For CREB, block_type is 7 (BlockType.CREB = 7)
    in_list = [7, 0, 0, 0, data_bytes]

    with pytest.raises(
        ValueError, match="CompressedReportingExt CBOR list longer than known fields"
    ):
        bundle_converter.structure(in_list, CompressedReportingExt)


def test_compressed_reporting_ext_unstructure_raises_on_interior_none_gap() -> None:
    """Verify CREB raises ValueError if an interior field is None while
    a later field is set.
    """
    creb = CompressedReportingExt(block_type=BlockType.CREB)

    # Field order: sequence_num, sequence_id, status_report_flags,
    # _block_src_admin_eid, _report_to_eid
    creb.sequence_num = 123
    creb.sequence_id = None  # Gap!
    creb.report_to_eid = "ipn:2.1"

    with pytest.raises(
        ValueError,
        match=(
            "CompressedReportingExt cannot omit an interior field "
            "while a later field is set"
        ),
    ):
        bundle_converter.unstructure(creb)


EXT_EID_ATTRS = [
    (CustodyTransferExt, "block_src_admin_eid"),
    (CompressedReportingExt, "block_src_admin_eid"),
    (CompressedReportingExt, "report_to_eid"),
]


@pytest.mark.parametrize(("cls", "attr"), EXT_EID_ATTRS)
def test_eid_setter_does_not_alias_the_callers_list(cls: type, attr: str) -> None:
    """A list given to an EID setter is copied, so later edits do not leak in."""
    block = cls()
    eid: list[Any] = [2, [0, 3, 1]]
    setattr(block, attr, eid)
    assert getattr(block, attr) == "ipn:3.1"

    eid[1][1] = 99  # mutate the nested list the caller still holds
    eid.append("extra")
    assert getattr(block, attr) == "ipn:3.1"


@pytest.mark.parametrize(("cls", "attr"), EXT_EID_ATTRS)
def test_eid_setter_does_not_alias_a_dtn_list(cls: type, attr: str) -> None:
    """The same holds for a dtn EID, whose ssp is a string inside the list."""
    block = cls()
    eid: list[Any] = [1, "//node/service"]
    setattr(block, attr, eid)
    eid[1] = "//changed"
    assert getattr(block, attr) == "dtn://node/service"


@pytest.mark.parametrize(("cls", "attr"), EXT_EID_ATTRS)
def test_eid_constructor_does_not_alias_the_callers_list(cls: type, attr: str) -> None:
    """A list passed to the constructor is copied as well."""
    eid: list[Any] = [2, [0, 3, 1]]
    block = cls(**{attr: eid})
    eid[1][1] = 99
    assert getattr(block, attr) == "ipn:3.1"


def _ext_with_data(ext_cls: type, data_items: list[Any]) -> Any:
    """Round-trip an extension block whose CBOR data array is replaced by data_items.

    Returns:
        The decoded extension block.

    """
    wire = bundle_converter.unstructure(ext_cls(block_number=2))
    # Index 4 is the block data slot in the canonical block layout (blocks.py);
    # the serialized data it holds is bytes, so the slot is checked before replacing.
    assert isinstance(wire[4], bytes)
    wire[4] = cbor2.dumps(data_items)
    return bundle_converter.structure(wire, ext_cls)


_HOP_COUNT_ARRAY_LEN = 2
_CTEB_ARRAY_LEN = 3
_BPQ_ARRAY_LEN = 4


@given(
    data_items=st.lists(st.integers(), max_size=6).filter(
        lambda x: len(x) != _HOP_COUNT_ARRAY_LEN
    )
)
def test_hop_count_wrong_length_data_keeps_defaults(data_items: list[int]) -> None:
    """Hop Count data whose array length is not 2 leaves the hop fields at defaults."""
    decoded = _ext_with_data(HopCountExt, data_items)
    default = HopCountExt()

    assert decoded.hop_limit == default.hop_limit
    assert decoded.hop_count == default.hop_count


@given(
    data_items=st.lists(st.integers(), max_size=6).filter(
        lambda x: len(x) != _CTEB_ARRAY_LEN
    )
)
def test_custody_transfer_wrong_length_data_keeps_defaults(
    data_items: list[int],
) -> None:
    """CTEB data whose array length is not 3 leaves the sequence fields at defaults."""
    decoded = _ext_with_data(CustodyTransferExt, data_items)
    default = CustodyTransferExt()

    assert decoded.sequence_num == default.sequence_num
    assert decoded.sequence_id == default.sequence_id


@given(
    data_items=st.lists(st.integers(), max_size=6).filter(
        lambda x: len(x) != _BPQ_ARRAY_LEN
    )
)
def test_bpq_wrong_length_data_keeps_defaults(data_items: list[int]) -> None:
    """BPQ data whose array length is not 4 leaves the QoS fields at defaults."""
    decoded = _ext_with_data(BPQExt, data_items)
    default = BPQExt()

    assert decoded.qos_flags == default.qos_flags
    assert decoded.class_of_service == default.class_of_service
    assert decoded.ordinal == default.ordinal
    assert decoded.data_label == default.data_label


def test_compressed_report_set_status_flag_accumulates() -> None:
    """Setting a second status flag keeps the first one set."""
    ext = CompressedReportingExt(block_number=2)
    ext.set_status_flag(CREBFlags.RECV_REPORT_REQ)
    ext.set_status_flag(CREBFlags.DELIV_REPORT_REQ)

    assert (
        ext.status_report_flags
        == CREBFlags.RECV_REPORT_REQ | CREBFlags.DELIV_REPORT_REQ
    )


def test_compressed_report_clear_status_flag_on_unset_block() -> None:
    """Clearing a flag on a block with no flags yet leaves the flags at zero."""
    ext = CompressedReportingExt(block_number=2)
    ext.clear_status_flag(CREBFlags.RECV_REPORT_REQ)

    assert ext.status_report_flags == CREBFlags(0)


def test_compressed_report_clear_status_flag_keeps_other_bits() -> None:
    """Clearing one status flag leaves the other set flags intact."""
    ext = CompressedReportingExt(block_number=2)
    ext.set_status_flag(CREBFlags.RECV_REPORT_REQ)
    ext.set_status_flag(CREBFlags.DELIV_REPORT_REQ)
    ext.clear_status_flag(CREBFlags.RECV_REPORT_REQ)

    assert ext.status_report_flags == CREBFlags.DELIV_REPORT_REQ


def test_compressed_report_unset_eids_read_as_none() -> None:
    """Source and report-to EIDs that were never set read back as None."""
    ext = CompressedReportingExt(block_number=2)

    assert ext.block_src_admin_eid is None
    assert ext.report_to_eid is None
