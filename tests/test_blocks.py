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
 Title: Bespoke BPv7 test suite for blocks.py
 Author: Nate Richard
 Modified: 07/13/2026
 Company: JPL
 Date:   01/27/2026

 File: test_blocks
 Description:
           Tests to verify functionality of blocks classes & functions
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
from strategies import st_eid

from bespokebpv7 import (
    BlockFlags,
    BlockType,
    BPv7,
    BundleFlags,
    format_eid,
    parse_eid_string,
)
from bespokebpv7.block_enum import CRCType
from bespokebpv7.blocks import (
    BaseBlock,
    CanonicalBlock,
    CanonicalBlockInit,
    ExtensionBlocks,
    PrimaryBlock,
)
from bespokebpv7.bundle_params import BundleRoute
from bespokebpv7.utils import bundle_converter


@given(st_eid, st_eid, st.integers(min_value=0, max_value=100))
def test_primary_block_serialization_roundtrip(
    src: str, dst: str, lifetime: int
) -> None:
    """Verify primary block encodes and decodes correctly."""
    expected_src = format_eid(parse_eid_string(src))
    expected_dest = format_eid(parse_eid_string(dst))

    pb = PrimaryBlock()
    pb.route.source_eid = src
    pb.route.dest_eid = dst
    pb.life.lifetime = lifetime

    serialized_list = bundle_converter.unstructure(pb)

    pb_new = bundle_converter.structure(serialized_list, PrimaryBlock)

    assert pb_new.route.source_eid == expected_src
    assert pb_new.route.dest_eid == expected_dest
    assert pb_new.life.lifetime == lifetime


def test_primary_block_flags() -> None:
    """Verify Primary block flags are set correctly."""
    pb = PrimaryBlock()
    assert not pb.is_fragment

    pb.is_fragment = True
    assert pb.flags & BundleFlags.IS_FRAGMENT
    assert pb.is_fragment

    pb.is_fragment = False
    assert not pb.is_fragment


def test_primary_block_creation_time() -> None:
    """Verify primary block creation time works."""
    btimestamp = 12345
    bseq = 1
    pb = PrimaryBlock()

    pb.set_creation(btimestamp, bseq)
    assert pb.life.timestamp_ms == btimestamp
    assert pb.life.sequence == bseq

    pb.set_creation()
    assert pb.life.timestamp_ms > 0

    # 0 means "no accurate clock" (RFC 9171 4.2.7), not "use the current time"
    pb.set_creation(0, bseq)
    assert pb.life.timestamp_ms == 0
    assert pb.life.sequence == bseq


def test_canonical_block_logic() -> None:
    """Verify canonical block creation"""
    cb = CanonicalBlock()
    cb.block_type = BlockType.UNKNOWN_BLOCK
    cb.data = b"some_data"

    assert cb.block_type == BlockType.UNKNOWN_BLOCK

    cb.delete_bundle = True
    assert cb.flags & BlockFlags.DELETE_BUNDLE

    out_list = bundle_converter.unstructure(cb)
    assert out_list[0] == int(BlockType.UNKNOWN_BLOCK)
    assert out_list[4] == b"some_data"


def test_primary_block_additional_flags() -> None:
    """Verify all PrimaryBlock flag properties toggle correctly."""
    pb = PrimaryBlock()

    # Test toggling individual flags
    flags_to_test = [
        ("adu_is_admin", BundleFlags.ADU_IS_ADMIN_RECORD),
        ("no_fragment", BundleFlags.DO_NOT_FRAGMENT),
        ("ack_requested", BundleFlags.ACK_REQUESTED),
        ("status_time", BundleFlags.STATUS_TIME),
        ("deliv_report", BundleFlags.STATUS_REPORT_DELIV),
        ("fwd_report", BundleFlags.STATUS_REPORT_FWD),
        ("recv_report", BundleFlags.STATUS_REPORT_RECV),
        ("del_report", BundleFlags.STATUS_REPORT_DEL),
    ]

    for prop_name, flag_enum in flags_to_test:
        # Should be False by default
        assert not getattr(pb, prop_name)
        assert not pb.flags & flag_enum

        # Set True
        setattr(pb, prop_name, True)
        assert getattr(pb, prop_name)
        assert pb.flags & flag_enum

        # Set False
        setattr(pb, prop_name, False)
        assert not getattr(pb, prop_name)
        assert not pb.flags & flag_enum


def test_canonical_block_additional_flags() -> None:
    """Verify all CanonicalBlock flag properties toggle correctly."""
    cb = CanonicalBlock()

    flags_to_test = [
        ("replica_fragment", BlockFlags.REPLICATE_FRAGMENT),
        ("status_report", BlockFlags.STATUS_BUNDLE),
        ("delete_bundle", BlockFlags.DELETE_BUNDLE),
        ("discard_block", BlockFlags.DISCARD_BLOCK),
    ]

    for prop_name, flag_enum in flags_to_test:
        assert not getattr(cb, prop_name)

        setattr(cb, prop_name, True)
        assert getattr(cb, prop_name)
        assert cb.flags & flag_enum

        setattr(cb, prop_name, False)
        assert not getattr(cb, prop_name)


def test_extension_blocks_ordering() -> None:
    """Verify that adding a block after Payload block moves Payload to the end."""
    bundle = BPv7()

    bundle.add_payload_block(b"payload")

    hcb_parms: CanonicalBlockInit = {"block_type": BlockType.HOP_COUNT}
    bundle.add_canonical_block(hcb_parms, cbor2.dumps([10, 5]))

    keys = list(bundle.blocks.keys())
    assert keys[-1] == BlockType.PAYLOAD_BLOCK
    assert BlockType.HOP_COUNT in keys

    raw = bytes(bundle)
    decoded = cbor2.loads(raw)
    assert decoded[1][0] == int(BlockType.HOP_COUNT)
    assert decoded[2][0] == int(BlockType.PAYLOAD_BLOCK)


def test_canonical_block_unknown_block_type_falls_back() -> None:
    """Verify that CanonicalBlock.structure() handles unknown block types by
    falling back to UNKNOWN_BLOCK.
    """
    # Use a block type value that is NOT in BlockType enum
    unknown_type_val = 999
    data = [unknown_type_val, 2, 0, 0, b"data"]

    cb = bundle_converter.structure(data, CanonicalBlock)
    assert cb.block_type == BlockType.UNKNOWN_BLOCK


def test_canonical_block_structure_raises_on_truncated_list() -> None:
    """Verify that CanonicalBlock.structure() raises ValueError on
    truncated CBOR lists.
    """
    # Canonical block needs at least 5 elements: type, num, flags, crc_type, data
    # Try with 4 elements
    truncated_data = [1, 2, 0, 0]

    with pytest.raises(ValueError, match="Canonical block CBOR array too short"):
        bundle_converter.structure(truncated_data, CanonicalBlock)


def _make_canonical_block(data: bytes) -> CanonicalBlock:
    cb = CanonicalBlock()
    cb.block_type = BlockType.HOP_COUNT
    cb.data = data
    return cb


def test_extension_blocks_warns_and_preserves_on_duplicate_key() -> None:
    """Reassigning an existing BlockType key warns and preserves the old block."""
    blocks = ExtensionBlocks()
    first = _make_canonical_block(b"first")
    second = _make_canonical_block(b"second")

    blocks[BlockType.HOP_COUNT] = first
    assert blocks.duplicate_blocks == {}

    with pytest.warns(UserWarning, match="Duplicate canonical block type"):
        blocks[BlockType.HOP_COUNT] = second

    assert blocks[BlockType.HOP_COUNT] is second
    assert blocks.duplicate_blocks[BlockType.HOP_COUNT] == [first]


def test_extension_blocks_duplicate_blocks_accumulate() -> None:
    """A third collision for the same key appends rather than replacing."""
    blocks = ExtensionBlocks()
    first = _make_canonical_block(b"first")
    second = _make_canonical_block(b"second")
    third = _make_canonical_block(b"third")

    blocks[BlockType.HOP_COUNT] = first
    with pytest.warns(UserWarning, match="Duplicate canonical block type"):
        blocks[BlockType.HOP_COUNT] = second
    with pytest.warns(UserWarning, match="Duplicate canonical block type"):
        blocks[BlockType.HOP_COUNT] = third

    assert blocks[BlockType.HOP_COUNT] is third
    assert blocks.duplicate_blocks[BlockType.HOP_COUNT] == [first, second]


EID_ATTRS = [
    ("source_eid", "source_eid"),
    ("dest_eid", "dest_eid"),
    ("report_to", "report_to_eid"),
]


@pytest.mark.parametrize(("attr", "_keyword"), EID_ATTRS)
def test_route_setter_does_not_alias_the_callers_list(attr: str, _keyword: str) -> None:
    """A list given to an EID setter is copied, so later edits do not leak in."""
    route = BundleRoute()
    eid: list[Any] = [2, [0, 3, 1]]
    setattr(route, attr, eid)
    assert getattr(route, attr) == "ipn:3.1"

    eid[1][1] = 99  # mutate the nested list the caller still holds
    eid.append("extra")
    assert getattr(route, attr) == "ipn:3.1"


def test_route_setter_does_not_alias_a_dtn_list() -> None:
    """The same holds for a dtn EID, whose ssp is a string inside the list."""
    route = BundleRoute()
    eid: list[Any] = [1, "//node/service"]
    route.dest_eid = eid
    eid[1] = "//changed"
    assert route.dest_eid == "dtn://node/service"


@pytest.mark.parametrize(("attr", "keyword"), EID_ATTRS)
def test_route_constructor_does_not_alias_the_callers_list(
    attr: str, keyword: str
) -> None:
    """A list passed to the constructor is copied as well."""
    eid: list[Any] = [2, [0, 3, 1]]
    route = BundleRoute(**{keyword: eid})
    eid[1][1] = 99
    assert getattr(route, attr) == "ipn:3.1"


def test_parse_eid_string_returns_an_independent_list() -> None:
    """parse_eid_string must not hand back the list it was given."""
    eid: list[Any] = [2, [0, 3, 1]]
    parsed = parse_eid_string(eid)
    assert parsed == eid
    eid[1][1] = 99
    assert parsed == [2, [0, 3, 1]]


def test_route_setter_still_accepts_strings() -> None:
    """Strings are still parsed as before."""
    route = BundleRoute()
    route.source_eid = "ipn:2.7"
    assert route.source_eid == "ipn:2.7"


def test_base_block_update_crc_without_crc_type_keeps_crc() -> None:
    """update_crc does nothing when the block has no CRC type."""
    block = BaseBlock(crc_type=CRCType.NONE, crc=b"\xab")
    block.update_crc()

    assert block.crc == b"\xab"


@given(st.binary(min_size=0, max_size=8))
def test_base_block_update_crc_without_crc_type_keeps_any_crc(crc: bytes) -> None:
    """For any stored CRC value, update_crc leaves it unchanged when CRC is NONE."""
    block = BaseBlock(crc_type=CRCType.NONE, crc=crc)
    block.update_crc()

    assert block.crc == crc


def test_canonical_block_unstructure_encodes_non_bytes_data() -> None:
    """A non-bytes data value is CBOR-encoded when the block is unstructured."""
    block = CanonicalBlock(block_number=2, data=b"")
    # Deliberate V&V: the declared type is bytes; a structured value must still encode.
    block.data = [1, "two"]  # type: ignore[assignment]
    wire = bundle_converter.unstructure(block)

    assert wire[4] == cbor2.dumps([1, "two"])


def test_canonical_block_unstructure_appends_crc_when_set() -> None:
    """A CRC-protected block's unstructured form ends with its CRC value."""
    block = CanonicalBlock(block_number=2, data=b"payload", crc_type=CRCType.CRC16)
    block.update_crc()
    wire = bundle_converter.unstructure(block)

    assert len(wire) == 6  # ruff: ignore[magic-value-comparison]
    assert wire[-1] == block.crc


def test_primary_block_list_override_is_returned_verbatim() -> None:
    """A primary block list override replaces the computed field layout."""
    override = [7, 0, 0, [1, 0], [1, 1], [1, 2], [0, 0], 1000]
    block = PrimaryBlock(list_override=override)

    assert bundle_converter.unstructure(block) == override


def test_primary_block_extra_elements_are_appended() -> None:
    """Extra elements are appended after the standard primary block fields."""
    block = PrimaryBlock(extra_elements=[b"extra-1", 42])
    wire = bundle_converter.unstructure(block)

    assert wire[-2:] == [b"extra-1", 42]


def test_block_type_missing_hook_rejects_booleans() -> None:
    """BlockType._missing_ does not map booleans to UNKNOWN_BLOCK."""
    assert BlockType._missing_(True) is None  # ruff: ignore[unnecessary-dunder-call, boolean-positional-value-in-call]
    assert BlockType._missing_(False) is None  # ruff: ignore[unnecessary-dunder-call, boolean-positional-value-in-call]


_DEFINED_BLOCK_TYPE_VALUES = {member.value for member in BlockType}


@given(st.integers().filter(lambda n: n not in _DEFINED_BLOCK_TYPE_VALUES))
def test_block_type_missing_non_bool_property(value: int) -> None:
    """Any non-bool integer outside the defined block types maps to UNKNOWN_BLOCK."""
    assert BlockType._missing_(value) is BlockType.UNKNOWN_BLOCK  # ruff: ignore[unnecessary-dunder-call]


def test_block_type_missing_hook_maps_unknown_integers() -> None:
    """BlockType._missing_ maps an unrecognized integer to UNKNOWN_BLOCK."""
    assert BlockType._missing_(999) is BlockType.UNKNOWN_BLOCK  # ruff: ignore[unnecessary-dunder-call]


@given(st.integers(min_value=0, max_value=2**31 - 1))
def test_block_type_missing_non_bool_property(value: int) -> None:
    """Any non-bool integer absent from BlockType maps to UNKNOWN_BLOCK.

    The booleans are excluded by the other test: ``True`` and ``False`` are
    ints, so the _missing_ hook must reject them rather than map them here.
    """
    if value in BlockType._value2member_map_:
        return
    assert BlockType._missing_(value) is BlockType.UNKNOWN_BLOCK  # ruff: ignore[unnecessary-dunder-call]
