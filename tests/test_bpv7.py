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
 Title: Bespoke BPv7 test suite for bpv7.py
 Author: Nate Richard
 Modified: 07/13/2026
 Company: JPL
 Date:   01/14/2026

 File: test_bpv7
 Description:
           Tests to verify functionality of bpv7 classes & functions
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

import re
import warnings

import cbor2
import pytest
from hypothesis import given
from hypothesis import strategies as st
from strategies import st_data, st_eid

from bespokebpv7 import (
    BlockType,
    BPv7,
    BundleFlags,
    CRCType,
    format_eid,
    parse_eid_string,
)
from bespokebpv7.admin_records import CompressedReportSignal
from bespokebpv7.block_enum import AdminRecordType, BlockFlags
from bespokebpv7.blocks import CanonicalBlock, CanonicalBlockInit, PrimaryBlock
from bespokebpv7.bundle_params import (
    BundleFragmentation,
)
from bespokebpv7.ext_functions import BundleAgeExt
from bespokebpv7.utils import bundle_converter


# ==========================================
# Tests for bespokebpv7/bpv7.py (Integration)
# ==========================================
def test_bpv7_structure() -> None:
    """Verify bundle display works."""
    bundle = BPv7()
    assert str(bundle)
    assert "BPv7 BUNDLE SUMMARY" in str(bundle)
    assert repr(bundle).startswith("BPv7")


def test_bpv7_add_blocks() -> None:
    """Verify adding blocks works correctly."""
    age = 500
    bundle = BPv7()
    bundle.add_payload_block(b"payload")
    block_parms: CanonicalBlockInit = {"block_type": BlockType.BUNDLE_AGE}
    bundle.add_canonical_block(block_parms, cbor2.dumps(age))

    assert BlockType.PAYLOAD_BLOCK in bundle.blocks
    assert BlockType.BUNDLE_AGE in bundle.blocks

    p_blk = bundle.get_block_by_type(BlockType.PAYLOAD_BLOCK)
    assert isinstance(p_blk, CanonicalBlock)

    a_blk = bundle.get_block_by_type(BlockType.BUNDLE_AGE)
    assert isinstance(a_blk, BundleAgeExt)
    assert a_blk.age == age

    # Verify returns None on non-existing block
    no_blk = bundle.get_block_by_type(BlockType.BCB)
    assert no_blk is None


@given(st_eid, st_eid, st_data)
def test_bpv7_pack_unpack_roundtrip(src: str, dst: str, payload: bytes) -> None:
    """Full serialization round trip."""
    expected_src = format_eid(parse_eid_string(src))
    expected_dest = format_eid(parse_eid_string(dst))

    age = 300
    b1 = BPv7()
    b1.primary_block.route.source_eid = src
    b1.primary_block.route.dest_eid = dst
    b1.primary_block.set_creation(1000, 0)

    b1.add_payload_block(payload)
    block_parms: CanonicalBlockInit = {"block_type": BlockType.BUNDLE_AGE}
    b1.add_canonical_block(block_parms, cbor2.dumps(age))
    raw_bytes = bytes(b1)

    b2 = BPv7(raw_bytes)
    assert b2.primary_block.route.source_eid == expected_src
    assert b2.primary_block.route.dest_eid == expected_dest

    p_blk = b2.get_block_by_type(BlockType.PAYLOAD_BLOCK)
    assert p_blk
    assert p_blk.data == payload

    bae_blk = b2.get_block_by_type(BlockType.BUNDLE_AGE)
    assert isinstance(bae_blk, BundleAgeExt)
    assert bae_blk.age == age


@given(st.integers(min_value=1, max_value=200), st.integers(min_value=1, max_value=200))
def test_add_canonical_block_replaces_existing(first_age: int, second_age: int) -> None:
    """Calling add_canonical_block twice for the same type replaces the block,
    warns, and preserves the first block in duplicate_blocks.
    """
    bundle = BPv7()
    block_parms: CanonicalBlockInit = {"block_type": BlockType.BUNDLE_AGE}
    bundle.add_canonical_block(block_parms, cbor2.dumps(first_age))
    first = bundle.get_block_by_type(BlockType.BUNDLE_AGE)

    with pytest.warns(UserWarning, match="Duplicate canonical block type"):
        bundle.add_canonical_block(block_parms, cbor2.dumps(second_age))

    second = bundle.get_block_by_type(BlockType.BUNDLE_AGE)
    assert isinstance(second, BundleAgeExt)
    assert second.age == second_age
    assert bundle.duplicate_blocks[BlockType.BUNDLE_AGE] == [first]


def test_add_payload_block_replaces_existing() -> None:
    """Calling add_payload_block twice replaces the payload, warns, and
    preserves the first payload block in duplicate_blocks.
    """
    bundle = BPv7()
    bundle.add_payload_block(b"first")
    first = bundle.get_block_by_type(BlockType.PAYLOAD_BLOCK)

    with pytest.warns(UserWarning, match="Duplicate canonical block type"):
        bundle.add_payload_block(b"second")

    second = bundle.get_block_by_type(BlockType.PAYLOAD_BLOCK)
    assert second is not None
    assert second.data == b"second"
    assert bundle.duplicate_blocks[BlockType.PAYLOAD_BLOCK] == [first]
    # Payload block ordering invariant is unchanged.
    assert list(bundle.blocks.keys())[-1] == BlockType.PAYLOAD_BLOCK


@given(st.integers(min_value=1, max_value=200), st.integers(min_value=1, max_value=200))
def test_bpv7_unpack_preserves_duplicate_block_type(
    first_age: int, second_age: int
) -> None:
    """Unpacking a wire-format bundle with two canonical blocks of the same
    BlockType must not raise (non-compliant bundles remain parseable), and
    the overwritten block's data is recoverable via duplicate_blocks.
    """
    primary = PrimaryBlock()
    primary.route.source_eid = "ipn:2.1"
    primary.route.dest_eid = "ipn:3.1"
    primary.set_creation(1000, 0)
    primary_list = bundle_converter.unstructure(primary)

    first_data = cbor2.dumps(first_age)
    second_data = cbor2.dumps(second_age)
    cb1 = [int(BlockType.BUNDLE_AGE), 1, 0, int(CRCType.NONE), first_data]
    cb2 = [int(BlockType.BUNDLE_AGE), 2, 0, int(CRCType.NONE), second_data]
    payload_cb = [int(BlockType.PAYLOAD_BLOCK), 3, 0, int(CRCType.NONE), b"payload"]

    raw = cbor2.dumps([primary_list, cb1, cb2, payload_cb])

    with pytest.warns(UserWarning, match="Duplicate canonical block type"):
        bundle = BPv7(raw)

    age_blk = bundle.get_block_by_type(BlockType.BUNDLE_AGE)
    assert isinstance(age_blk, BundleAgeExt)
    assert age_blk.age == second_age

    duplicates = bundle.duplicate_blocks[BlockType.BUNDLE_AGE]
    assert len(duplicates) == 1
    assert isinstance(duplicates[0], BundleAgeExt)
    assert duplicates[0].age == first_age


def test_bpv7_unpack_crc_check() -> None:
    """Test that unpacking checks CRC and captures the specific mismatch warning."""
    b1 = BPv7()
    b1.primary_block.crc_type = CRCType.CRC16
    b1.primary_block.update_crc()

    raw = bytes(b1)
    tampered = bytearray(raw)
    tampered[-2] ^= 0xFF

    with pytest.warns(UserWarning, match="Primary Block CRC mismatch!"):
        BPv7(tampered)


@given(stale_crc=st.binary(min_size=2, max_size=2))
def test_update_crc_ignores_stale_crc_value(stale_crc: bytes) -> None:
    """update_crc gives the same CRC for any stale 2-byte value as for the fill."""
    bundle = BPv7()
    pb = bundle.primary_block
    pb.crc_type = CRCType.CRC16
    pb.crc = CRCType.CRC16.fill_value
    pb.update_crc()
    expected = pb.crc

    pb.crc = stale_crc
    pb.update_crc()
    assert pb.crc == expected


def test_unpack_crc_verification_unchanged() -> None:
    """A valid CRC16 primary block unpacks without a mismatch warning."""
    bundle = BPv7()
    bundle.primary_block.crc_type = CRCType.CRC16
    bundle.primary_block.update_crc()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        BPv7(bytes(bundle))

    assert not [w for w in caught if "CRC mismatch" in str(w.message)]


def test_unpack_decode_errors() -> None:
    """Test robustness against bad data."""
    with pytest.raises(ValueError, match="CBOR decoding issue"):
        # Unclosed indefinite array
        BPv7(b"\x9f\x01\x00\x00")


def test_bpv7_crc_setting() -> None:
    """Test setting CRC type for payload and canonical blocks."""
    bundle = BPv7()

    payload_data = b"payload_with_crc"
    bundle.add_payload_block(payload_data, crc_type=CRCType.CRC16)

    p_blk = bundle.get_block_by_type(BlockType.PAYLOAD_BLOCK)
    assert p_blk
    assert p_blk.crc_type == CRCType.CRC16
    assert p_blk.crc is not None
    assert len(p_blk.crc) == len(CRCType.CRC16.fill_value)

    age_data = cbor2.dumps(100)
    block_parms: CanonicalBlockInit = {
        "block_type": BlockType.BUNDLE_AGE,
        "block_num": 88,
        "crc_type": CRCType.CRC32,
    }
    bundle.add_canonical_block(block_parms, age_data)

    a_blk = bundle.get_block_by_type(BlockType.BUNDLE_AGE)
    assert a_blk
    assert a_blk.crc_type == CRCType.CRC32
    assert a_blk.crc is not None
    assert len(a_blk.crc) == len(CRCType.CRC32.fill_value)


def test_fragmentation_settings() -> None:
    """Test that fragmentation fields are handled correctly based on flags.

    Raises:
        ValueError: If there is an issue defining fragmentation.

    """
    errmsg = "Fragmentation error"
    frag_offset = 1024
    total_adu_len = 5000
    frag = BundleFragmentation(fragment_offset=frag_offset, total_adu_len=total_adu_len)
    pb = PrimaryBlock(fragmentation=frag)
    pb.is_fragment = True

    assert pb.flags & BundleFlags.IS_FRAGMENT

    out_list = bundle_converter.unstructure(pb)
    assert frag_offset in out_list
    assert total_adu_len in out_list

    pb_new = bundle_converter.structure(out_list, PrimaryBlock)
    if not pb_new.fragmentation:
        raise ValueError(errmsg)
    assert pb_new.is_fragment
    assert pb_new.fragmentation.fragment_offset == frag_offset
    assert pb_new.fragmentation.total_adu_len == total_adu_len

    pb.is_fragment = False
    out_list_no_frag = bundle_converter.unstructure(pb)

    assert frag_offset not in out_list_no_frag
    assert total_adu_len not in out_list_no_frag


def test_bpv7_debug_mode(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify that debug mode prints output during parsing."""
    # Create a simple bundle
    b_src = BPv7()
    b_src.add_payload_block(b"test_debug")
    raw_data = bytes(b_src)

    # Unpack with debug=True
    BPv7(raw_data, debug=True)

    # Check stdout for debug messages
    captured = capsys.readouterr()
    assert "received:  9f" in captured.out
    assert "processed: 9f" in captured.out
    assert "header  in" in captured.out


def test_bpv7_unpack_unknown_block_type_in_bundle() -> None:
    """Verify that BPv7.unpack() handles unknown block types by falling
    back to UNKNOWN_BLOCK.
    """
    # Create a bundle with a primary block and one block with an unknown type (999)
    # Primary block structure: [version, flags, crc_type, dest_eid,
    # src_eid, report_to, [time, seq], lifetime]
    pb_list = [7, 0, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    # Unknown block structure: [type, num, flags, crc_type, data]
    unknown_block = [999, 2, 0, 0, b"data"]

    bundle_list = [pb_list, unknown_block]
    raw_bytes = (
        b"\x9f"
        + bundle_converter.dumps(bundle_list[0])
        + bundle_converter.dumps(bundle_list[1])
        + b"\xff"
    )

    bundle = BPv7(raw_bytes)
    # The unknown block should be stored under BlockType.UNKNOWN_BLOCK
    assert BlockType.UNKNOWN_BLOCK in bundle.blocks
    assert bundle.blocks[BlockType.UNKNOWN_BLOCK].data == b"data"


def test_bpv7_unpack_raises_on_empty_bundle_array() -> None:
    """Verify that BPv7.unpack() raises ValueError on empty bundle CBOR array."""
    # 0x9f is start of indefinite array, 0xff is end. Empty array = 9fff
    raw_bytes = b"\x9f\xff"
    with pytest.raises(ValueError, match="Bundle CBOR array is empty"):
        BPv7(raw_bytes)


def test_bpv7_unpack_raises_on_truncated_block_array() -> None:
    """Verify that BPv7.unpack() raises ValueError on truncated block arrays."""
    pb_list = [7, 0, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    # Truncated block: only 4 elements instead of 5
    truncated_block = [1, 2, 0, 0]

    bundle_list = [pb_list, truncated_block]
    raw_bytes = (
        b"\x9f"
        + bundle_converter.dumps(bundle_list[0])
        + bundle_converter.dumps(bundle_list[1])
        + b"\xff"
    )

    with pytest.raises(ValueError, match="Canonical block CBOR array too short"):
        BPv7(raw_bytes)


def test_bpv7_unpack_error_names_block_index() -> None:
    """A malformed canonical block error names its bundle array index."""
    pb_list = [7, 0, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    truncated_block = [1, 2, 0, 0]
    raw_bytes = (
        b"\x9f"
        + bundle_converter.dumps(pb_list)
        + bundle_converter.dumps(truncated_block)
        + b"\xff"
    )

    with pytest.raises(ValueError, match="bundle index 1"):
        BPv7(raw_bytes)


def test_bpv7_unpack_raises_on_truncated_admin_record() -> None:
    """Verify that BPv7.unpack() raises ValueError on truncated admin records in ADU."""
    # Set ADU_IS_ADMIN_RECORD flag (1 << 1 = 2)
    pb_list = [7, 2, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    # In admin mode, if block_type == PAYLOAD_BLOCK, it expects the
    # data field to be a CBOR list and that the list itself is not empty.
    # Payload block structure: [type, num, flags, crc_type, data]
    # Here we make the 'data' field a truncated list [1] (assuming it
    # needs more) or empty []
    truncated_admin_data = cbor2.dumps([])
    admin_block = [1, 2, 0, 0, truncated_admin_data]

    bundle_list = [pb_list, admin_block]
    raw_bytes = (
        b"\x9f"
        + bundle_converter.dumps(bundle_list[0])
        + bundle_converter.dumps(bundle_list[1])
        + b"\xff"
    )

    with pytest.raises(ValueError, match="Admin record CBOR array is empty"):
        BPv7(raw_bytes)


def _bundle_with_admin_payload(admin_data: bytes) -> bytes:
    """Build an indefinite-length bundle whose payload block is an admin record.

    Returns:
        The serialized bundle bytes.

    """
    pb_list = [7, 2, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    admin_block = [1, 2, 0, 0, admin_data]
    return (
        b"\x9f"
        + bundle_converter.dumps(pb_list)
        + bundle_converter.dumps(admin_block)
        + b"\xff"
    )


def _admin_payload_is_rejected(payload: bytes) -> bool:
    """Check whether the admin payload fails to decode as a CBOR array.

    Returns:
        True when decoding fails or does not yield a list, False otherwise.

    """
    try:
        bundle_converter.loads(payload, list)
    except (cbor2.CBORDecodeError, TypeError):
        return True
    return False


@given(
    item=st.one_of(
        st.integers(),
        st.text(),
        st.binary(),
        st.dictionaries(st.text(), st.integers(), max_size=3),
    )
)
def test_bpv7_unpack_wraps_non_array_admin_payload(item: object) -> None:
    """Any CBOR item that is not an array raises ValueError, not a decode error."""
    with pytest.raises(ValueError, match="Admin record payload is not a CBOR array"):
        BPv7(_bundle_with_admin_payload(cbor2.dumps(item)))


@given(admin_data=st.binary(max_size=32).filter(_admin_payload_is_rejected))
def test_bpv7_unpack_wraps_undecodable_admin_payload(admin_data: bytes) -> None:
    """Admin payload bytes that do not decode to an array raise ValueError."""
    with pytest.raises(ValueError, match="Admin record payload is not a CBOR array"):
        BPv7(_bundle_with_admin_payload(admin_data))


_PB_LIST = [7, 0, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]


@pytest.mark.parametrize(
    ("bundle_item", "message"),
    [
        (5, "Bundle CBOR item is not an array"),
        ([5], "Primary block CBOR item is not an array"),
        ([[7, 0, 0]], "Primary block CBOR array too short"),
        ([[*_PB_LIST[:6], 1000, 100]], "creation timestamp must be a 2-element array"),
        (
            [_PB_LIST, 7],
            (
                r"Canonical block at bundle index 1: "
                r"Canonical block CBOR item is not an array"
            ),
        ),
    ],
)
def test_bpv7_unpack_raises_error_on_malformed_shapes(
    bundle_item: object, message: str
) -> None:
    """Verify malformed shapes raise ValueError, with block-index context for blocks."""
    with pytest.raises(ValueError, match=message):
        BPv7(bundle_converter.dumps(bundle_item))


@given(item=st.one_of(st.text(), st.binary(), st.integers()))
def test_bpv7_unpack_wraps_non_array_canonical_block(item: object) -> None:
    """Any non-array canonical block item raises ValueError with block-index context."""
    pattern = (
        r"Canonical block at bundle index 1: Canonical block CBOR item is not an array"
    )
    with pytest.raises(ValueError, match=pattern):
        BPv7(bundle_converter.dumps([_PB_LIST, item]))


def test_bpv7_unpack_wraps_wrong_typed_eid_in_primary_block() -> None:
    """A non-list, non-string EID raises ValueError naming the root cause."""
    pb_list = [7, 2, 0, 5, [1, "src"], [1, "report"], [1000, 0], 100]
    pattern = re.escape("Primary block CBOR item is not an array: ") + re.escape(
        "EID must be a string or a list"
    )
    with pytest.raises(ValueError, match=pattern):
        BPv7(bundle_converter.dumps([pb_list]))


def test_bpv7_unpack_raises_on_truncated_fragment_fields() -> None:
    """Verify that a fragmented primary block without fragment fields raises."""
    # IS_FRAGMENT flag (1 << 0 = 1), but no offset/total ADU length follow
    pb_list = [7, 1, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    with pytest.raises(
        ValueError, match="Fragmented primary block CBOR array too short"
    ):
        BPv7(bundle_converter.dumps([pb_list]))


def test_bpv7_unpack_wraps_block_field_type_errors() -> None:
    """A block field with the wrong CBOR type raises ValueError, not TypeError."""
    pb_list = [7, 0, 0, [1, "dest"], [1, "src"], [1, "report"], [1000, 0], 100]
    bad_block = [1, [1, 2], 0, 0, b"payload"]
    raw_bytes = (
        b"\x9f"
        + bundle_converter.dumps(pb_list)
        + bundle_converter.dumps(bad_block)
        + b"\xff"
    )

    with pytest.raises(ValueError, match="malformed field types"):
        BPv7(raw_bytes)


def test_bytes_uses_raw_primary_override() -> None:
    """A raw primary override is emitted verbatim inside the indefinite array."""
    bundle = BPv7()
    bundle.primary_block.raw_override = b"\x88RAWPRIMARY"

    assert bytes(bundle) == b"\x9f\x88RAWPRIMARY\xff"


@given(payload=st.binary(max_size=256))
def test_len_matches_serialized_length(payload: bytes) -> None:
    """len() reports the size of the serialized bundle for any payload."""
    bundle = BPv7()
    bundle.add_payload_block(payload)

    assert len(bundle) == len(bytes(bundle))


@given(flag=st.sampled_from(list(BlockFlags)))
def test_add_payload_block_keeps_nonzero_flags(flag: BlockFlags) -> None:
    """Each defined non-empty payload block flag is stored on the payload block."""
    bundle = BPv7()
    bundle.add_payload_block(b"hello", flags=flag)

    assert int(bundle.blocks[BlockType.PAYLOAD_BLOCK].flags) == int(flag)


@given(flag=st.sampled_from(list(BlockFlags)))
def test_add_canonical_block_uses_supplied_flags(flag: BlockFlags) -> None:
    """Each defined block_flags value is applied to the added canonical block."""
    bundle = BPv7()
    bundle.add_canonical_block(
        {"block_type": BlockType.HOP_COUNT, "block_flags": flag},
        cbor2.dumps([16, 0]),
    )

    assert int(bundle.blocks[BlockType.HOP_COUNT].flags) == int(flag)


def test_resolve_block_class_selects_admin_record_by_type() -> None:
    """An admin-record payload resolves to the class registered for its record type."""
    bundle = BPv7()
    bundle.primary_block.adu_is_admin = True
    exts = [
        None,
        None,
        None,
        None,
        cbor2.dumps([int(AdminRecordType.COMPRESSED_REPORT_SIGNAL), {}]),
    ]

    assert (
        bundle._resolve_block_class(exts, BlockType.PAYLOAD_BLOCK)
        is CompressedReportSignal
    )
