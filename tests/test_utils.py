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
 Title: Bespoke BPv7 test suite for utils.py
 Author: Nate Richard
 Modified: 07/13/2026
 Company: JPL
 Date:   01/27/2026

 File: test_utils
 Description:
           Tests to verify functionality of utils functions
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

import pytest
from hypothesis import given
from hypothesis import strategies as st
from strategies import st_eid

from bespokebpv7 import CRCType
from bespokebpv7.block_enum import SchemeCode
from bespokebpv7.utils import (
    _parse_ipn_list,  # ruff: ignore[import-private-name]
    calculate_crc,
    decode_sdnv,
    encode_sdnv,
    format_eid,
    parse_eid_string,
    unstructure_eid_list,
)


# ==========================================
# Tests for bespokebpv7/utils.py
# ==========================================
@given(st_eid)
def test_eid_structural_roundtrip(eid_str: str) -> None:
    """Test that parsing a formatted EID matches the original internal structure."""
    initial_parsed = parse_eid_string(eid_str)
    formatted_str = format_eid(initial_parsed)
    second_parsed = parse_eid_string(formatted_str)

    assert initial_parsed == second_parsed


def test_parse_eid_defaults() -> None:
    """Test parsing edge cases."""
    parsed = parse_eid_string("node1")
    assert parsed == [int(SchemeCode.DTN), "node1"]

    parsed_none = parse_eid_string("dtn:none")
    assert parsed_none == [int(SchemeCode.DTN), 0]

    parsed_0 = parse_eid_string("dtn:0")
    assert parsed_0 == [int(SchemeCode.DTN), 0]


def test_parse_ipn_eid() -> None:
    """Verify parsing of the IPN scheme."""
    # Standard default allocator
    assert parse_eid_string("ipn:1.2") == [int(SchemeCode.IPN), [0, 1, 2]]

    # Explicit non-default allocator
    assert parse_eid_string("ipn:977000.100.1") == [
        int(SchemeCode.IPN),
        [977000, 100, 1],
    ]

    # LocalNode shorthand
    assert parse_eid_string("ipn:!.7") == [int(SchemeCode.IPN), [0, 4294967295, 7]]

    # Unpacking FQNN from 2-element CBOR lists
    fqnn = (977000 << 32) | 100
    assert parse_eid_string([int(SchemeCode.IPN), [fqnn, 1]]) == [
        int(SchemeCode.IPN),
        [977000, 100, 1],
    ]

    # Invalid formats
    with pytest.raises(ValueError, match=r"Invalid ipn URI format."):
        parse_eid_string("ipn:1")


def test_format_ipn_eid() -> None:
    """Verify formatting of the IPN scheme."""
    # Standard default allocator
    assert format_eid([int(SchemeCode.IPN), [0, 1, 2]]) == "ipn:1.2"

    # Explicit non-default allocator
    assert format_eid([int(SchemeCode.IPN), [977000, 100, 1]]) == "ipn:977000.100.1"

    # LocalNode shorthand
    assert format_eid([int(SchemeCode.IPN), [0, 4294967295, 7]]) == "ipn:!.7"

    # Formatting from 2-element CBOR lists directly
    fqnn = (977000 << 32) | 100
    assert format_eid([int(SchemeCode.IPN), [fqnn, 1]]) == "ipn:977000.100.1"


def test_unstructure_eid_list() -> None:
    """Verify the custom cattrs hook correctly handles FQNN packing."""
    # Default allocator packs into 2 elements
    # FQNN for allocator 0, node 1 is just 1
    assert unstructure_eid_list([int(SchemeCode.IPN), [0, 1, 2]]) == [
        int(SchemeCode.IPN),
        [1, 2],
    ]

    # Non-default allocator stays as 3 elements
    assert unstructure_eid_list([int(SchemeCode.IPN), [977000, 100, 1]]) == [
        int(SchemeCode.IPN),
        [977000, 100, 1],
    ]

    # Non-IPN lists should be passed through normally
    assert unstructure_eid_list([int(SchemeCode.DTN), "node1"]) == [
        int(SchemeCode.DTN),
        "node1",
    ]


def test_calculate_crc() -> None:
    """Test CRC calculation."""
    data = [1, 2, b""]

    crc16 = calculate_crc(data, CRCType.CRC16)
    assert crc16
    assert len(crc16) == len(CRCType.CRC16.fill_value)

    crc32 = calculate_crc(data, CRCType.CRC32)
    assert crc32
    assert len(crc32) == len(CRCType.CRC32.fill_value)


@pytest.mark.parametrize("crc_type", [CRCType.CRC16, CRCType.CRC32])
@given(stale_crc=st.binary(max_size=8))
def test_calculate_crc_uses_fill_value(crc_type: CRCType, stale_crc: bytes) -> None:
    """Hash the CRC field as its null fill, ignoring any stale value."""
    stale = [1, 2, stale_crc]
    filled = [1, 2, crc_type.fill_value]
    assert calculate_crc(stale, crc_type) == calculate_crc(filled, crc_type)


# ==========================================
# Tests for SDNV Utilities
# ==========================================
@given(st.integers(min_value=0, max_value=2**64 - 1))
def test_sdnv_roundtrip(value: int) -> None:
    """Verify that an integer can be encoded to and decoded from an SDNV."""
    encoded_bytes = encode_sdnv(value)

    assert isinstance(encoded_bytes, bytes)
    assert len(encoded_bytes) > 0

    assert (encoded_bytes[-1] & 0x80) == 0

    decoded_value, bytes_consumed = decode_sdnv(encoded_bytes)

    assert decoded_value == value
    assert bytes_consumed == len(encoded_bytes)


def test_sdnv_negative_value() -> None:
    """Verify that negative values raise a ValueError during encoding."""
    with pytest.raises(ValueError, match=r"SDNVs cannot encode negative integers."):
        encode_sdnv(-1)


def test_sdnv_incomplete_buffer() -> None:
    """Verify that a truncated SDNV buffer raises a ValueError."""
    bad_data = b"\x81\x82\x83"
    with pytest.raises(
        ValueError, match=r"Incomplete SDNV data: missing terminal byte."
    ):
        decode_sdnv(bad_data)


def test_decode_sdnv_rejects_overlong_sdnv() -> None:
    """Verify that an SDNV with more than 10 bytes raises a ValueError."""
    # MSB=1 repeated 11 times means no terminal byte within 10 bytes
    overlong_bytes = b"\x80" * 11
    with pytest.raises(ValueError, match=r"exceeds maximum encodable length"):
        decode_sdnv(overlong_bytes)


def test_parse_ipn_null_uri() -> None:
    """Verify that Null IPN URIs are treated as the Null EID (dtn:none)."""
    # RFC 9758: ipn:0.0.<nonzero> is a Null URI
    assert parse_eid_string("ipn:0.0.1") == [int(SchemeCode.DTN), 0]
    assert parse_eid_string("ipn:0.0.12345") == [int(SchemeCode.DTN), 0]

    # Case with 2-element CBOR input (FQNN=0)
    assert parse_eid_string([int(SchemeCode.IPN), [0, 1]]) == [int(SchemeCode.DTN), 0]


def test_parse_eid_string_rejects_empty_list() -> None:
    """An empty EID list is rejected; this boundary case is kept as an example."""
    with pytest.raises(ValueError, match="EID list is empty"):
        parse_eid_string([])


@given(
    too_large=st.integers(min_value=2**32, max_value=2**40),
    other=st.integers(min_value=0, max_value=2**32 - 1),
    service=st.integers(min_value=1, max_value=2**32 - 1),
    position=st.integers(min_value=0, max_value=1),
)
def test_parse_eid_string_rejects_out_of_range_allocator_or_node(
    too_large: int, other: int, service: int, position: int
) -> None:
    """An allocator or node at or above 2**32 is rejected in string and list forms."""
    # position 0 places the oversized value in the allocator slot,
    # position 1 in the node slot of the 3-part ipn form.
    parts = [other, other, service]
    parts[position] = too_large
    allocator, node, svc = parts

    with pytest.raises(ValueError, match="fit in 32 bits"):
        parse_eid_string(f"ipn:{allocator}.{node}.{svc}")
    with pytest.raises(ValueError, match="fit in 32 bits"):
        parse_eid_string([int(SchemeCode.IPN), [allocator, node, svc]])


@given(
    bad_eid=st.one_of(
        st.integers(),
        st.none(),
        st.floats(allow_nan=False),
        st.binary(),
        st.tuples(st.integers()),
        st.dictionaries(st.text(), st.integers(), max_size=2),
    )
)
def test_parse_eid_string_rejects_non_string_non_list(bad_eid: object) -> None:
    """Non-string, non-list input raises TypeError."""
    with pytest.raises(TypeError, match="must be a string or a list"):
        parse_eid_string(bad_eid)  # type: ignore[arg-type]


def test_calculate_crc_without_algorithm_returns_none() -> None:
    """CRCType.NONE has no CRC algorithm, so calculate_crc returns None."""
    assert calculate_crc([1, 0, 0, 0, b""], CRCType.NONE) is None


def test_parse_eid_string_ipn_list_with_non_list_ssp_is_copied() -> None:
    """An IPN list whose SSP is not a list is returned as an unchanged copy."""
    eid = [SchemeCode.IPN, 5]
    parsed = parse_eid_string(eid)

    assert parsed == [SchemeCode.IPN, 5]
    assert parsed is not eid


def test_parse_eid_string_ipn_list_with_unexpected_ssp_length_is_copied() -> None:
    """An IPN SSP list that is neither 2 nor 3 items is passed through unchanged."""
    parsed = parse_eid_string([SchemeCode.IPN, [1, 2, 3, 4]])

    assert parsed == [SchemeCode.IPN, [1, 2, 3, 4]]


def test_parse_ipn_list_helper_rejects_empty_list() -> None:
    """The IPN list helper rejects an empty list."""
    with pytest.raises(ValueError, match="EID list is empty"):
        _parse_ipn_list([])
