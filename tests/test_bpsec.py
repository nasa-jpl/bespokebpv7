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
 Title: Bespoke BPv7 test suite for bpsec.py
 Author: Nate Richard
 Modified: 03/10/2026
 Company: JPL
 Date:   01/27/2026

 File: test_bpsec
 Description:
           Tests to verify functionality of bpsec classes & functions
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

import hashlib
import hmac
from typing import Any

import cbor2
import pytest
from hypothesis import example, given
from hypothesis import strategies as st
from strategies import (
    st_aad_scope_flags,
    st_auth_tag,
    st_bib_sha_variant,
    st_crypto_key,
    st_integrity_scope_flags,
    st_security_targets,
)

from bespokebpv7 import BlockType, BPv7
from bespokebpv7.block_enum import (
    AADScopeFlags,
    BCBAESVariant,
    BCBParmEnum,
    BIBParmEnum,
    BIBResultEnum,
    BIBSHAVariant,
    IntegrityScopeFlags,
)
from bespokebpv7.bpsec import BlockConfidentialityBlock, BlockIntegrityBlock
from bespokebpv7.bundle_params import EndpointID
from bespokebpv7.utils import (
    bundle_converter,
    decode_cbor_sequence,
    encode_cbor_sequence,
)


# ==========================================
# Tests for bespokebpv7/bpsec.py
# ==========================================
@given(
    security_targets=st_security_targets,
    sha_variant=st_bib_sha_variant,
    wrapped_key=st_crypto_key,
    hmac_value=st_auth_tag,
    integrity_scope=st_integrity_scope_flags,
)
def test_block_integrity_block_creation(
    security_targets: list[int],
    sha_variant: BIBSHAVariant,
    wrapped_key: bytes,
    hmac_value: bytes,
    integrity_scope: int,
) -> None:
    """Verify BIB creation with generated data."""
    bib = BlockIntegrityBlock()

    assert bib.block_type == BlockType.BIB

    assert bib.security_context_id == 1

    bib.security_targets = security_targets
    bib.set_sha_variant(sha_variant)
    assert len(bib.security_parameters) == 1
    assert bib.security_parameters[0].parm_id == BIBParmEnum.SHA_VARIANT
    assert bib.security_parameters[0].value == sha_variant

    bib.add_wrapped_key(wrapped_key)
    assert bib.security_parameters[1].parm_id == BIBParmEnum.WRAPPED_KEY
    assert bib.security_parameters[1].value == wrapped_key

    bib.add_security_result(hmac_value)
    assert len(bib.security_results) == 1
    assert bib.security_results[0].result_id == BIBResultEnum.EXPECTED_HMAC
    assert bib.security_results[0].value == hmac_value

    bib.add_integrity_scope(integrity_scope)
    assert bib.security_parameters[2].parm_id == BIBParmEnum.INTEGRITY_SCOPE_FLAGS
    assert bib.security_parameters[2].value == integrity_scope

    assert bib.parm_present

    assert [p.parm_id for p in bib.security_parameters] == [
        BIBParmEnum.SHA_VARIANT,
        BIBParmEnum.WRAPPED_KEY,
        BIBParmEnum.INTEGRITY_SCOPE_FLAGS,
    ]

    assert [r.result_id for r in bib.security_results] == [BIBResultEnum.EXPECTED_HMAC]


@given(
    security_targets=st_security_targets,
    sha_variant=st_bib_sha_variant,
    hmac_value=st_auth_tag,
)
def test_bib_roundtrip(
    security_targets: list[int],
    sha_variant: BIBSHAVariant,
    hmac_value: bytes,
) -> None:
    """Verify BIB can structure/unstructure with generated configurations."""
    bib = BlockIntegrityBlock()
    bib.security_targets = security_targets
    bib.set_sha_variant(sha_variant)
    bib.parm_present = True
    bib.add_security_result(hmac_value)

    out_list = bundle_converter.unstructure(bib)
    bib_data_bytes = out_list[4]
    bib_data = decode_cbor_sequence(bib_data_bytes)

    assert bib_data[1] == 1

    bib_new = bundle_converter.structure(out_list, BlockIntegrityBlock)

    assert bib_new.block_type == BlockType.BIB

    assert bib_new.security_context_id == 1

    assert len(bib_new.security_parameters) == 1
    assert len(bib_new.security_results) == 1
    assert bib_new.parm_present

    assert bib_new.security_targets == security_targets
    assert bib_new.security_parameters[0].value == sha_variant
    assert bib_new.security_results[0].value == hmac_value


@given(initial_flags=st_integrity_scope_flags)
def test_bib_additional_flags(initial_flags: int) -> None:
    """Verify BlockIntegrityBlock flag properties with generated initial states."""
    bib = BlockIntegrityBlock()

    # Set initial flag state (generated 0-7)
    bib.integrity_scope_flags = IntegrityScopeFlags(initial_flags)

    flags_to_test = [
        ("include_primary_block", IntegrityScopeFlags.INCLUDE_PRIMARY_BLOCK),
        ("include_target_header", IntegrityScopeFlags.INCLUDE_TARGET_HEADER),
        ("include_security_header", IntegrityScopeFlags.INCLUDE_SECURITY_HEADER),
    ]

    for prop_name, flag_enum in flags_to_test:
        # Get current state
        original_state = getattr(bib, prop_name)

        # Verify getter matches flag state
        assert original_state == bool(bib.integrity_scope_flags & flag_enum)

        # Toggle
        setattr(bib, prop_name, not original_state)
        assert getattr(bib, prop_name) != original_state
        if getattr(bib, prop_name):
            assert bib.integrity_scope_flags & flag_enum
        else:
            assert not bib.integrity_scope_flags & flag_enum

    assert IntegrityScopeFlags(0) <= bib.integrity_scope_flags <= IntegrityScopeFlags(7)


@given(inner_items=st.lists(st.integers(min_value=0, max_value=9), max_size=4))
def test_bib_decode_raises_value_error_on_truncated_security_data(
    inner_items: list[int],
) -> None:
    """Truncated inner BIB security data raises ValueError, not IndexError."""
    inner = encode_cbor_sequence(inner_items)
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


@pytest.mark.parametrize(
    "inner_items",
    [
        # CONTAIN_SECURITY_PARM set, parameters present, results missing:
        # len(sec_data) == 5 with parm_present.
        [[1], 1, 1, [2, [2, 1]], [[3, 3]]],
    ],
    ids=["parm-present-missing-results"],
)
def test_bib_decode_raises_value_error_on_truncated_parm_present_security_data(
    inner_items: list[object],
) -> None:
    """Truncated inner BIB security data with parm_present set raises ValueError."""
    inner = encode_cbor_sequence(inner_items)
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


@pytest.mark.parametrize(
    "inner_items",
    [
        # CONTAIN_SECURITY_PARM set, parameters present, results missing:
        # len(sec_data) == 5 with parm_present.
        [[1], 2, 1, [2, [2, 1]], [[4, 7]]],
    ],
    ids=["parm-present-missing-results"],
)
def test_bcb_decode_raises_value_error_on_truncated_parm_present_security_data(
    inner_items: list[object],
) -> None:
    """Truncated inner BCB security data with parm_present set raises ValueError."""
    inner = encode_cbor_sequence(inner_items)
    canonical = [BlockType.BCB.value, 3, 0, 0, inner]

    with pytest.raises(ValueError, match="BCB security data is malformed"):
        bundle_converter.structure(canonical, BlockConfidentialityBlock)


@pytest.mark.parametrize(
    "inner_items",
    [[], [1], [1, 1, 1]],
    ids=["empty", "one-item", "three-items"],
)
def test_bcb_decode_raises_value_error_on_truncated_security_data(
    inner_items: list[int],
) -> None:
    """Truncated inner BCB security data raises ValueError, not IndexError."""
    inner = encode_cbor_sequence(inner_items)
    canonical = [BlockType.BCB.value, 3, 0, 0, inner]

    with pytest.raises(ValueError, match="BCB security data is malformed"):
        bundle_converter.structure(canonical, BlockConfidentialityBlock)


@given(scope=st_integrity_scope_flags)
def test_bib_decode_restores_integrity_scope(scope: int) -> None:
    """A decoded BIB reports the integrity scope stored in its security parameters."""
    bib = BlockIntegrityBlock(block_number=2)
    bib.security_targets = [1]
    bib.set_sha_variant(BIBSHAVariant.HMAC_512_512)
    bib.add_integrity_scope(scope)
    bib.add_security_result(b"\x00" * 64)

    decoded = bundle_converter.structure(
        bundle_converter.unstructure(bib), BlockIntegrityBlock
    )

    assert int(decoded.integrity_scope_flags) == scope


@given(scope=st_aad_scope_flags)
def test_bcb_decode_restores_aad_scope(scope: int) -> None:
    """A decoded BCB reports the AAD scope stored in its security parameters."""
    bcb = BlockConfidentialityBlock(block_number=3)
    bcb.security_targets = [1]
    bcb.set_aes_variant(BCBAESVariant.AES_GCM_256)
    bcb.add_aad_scope(scope)
    bcb.add_security_result(b"\x00" * 32)

    decoded = bundle_converter.structure(
        bundle_converter.unstructure(bcb), BlockConfidentialityBlock
    )

    assert int(decoded.aad_scope_flags) == scope


def _reencoded_inner(
    block: BlockIntegrityBlock | BlockConfidentialityBlock,
) -> list[Any]:
    """Re-encode the block with ``unstructure()`` and return its security data.

    ``unstructure()`` rewrites ``block.data``, so the items are read from the
    re-encoded bytes rather than from the decoded object.

    Returns:
        The decoded CBOR items of the block's security data.

    """
    bundle_converter.unstructure(block)
    return decode_cbor_sequence(block.data)


@given(value=st.binary(max_size=16))
def test_bib_non_matching_context_preserves_parameter_3(value: bytes) -> None:
    """Under context 2, a BIB's parameter 3 is an ordinary parameter and decodes."""
    inner_items = [[1], 2, 1, [2, [2, 1]], [[3, value]], [[]]]
    canonical = [BlockType.BIB.value, 2, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockIntegrityBlock)

    assert [(p.parm_id, p.value) for p in decoded.security_parameters] == [(3, value)]
    assert _reencoded_inner(decoded) == inner_items


@given(value=st.binary(max_size=16))
def test_bcb_non_matching_context_preserves_parameter_4(value: bytes) -> None:
    """Under context 1, a BCB's parameter 4 is an ordinary parameter and decodes."""
    inner_items = [[1], 1, 1, [2, [2, 1]], [[4, value]], [[]]]
    canonical = [BlockType.BCB.value, 3, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockConfidentialityBlock)

    assert [(p.parm_id, p.value) for p in decoded.security_parameters] == [(4, value)]
    assert _reencoded_inner(decoded) == inner_items


def test_bib_non_matching_context_leaves_default_scope() -> None:
    """An integer parameter 3 under context 2 does not overwrite the default scope."""
    inner_items = [[1], 2, 1, [2, [2, 1]], [[3, 3]], [[]]]
    canonical = [BlockType.BIB.value, 2, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockIntegrityBlock)

    assert decoded.integrity_scope_flags == IntegrityScopeFlags(7)


def test_bcb_non_matching_context_leaves_default_scope() -> None:
    """An integer parameter 4 under context 1 does not overwrite the default scope."""
    inner_items = [[1], 1, 1, [2, [2, 1]], [[4, 3]], [[]]]
    canonical = [BlockType.BCB.value, 3, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockConfidentialityBlock)

    assert decoded.aad_scope_flags == AADScopeFlags(7)


@given(value=st.text(max_size=8))
def test_bcb_matching_context_rejects_non_integer_scope_parameter(value: str) -> None:
    """Under context 2, a non-integer AAD scope parameter raises ValueError."""
    inner = encode_cbor_sequence([[1], 2, 1, [2, [2, 1]], [[4, value]], [[]]])
    canonical = [BlockType.BCB.value, 3, 0, 0, inner]

    with pytest.raises(ValueError, match="BCB security data is malformed"):
        bundle_converter.structure(canonical, BlockConfidentialityBlock)


@given(source=st.one_of(st.just("dtn:node"), st.text(max_size=16)))
def test_bib_security_source_text_round_trip(source: str) -> None:
    """A CBOR text security source re-encodes to the same text, not a list."""
    inner_items = [[1], 1, 1, source, [[3, 3]], [[]]]
    canonical = [BlockType.BIB.value, 2, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockIntegrityBlock)

    assert _reencoded_inner(decoded) == inner_items


@given(source=st.one_of(st.just("dtn:node"), st.text(max_size=16)))
def test_bcb_security_source_text_round_trip(source: str) -> None:
    """A CBOR text security source on a BCB re-encodes to the same text."""
    inner_items = [[1], 2, 1, source, [[4, 7]], [[]]]
    canonical = [BlockType.BCB.value, 3, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockConfidentialityBlock)

    assert _reencoded_inner(decoded) == inner_items


@given(source=st.text(max_size=8).filter(lambda s: ":" not in s))
@example(source="foo")
def test_security_source_malformed_text_passthrough(source: str) -> None:
    """Text without a colon decodes as raw passthrough and re-encodes unchanged."""
    inner_items = [[1], 1, 1, source, [[3, 3]], [[]]]
    canonical = [BlockType.BIB.value, 2, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockIntegrityBlock)

    assert str(decoded.security_source) == source
    assert _reencoded_inner(decoded) == inner_items


def test_security_source_list_round_trip() -> None:
    """A CBOR-list security source keeps its EndpointID and re-encodes identically."""
    inner_items = [[1], 1, 1, [2, [2, 1]], [[3, 3]], [[]]]
    canonical = [BlockType.BIB.value, 2, 0, 0, encode_cbor_sequence(inner_items)]

    decoded = bundle_converter.structure(canonical, BlockIntegrityBlock)

    assert decoded.security_source == EndpointID.from_value([2, [2, 1]])
    assert str(decoded.security_source) == "ipn:2.1"
    assert _reencoded_inner(decoded) == inner_items


# RFC 9173 Appendix A.1: BIB-HMAC-SHA2 (HMAC 512/512) over the payload block
RFC9173_A1_KEY = bytes.fromhex("1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b")
RFC9173_A1_PAYLOAD = b"Ready to generate a 32-byte payload"
RFC9173_A1_BUNDLE = bytes.fromhex(
    "9f88070000820282010282028202018202820201820018281a000f4240850b0200"
    "005856810101018202820201828201078203008181820158403bdc69b3a34a2b5d3a"
    "8554368bd1e808f606219d2a10a846eae3886ae4ecc83c4ee550fdfb1cc636b904e2"
    "f1a73e303dcd4b6ccece003e95e8164dcc89a156e185010100005823526561647920"
    "746f2067656e657261746520612033322d62797465207061796c6f6164ff"
)


def test_bib_rfc9173_a1_create() -> None:
    """The Security Workflow in docs/api/security.md reproduces RFC 9173 A.1."""
    bundle = BPv7()
    bundle.primary_block.route.dest_eid = "ipn:1.2"
    bundle.primary_block.route.source_eid = "ipn:2.1"
    bundle.primary_block.route.report_to = "ipn:2.1"
    bundle.primary_block.life.timestamp_ms = 0
    bundle.primary_block.life.sequence = 40
    bundle.primary_block.life.lifetime = 1000000

    scope = IntegrityScopeFlags(0)
    ippt = cbor2.dumps(int(scope)) + cbor2.dumps(RFC9173_A1_PAYLOAD)
    mac = hmac.new(RFC9173_A1_KEY, ippt, hashlib.sha512).digest()

    bib = BlockIntegrityBlock(block_number=2)
    bib.security_targets = [1]
    bib.security_source = EndpointID.from_value([2, [2, 1]])
    bib.set_sha_variant(BIBSHAVariant.HMAC_512_512)
    bib.integrity_scope_flags = scope
    bib.add_integrity_scope()
    bib.add_security_result(mac)

    bundle.blocks[BlockType.BIB] = bib
    bundle.add_payload_block(RFC9173_A1_PAYLOAD)

    assert bytes(bundle) == RFC9173_A1_BUNDLE


def test_bib_rfc9173_a1_verify() -> None:
    """A parsed RFC 9173 A.1 BIB verifies against the recomputed HMAC."""
    bundle = BPv7(RFC9173_A1_BUNDLE)
    bib = bundle.get_block_by_type(BlockType.BIB)
    payload = bundle.get_block_by_type(BlockType.PAYLOAD_BLOCK)
    assert isinstance(bib, BlockIntegrityBlock)
    assert payload is not None

    assert bib.security_targets == [1]
    assert bib.security_parameters[0].value == BIBSHAVariant.HMAC_512_512
    assert bib.security_parameters[1].value == 0

    ippt = cbor2.dumps(0) + cbor2.dumps(payload.data)
    mac = hmac.new(RFC9173_A1_KEY, ippt, hashlib.sha512).digest()
    assert hmac.compare_digest(mac, bib.security_results[0].value)


@pytest.mark.parametrize(
    "inner_items",
    [
        # sec_data[2] (flags) is a string, not an integer.
        [[1], 1, "x", [2, [2, 1]], [[]]],
    ],
    ids=["non-integer-flags"],
)
def test_bib_decode_rejects_non_integer_flags(inner_items: list[object]) -> None:
    """A non-integer security context flags field raises ValueError."""
    inner = encode_cbor_sequence(inner_items)
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


def test_bib_decode_rejects_non_list_parameter_slot() -> None:
    """With CONTAIN_SECURITY_PARM set, a non-list parameter slot raises ValueError."""
    inner = encode_cbor_sequence([[1], 1, 1, [2, [2, 1]], "not-a-list", [[]]])
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


@given(value=st.text(max_size=8))
def test_bib_decode_rejects_non_integer_scope_parameter(value: str) -> None:
    """An integrity scope parameter whose value is not an integer raises ValueError."""
    inner = encode_cbor_sequence([[1], 1, 1, [2, [2, 1]], [[3, value]], [[]]])
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


def test_bib_decode_rejects_non_list_results_slot() -> None:
    """A results slot that is not a list of lists raises ValueError."""
    inner = encode_cbor_sequence([[1], 1, 1, [2, [2, 1]], [[3, 3]], [5]])
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


def test_bib_decode_rejects_malformed_parameter_entry() -> None:
    """A parameter entry that cannot be structured raises ValueError."""
    inner = encode_cbor_sequence([[1], 1, 1, [2, [2, 1]], [5], [[]]])
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


def test_bib_decode_rejects_malformed_result_entry() -> None:
    """A result entry that cannot be structured raises ValueError."""
    inner = encode_cbor_sequence([[1], 1, 1, [2, [2, 1]], [[3, 3]], [[5]]])
    canonical = [BlockType.BIB.value, 2, 0, 0, inner]

    with pytest.raises(ValueError, match="BIB security data is malformed"):
        bundle_converter.structure(canonical, BlockIntegrityBlock)


def test_bib_set_sha_variant_defaults_to_hmac_384_384() -> None:
    """Calling set_sha_variant with no argument selects HMAC-384/384."""
    bib = BlockIntegrityBlock(block_number=2)
    bib.set_sha_variant()

    assert bib.parm_present is True
    assert bib.security_parameters[-1].value == BIBSHAVariant.HMAC_384_384


def test_bib_without_parameters_roundtrips() -> None:
    """A BIB with no security parameters omits the parameter slot on encode."""
    bib = BlockIntegrityBlock(block_number=2)
    bib.parm_present = False
    bib.security_targets = [1]
    bib.add_security_result(b"\x00" * 32)

    decoded = bundle_converter.structure(
        bundle_converter.unstructure(bib), BlockIntegrityBlock
    )

    assert decoded.parm_present is False
    assert decoded.security_parameters == []
    assert decoded.security_results[0].value == b"\x00" * 32


def test_bcb_set_aes_variant_defaults_to_aes_gcm_256() -> None:
    """Calling set_aes_variant with no argument selects AES-GCM-256."""
    bcb = BlockConfidentialityBlock(block_number=3)
    bcb.set_aes_variant()

    assert bcb.parm_present is True
    assert bcb.security_parameters[-1].value == BCBAESVariant.AES_GCM_256


def test_bcb_add_aad_scope_defaults_to_current_scope() -> None:
    """add_aad_scope with no argument stores the block's current AAD scope."""
    bcb = BlockConfidentialityBlock(block_number=3)
    bcb.add_aad_scope()

    assert bcb.security_parameters[-1].parm_id == BCBParmEnum.AAD_SCOPE_FLAGS
    assert bcb.security_parameters[-1].value == int(bcb.aad_scope_flags)
