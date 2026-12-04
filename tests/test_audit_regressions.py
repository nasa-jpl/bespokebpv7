"""
------------------------------------
     JET PROPULSION LABORATORY
------------------------------------
------------------------------------
 CALIFORNIA INSTITUTE OF TECHNOLOGY
------------------------------------

*****************************************************************************
 Title: Regression tests for pull request review findings
 Author: Nate Richard
 Company: JPL
 Date:   12/02/2026

 File: test_audit_regressions
 Description:
           Regression tests for review findings on PR https://github.com/nasa-jpl/bespokebpv7/pull/98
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

from enum import IntEnum
from types import SimpleNamespace

import pytest
from cattrs.errors import ClassValidationError
from hypothesis import given
from hypothesis import strategies as st

from bespokebpv7 import bpsec
from bespokebpv7 import bpv7 as bpv7_module
from bespokebpv7.block_enum import SchemeCode
from bespokebpv7.bundle_params import EndpointID
from bespokebpv7.tcpcl_messages import TCPCLv3ContactHeader, TCPCLv3DataSegment
from bespokebpv7.utils import encode_sdnv, parse_eid_string

_FLAGS = 0x05
_KEEPALIVE = 321


def test_contact_header_kwargs_preserved() -> None:
    """Keyword arguments survive construction instead of being reset."""
    hdr = TCPCLv3ContactHeader(
        flags=_FLAGS, keepalive_interval=_KEEPALIVE, local_eid="dtn://a"
    )
    assert hdr.flags == _FLAGS
    assert hdr.keepalive_interval == _KEEPALIVE
    assert hdr.local_eid == "dtn://a"


@given(
    flags=st.integers(min_value=0, max_value=0xFF),
    keepalive=st.integers(min_value=0, max_value=0xFFFF),
)
def test_contact_header_kwargs_preserved_property(flags: int, keepalive: int) -> None:
    """Any in-range flags and keepalive values survive construction."""
    hdr = TCPCLv3ContactHeader(
        flags=flags, keepalive_interval=keepalive, local_eid="dtn://a"
    )
    assert hdr.flags == flags
    assert hdr.keepalive_interval == keepalive


def test_contact_header_defaults_when_no_kwargs() -> None:
    """Omitted keyword arguments fall back to zero/empty defaults."""
    hdr = TCPCLv3ContactHeader()
    assert hdr.flags == 0
    assert hdr.keepalive_interval == 0
    assert not hdr.local_eid


def test_short_buffer_error_offset() -> None:
    """A short contact header reports the first missing byte offset."""
    buf = b"dtn!\x03"  # 5 of 8 fixed bytes
    with pytest.raises(ValueError, match=r"at offset 5 "):
        TCPCLv3ContactHeader().unpack(buf)


def test_v3_resegment_clears_stale_bpv7() -> None:
    """Re-unpacking a non-final segment drops the previous bundle."""

    class _StaleBundle:
        def __bool__(self) -> bool:
            return True

        def __bytes__(self) -> bytes:
            return b"OLD-BUNDLE"

    seg = TCPCLv3DataSegment()
    seg.bpv7 = _StaleBundle()  # type: ignore[assignment]
    seg.unpack(bytes([0x10]) + encode_sdnv(3) + b"abc")
    assert seg.bpv7 is None
    assert bytes(seg) == bytes([0x10]) + encode_sdnv(3) + b"abc"


def test_out_of_range_ipn_passthrough() -> None:
    """An IPN value beyond 32 bits is kept verbatim instead of raising."""
    value = [2, [1, 2**40, 3]]
    eid = EndpointID.from_value(value)
    assert eid.scheme is None
    assert eid.raw == value
    assert eid.to_cbor() == value


def test_raw_endpoint_str_is_python_repr() -> None:
    """A raw-only EID stringifies to the Python repr, by documented design."""
    eid = EndpointID.from_value(["x", 1])
    assert eid.scheme is None
    assert str(eid) == str(["x", 1])


def test_non_int_scheme_passthrough_public_api() -> None:
    """A non-integer scheme is kept raw through the public EndpointID API."""
    eid = EndpointID.from_value(["dtn", 0])
    assert eid.scheme is None
    assert eid.to_cbor() == ["dtn", 0]


def test_bpsec_default_security_source_round_trip() -> None:
    """The default BPSec security source encodes as dtn:none, [1, 0]."""
    default = EndpointID.from_value("dtn:none")
    assert default.to_cbor() == [1, 0]
    assert EndpointID.from_value(default.to_cbor()).to_cbor() == [1, 0]


def test_bpsec_invalid_scope_message() -> None:
    """An invalid BPSec scope value names the security block kind."""

    class _StrictScope(IntEnum):
        ONLY = 1

    parm_id = SimpleNamespace()  # compared against config.parm_id by identity
    parm = SimpleNamespace(parm_id=parm_id, value=7)
    block = SimpleNamespace(security_parameters=[parm], integrity_scope_flags=0)
    config = bpsec._ScopeRestoreConfig(
        parm_id=parm_id,  # type: ignore[arg-type]
        scope_enum=_StrictScope,  # type: ignore[arg-type]
        scope_attr="integrity_scope_flags",
        context_id=bpsec.BIB_SECURITY_CONTEXT_ID,
    )
    with pytest.raises(ValueError, match="BIB security data is malformed: invalid"):
        bpsec._restore_scope_flags(
            block,  # type: ignore[arg-type]
            config,
            "BIB security data is malformed",
        )


def test_admin_record_malformed_field_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cattrs ClassValidationError while structuring a block becomes ValueError."""

    def _raise(*_args: object, **_kwargs: object) -> object:
        exc_msg = "malformed"
        # The runtime constructor requires the class as a third argument; the
        # installed type stub does not declare it.
        raise ClassValidationError(exc_msg, [TypeError("bad field")], dict)  # pyright: ignore[reportCallIssue]

    monkeypatch.setattr(
        bpv7_module,
        "bundle_converter",
        SimpleNamespace(structure=_raise),
    )
    with pytest.raises(ValueError, match="malformed field types"):
        bpv7_module.BPv7()._unpack_block([1, 1, 0, 0, b"", b""])


def test_ipn_single_element_list_raises_value_error() -> None:
    """A one-element IPN list is rejected with ValueError, not IndexError."""
    with pytest.raises(ValueError, match="scheme and an SSP"):
        parse_eid_string([SchemeCode.IPN])
