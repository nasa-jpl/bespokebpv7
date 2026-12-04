"""------------------------------------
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
 Title: Utility functions for bundle processing
 Author: Nate Richard
 Modified: 07/13/2026
 Company: JPL
 Date:   12/19/2025

 File: utils
 Description:
           Functions that help with bundle processing and can be useful
           beyond direct bundle processing.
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

import copy
import datetime as dt
import io
import struct
from typing import Any

import cbor2
import fastcrc
from cattrs.preconf.cbor2 import make_converter
from cattrs.strategies import use_class_methods

from bespokebpv7.block_enum import CRCType, SchemeCode

__all__ = ["DTN_EPOCH", "calculate_crc", "format_eid", "parse_eid_string"]

DTN_EPOCH = dt.datetime(2000, 1, 1, tzinfo=dt.timezone.utc)
LOCAL_NODE = 2**32 - 1
LEGACY_LIST = 2
ALLOCATOR_LIST = 3
MAX_SDNV_LEN = 10


def calculate_crc(block_list: list[Any], crc_type: CRCType) -> bytes | None:
    """Calculate CRC per RFC 9171.
    The CRC field (last element) is replaced by its null fill for calculation,
    so a stale CRC value in the block does not change the result.

    Returns:
        CRC as bytes or None if unexpected type or type NONE

    """
    if crc_type == CRCType.NONE:
        return None

    data_to_hash = cbor2.dumps([*block_list[:-1], crc_type.fill_value])

    if crc_type == CRCType.CRC16:
        # CRC-16/X-25
        crc_int = fastcrc.crc16.ibm_sdlc(data_to_hash)
        return struct.pack(">H", crc_int)

    if crc_type == CRCType.CRC32:
        # CRC-32C (Castagnoli)
        crc_int = fastcrc.crc32.iscsi(data_to_hash)
        return struct.pack(">L", crc_int)
    return None


def _ipn_from_legacy_list(fqnn: int, service: Any) -> list[Any]:
    """Unpack a 2-element legacy IPN SSP into the logical 3-element form.

    Returns:
        ``[dtn, 0]`` when the address is the local node (allocator and
        node both zero), else ``[ipn, [allocator, node, service]]``.

    Raises:
        ValueError: if the allocator or node does not fit in 32 bits.

    """
    allocator = fqnn >> 32
    node = fqnn & 0xFFFFFFFF
    if not (0 <= allocator <= LOCAL_NODE and 0 <= node <= LOCAL_NODE):
        msg = "IPN allocator and node must fit in 32 bits."
        raise ValueError(msg)
    if allocator == 0 and node == 0:
        return [int(SchemeCode.DTN), 0]
    return [int(SchemeCode.IPN), [allocator, node, service]]


def _ipn_from_string(ssp: str) -> list[Any]:
    """Parse an ``ipn:<allocator>.<node>.<service>`` (or legacy
    ``ipn:<node>.<service>``) SSP into its logical list form.

    Returns:
        Logical IPN list ``[ipn, [allocator, node, service]]``, or
        ``[dtn, 0]`` for the local node.

    Raises:
        ValueError: if the SSP is not a valid IPN address.

    """
    parts = ssp.split(".")
    if len(parts) == LEGACY_LIST:
        allocator = 0
        node_str = parts[0]
        service = int(parts[1])
    elif len(parts) == ALLOCATOR_LIST:
        allocator = int(parts[0])
        node_str = parts[1]
        service = int(parts[2])
    else:
        msg = "Invalid ipn URI format."
        raise ValueError(msg)

    node = LOCAL_NODE if node_str == "!" else int(node_str)
    # 32-bit wire components; wider values would be masked on encode.
    if not (0 <= allocator <= LOCAL_NODE and 0 <= node <= LOCAL_NODE):
        msg = "IPN allocator and node must fit in 32 bits."
        raise ValueError(msg)

    if allocator == 0 and node == 0:
        return [int(SchemeCode.DTN), 0]
    return [int(SchemeCode.IPN), [allocator, node, service]]


_MIN_IPN_LIST_LEN = 2  # scheme code and SSP


def _parse_ipn_list(eid_str: list[Any]) -> list[Any]:
    """Parse a list-form IPN EID, normalizing legacy 2-element SSPs.

    Returns:
        The normalized logical IPN list.

    Raises:
        ValueError: if the list is empty or contains out-of-range values.

    """
    if not eid_str:
        msg = "EID list is empty."
        raise ValueError(msg)
    if len(eid_str) < _MIN_IPN_LIST_LEN:
        msg = "IPN EID list must contain a scheme and an SSP."
        raise ValueError(msg)
    if not isinstance(eid_str[1], list):
        return copy.deepcopy(eid_str)
    if len(eid_str[1]) == LEGACY_LIST:
        fqnn, service = eid_str[1]
        return _ipn_from_legacy_list(fqnn, service)
    if len(eid_str[1]) == ALLOCATOR_LIST:
        allocator, node, service = eid_str[1]
        if not (0 <= allocator <= LOCAL_NODE and 0 <= node <= LOCAL_NODE):
            msg = "IPN allocator and node must fit in 32 bits."
            raise ValueError(msg)
    return copy.deepcopy(eid_str)


def parse_eid_string(eid_str: str | list[Any]) -> list[Any]:
    """Convert 'ipn:allocator.node.service', 'ipn:node.service' or 'dtn:name'
    into CBOR list format.

    Returns:
        A logical 3-element list for IPN [SchemeCode.IPN, [allocator, node, service]]
        or a DTN scheme list.

    Raises:
        ValueError: for invalid scheme or format.
        TypeError: if the input is not a string or a list.

    """
    if not isinstance(eid_str, (str, list)):
        msg = "EID must be a string or a list."
        raise TypeError(msg)

    if isinstance(eid_str, list):
        if not eid_str:
            msg = "EID list is empty."
            raise ValueError(msg)
        if eid_str[0] == SchemeCode.IPN:
            return _parse_ipn_list(eid_str)
        return copy.deepcopy(eid_str)

    if ":" not in eid_str:
        return [int(SchemeCode.DTN), eid_str]

    scheme, ssp = eid_str.split(":", 1)

    if scheme.lower() == "ipn":
        return _ipn_from_string(ssp)

    return [int(SchemeCode.DTN), 0 if ssp in {"0", "none"} else ssp]


def format_eid(eid: list[Any]) -> str:
    """Parse the EID array at primary_block[eid_index] into a URI string.

    Returns:
        A string representation of the endpoint.

    """
    scheme = SchemeCode(eid[0])

    if scheme == SchemeCode.IPN:
        ssp = eid[1]
        if len(ssp) == LEGACY_LIST:
            # Handle standard FQNN unpacking just in case it slipped through
            fqnn, service = ssp
            allocator = fqnn >> 32
            node = fqnn & 0xFFFFFFFF
        else:
            allocator, node, service = ssp

        node_str = "!" if node == LOCAL_NODE else str(node)

        # Omit allocator if it is the Default Allocator (0)
        if allocator == 0:
            return f"ipn:{node_str}.{service}"
        return f"ipn:{allocator}.{node_str}.{service}"

    if scheme == SchemeCode.DTN:
        dtnstr = eid[1]
        if dtnstr == 0 or dtnstr is None:
            dtnstr = "none"
        return f"dtn:{dtnstr}"

    return "unknown:none"


def unstructure_eid_list(obj: list[Any]) -> list[Any]:
    """List hook, which forces 2-element CBOR encoding for Default Allocators.

    Returns:
        unstructured list

    """
    # Check if this is an IPN EID list
    if (
        len(obj) == LEGACY_LIST
        and obj[0] == SchemeCode.IPN
        and isinstance(obj[1], list)
    ):
        ssp = obj[1]
        if len(ssp) == ALLOCATOR_LIST:
            allocator, node, service = ssp
            # Fall back to 2-element encoding for backwards compatibility
            if allocator == 0:
                # Pack FQNN:
                # Most significant 32 bits = Allocator
                # Least significant 32 bits = Node Number
                fqnn = (allocator << 32) | (node & 0xFFFFFFFF)
                return [obj[0], [fqnn, service]]
            # 3-element encoding is RECOMMENDED for non-default allocators
            return [obj[0], [allocator, node, service]]

    # For all other standard lists, apply recursive unstructuring
    return [bundle_converter.unstructure(item) for item in obj]


def decode_cbor_sequence(data: bytes) -> list[Any]:
    """
    Decode a sequence of CBOR objects from bytes.

    Args:
        data: Raw bytes containing CBOR-encoded data

    Returns:
        A list of decoded CBOR objects

    """
    stream = io.BytesIO(data)
    decoder = cbor2.CBORDecoder(stream)
    results = []

    while stream.tell() < len(data):
        obj = decoder.decode()
        results.append(obj)

    return results


def encode_cbor_sequence(objects: list[Any]) -> bytes:
    """
    Encode a sequence of objects into CBOR bytes.

    Args:
        objects: A list of objects to encode as CBOR

    Returns:
        Raw bytes containing the CBOR-encoded sequence

    """
    stream = io.BytesIO()
    encoder = cbor2.CBOREncoder(stream)

    for obj in objects:
        encoder.encode(obj)

    return stream.getvalue()


def encode_sdnv(value: int) -> bytes:
    """Encode a non-negative integer into a Self-Delimiting Numeric Value (SDNV).

    Args:
        value: The integer to encode.

    Returns:
        The SDNV encoded byte string.

    Raises:
        ValueError: If the integer is negative.

    """
    if value < 0:
        msg = "SDNVs cannot encode negative integers."
        raise ValueError(msg)

    if value == 0:
        return b"\x00"

    result = bytearray()

    # Extract 7-bit chunks from the value
    flag = 0
    while value > 0:
        new_bits = value & 0x7F
        value >>= 7
        result.append(new_bits + flag)
        if flag == 0:
            flag = 0x80

    # The chunks were extracted from least-significant to most-significant.
    # We need them in big-endian order, so we reverse the bytearray.
    result.reverse()
    return bytes(result)


def decode_sdnv(data: bytes) -> tuple[int, int]:
    """Decode an SDNV from a byte string.

    Args:
        data: A byte string starting with an SDNV.

    Returns:
        A tuple containing:
            - The decoded integer value.
            - The number of bytes consumed from the byte string.

    Raises:
        ValueError: If the byte string ends before the SDNV is fully
            terminated.
        ValueError: If the SDNV exceeds the maximum encodable length of
            10 bytes.

    """
    value = 0
    bytes_consumed = 0

    for byte in data:
        bytes_consumed += 1

        if bytes_consumed > MAX_SDNV_LEN:
            msg = "SDNV exceeds maximum encodable length (10 bytes)"
            raise ValueError(msg)

        value <<= 7
        value += byte & 0x7F

        if (byte & 0x80) == 0:
            break
    else:
        # We exhausted the bytes without finding a terminal byte (MSB == 0)
        msg = "Incomplete SDNV data: missing terminal byte."
        raise ValueError(msg)

    return value, bytes_consumed


bundle_converter = make_converter()
use_class_methods(bundle_converter, "_structure", "_unstructure")
bundle_converter.register_unstructure_hook(list, unstructure_eid_list)
