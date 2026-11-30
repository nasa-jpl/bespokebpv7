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
  Title: TCPCLv3 Example Outbound Bytes Roundtrip Test
  Author: Nate Richard
  Modified: 11/24/2026
  Company: JPL
  Date:   11/24/2026

  File: test_tcpcl_v3_wire.py
  Description:
          Verifies that the outbound byte sequence produced by the
          examples/tcpcl_ion/tcpcl_test.py helpers parses cleanly through
          bespokebpv7.TCPCLStreamParser. This anchors the example's wire
          format to the library's parser without requiring an ION node.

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

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_DIR = REPO_ROOT / "examples" / "tcpcl_ion"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import tcpcl_test  # type: ignore[import-not-found]  # ruff: ignore[module-import-not-at-top-of-file]

from bespokebpv7 import (  # ruff: ignore[module-import-not-at-top-of-file]
    TCPCLStreamParser,
    TCPCLv3ContactFlags,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLv3Shutdown,
)


def test_example_outbound_bytes_roundtrip() -> None:
    """The example's outbound bytes parse back through TCPCLStreamParser.

    Serializes contact header + S=E DATA_SEGMENT + ACK + SHUTDOWN exactly as
    examples/tcpcl_ion/tcpcl_test.py emits them, feeds the concatenated stream
    through the parser, and asserts every parsed element matches what was
    sent. Keeps the example and the library from drifting apart.
    """
    bundle_bytes = tcpcl_test.build_test_bundle()
    stream = (
        tcpcl_test.build_contact_header(local_eid="ipn:3.0")
        + tcpcl_test.build_data_segment(bundle_bytes)
        + tcpcl_test.build_ack(len(bundle_bytes))
        + tcpcl_test.build_shutdown()
    )

    parser = TCPCLStreamParser()
    events = parser.feed(stream)

    assert isinstance(events[0], TCPCLv3ContactHeader)
    assert events[0].local_eid == "ipn:3.0"
    assert events[0].flags & int(TCPCLv3ContactFlags.ACK_REQUEST)

    segments = [e for e in events if isinstance(e, TCPCLv3DataSegment)]
    assert len(segments) == 1
    assert segments[0].s_flag
    assert segments[0].e_flag
    assert segments[0].payload == bundle_bytes
    assert segments[0].bpv7 is not None

    acks = [e for e in events if isinstance(e, TCPCLv3DataAck)]
    assert len(acks) == 1
    assert acks[0].acknowledged_length == len(bundle_bytes)

    shutdowns = [e for e in events if isinstance(e, TCPCLv3Shutdown)]
    assert len(shutdowns) == 1
