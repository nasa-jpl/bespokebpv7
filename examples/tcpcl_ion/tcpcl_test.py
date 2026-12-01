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
  Title: TCPCLv3 Integration Test Suite
  Author: Nate Richard
  Modified: 11/24/2026
  Company: JPL
  Date:   09/22/2026

  File: tcpcl_test.py
  Description:
            Validates TCPCLv3 (RFC 7242) handshakes and BPv7 bundle transfers
            interoperating with an ION node.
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

import argparse
import contextlib
import socket
import sys
import threading
import time
from dataclasses import dataclass, field

from bespokebpv7 import (
    BlockType,
    BPv7,
    CRCType,
    TCPCLStreamParser,
    TCPCLv3ContactFlags,
    TCPCLv3ContactHeader,
    TCPCLv3DataAck,
    TCPCLv3DataSegment,
    TCPCLv3Shutdown,
)

DEFAULT_OUTDUCT_PORT = 2113
DEFAULT_INDUCT_PORT = 3113


class TCPCLv3IntegrationError(Exception):
    """Base exception for TCPCLv3 integration test failures."""


class TCPCLv3BundleTransferTestError(TCPCLv3IntegrationError, AssertionError):
    """Raised when an ION TCPCLv3 interoperability test assertion fails."""

    @classmethod
    def server_bind_timeout(
        cls, host: str, port: int
    ) -> "TCPCLv3BundleTransferTestError":
        """
        Create an error when the local TCPCLv3 server fails to bind in time.

        Returns:
            Configured ``TCPCLv3BundleTransferTestError`` instance.

        """
        return cls(f"Test server failed to bind on {host}:{port}")

    @classmethod
    def transfer_failed(cls, errors: list[str]) -> "TCPCLv3BundleTransferTestError":
        """
        Create an error summarizing bundle transfer failures or timeouts.

        Returns:
            Configured ``TCPCLv3BundleTransferTestError`` instance.

        """
        detail = "; ".join(errors) if errors else "No bundle received before timeout"
        return cls(f"ION bundle transfer failed: {detail}")

    @classmethod
    def malformed_accepted(cls) -> "TCPCLv3BundleTransferTestError":
        """
        Create an error when ION accepts a malformed TCPCLv3 contact header.

        Returns:
            Configured ``TCPCLv3BundleTransferTestError`` instance.

        """
        return cls("ION unexpectedly accepted a malformed contact header")

    @classmethod
    def peer_unresponsive(cls) -> "TCPCLv3BundleTransferTestError":
        """
        Create an error when ION fails to respond after a malformed frame test.

        Returns:
            Configured ``TCPCLv3BundleTransferTestError`` instance.

        """
        return cls("ION failed to respond after malformed frame test")


@dataclass(frozen=True)
class ExpectedBundle:
    """Expected BPv7 bundle metadata and payload for validation."""

    source_eid: str
    dest_eid: str
    payload: bytes


@dataclass
class ServerSessionState:
    """Synchronization events and error tracking for the TCPCLv3 test server."""

    ready_event: threading.Event = field(default_factory=threading.Event)
    received_event: threading.Event = field(default_factory=threading.Event)
    errors: list[str] = field(default_factory=list)
    local_eid: str = "ipn:3.0"


def build_contact_header(
    local_eid: str = "ipn:3.0",
    flags: int = TCPCLv3ContactFlags.ACK_REQUEST,
    keepalive_interval: int = 0,
) -> bytes:
    """
    Build the RFC 7242 contact header this node sends to its peer.

    Sets ``ACK_REQUEST`` by default: per RFC 7242 Section 4.2, acknowledgment
    segments only flow when *both* peers set it in their contact headers.
    ION may or may not honor it; treat received ACKs as best-effort.

    Returns:
        Serialized TCPCLv3 contact header bytes.

    """
    header = TCPCLv3ContactHeader()
    header.flags = int(flags)
    header.keepalive_interval = keepalive_interval
    header.local_eid = local_eid
    return bytes(header)


def build_data_segment(bundle_bytes: bytes) -> bytes:
    """
    Build an RFC 7242 DATA_SEGMENT carrying a complete bundle (S=1, E=1).

    Returns:
        Serialized TCPCLv3 DATA_SEGMENT bytes.

    """
    segment = TCPCLv3DataSegment()
    segment.s_flag = True
    segment.e_flag = True
    segment.payload = bundle_bytes
    return bytes(segment)


def build_ack(acknowledged_length: int) -> bytes:
    """
    Build an RFC 7242 ACK_SEGMENT with a cumulative acknowledged length.

    Returns:
        Serialized TCPCLv3 ACK_SEGMENT bytes.

    """
    ack = TCPCLv3DataAck()
    ack.acknowledged_length = acknowledged_length
    return bytes(ack)


def build_shutdown() -> bytes:
    """
    Build an RFC 7242 SHUTDOWN message with no reason and no reconnect delay.

    Returns:
        Serialized TCPCLv3 SHUTDOWN bytes.

    """
    return bytes(TCPCLv3Shutdown())


def _extract_payload_bytes(bundle: BPv7) -> bytes:
    """
    Extract payload bytes from a parsed BPv7 bundle.

    The ``data`` attribute is the canonical accessor (see ``blocks.py``). The
    fallbacks cover non-canonical block objects, so a bundle the library
    produces with an unexpected block shape is still read rather than dropped.

    Returns:
        Raw payload bytes, or empty bytes if no payload block is present.

    """
    payload_block = bundle.get_block_by_type(BlockType.PAYLOAD_BLOCK)
    if payload_block is None:
        return b""
    for attr in ("data", "payload", "block_data"):
        val = getattr(payload_block, attr, None)
        if isinstance(val, (bytes, bytearray)):
            return bytes(val)
    return bytes(payload_block)


def _handle_message(msg: object, expected: ExpectedBundle) -> tuple[bool, int]:
    """
    Validate a single parsed v3 message from the stream.

    Returns:
        Tuple of ``(matched, segment_length)`` where ``matched`` is True if the
        expected bundle was received and ``segment_length`` is the payload byte
        length for acknowledgments.

    """
    if not isinstance(msg, TCPCLv3DataSegment):
        return False, 0

    if not (msg.s_flag and msg.e_flag) or msg.bpv7 is None:
        return False, len(msg.payload or b"")

    rx_bundle = msg.bpv7
    rx_src = rx_bundle.primary_block.route.source_eid
    rx_dst = rx_bundle.primary_block.route.dest_eid
    rx_payload = _extract_payload_bytes(rx_bundle)

    if (
        rx_src == expected.source_eid
        and rx_dst == expected.dest_eid
        and rx_payload == expected.payload
    ):
        print(
            f"Successfully received forwarded bundle from ION: "
            f"{rx_src} -> {rx_dst} ({rx_payload!r})"
        )
        return True, len(msg.payload or b"")

    print(
        f"Bundle mismatch! Expected {expected.source_eid} -> {expected.dest_eid} "
        f"({expected.payload!r}), got {rx_src} -> {rx_dst} ({rx_payload!r})"
    )
    return False, len(msg.payload or b"")


def _handle_event(
    event: object,
    conn: socket.socket,
    expected: ExpectedBundle,
    state: ServerSessionState,
    ack_state: dict[str, int],
) -> bool:
    """Handle one parsed stream event; return True when the session is done.

    Returns:
        True when the session is complete and the connection can close,
        False to keep reading.

    """
    if isinstance(event, TCPCLv3ContactHeader):
        ack_state["peer_flags"] = event.flags
        print(
            f"Accepted TCPCLv3 session from peer {event.local_eid} "
            f"(flags=0x{event.flags:02x})"
        )
        return False
    if isinstance(event, TCPCLv3Shutdown):
        print("Peer sent TCPCLv3 SHUTDOWN")
        if not state.received_event.is_set():
            state.errors.append(
                "Peer sent TCPCLv3 SHUTDOWN before a bundle was received"
            )
        return True
    matched, seg_len = _handle_message(event, expected)
    # RFC 7242 §4.2: acks flow only when both peers set ACK_REQUEST.
    if seg_len > 0 and (ack_state["peer_flags"] & TCPCLv3ContactFlags.ACK_REQUEST):
        ack_state["total"] += seg_len
        with contextlib.suppress(OSError):
            conn.sendall(build_ack(ack_state["total"]))
    if not matched:
        return False
    state.received_event.set()
    with contextlib.suppress(OSError):
        conn.sendall(build_shutdown())
    return True


def _handle_connection(
    conn: socket.socket,
    expected: ExpectedBundle,
    state: ServerSessionState,
) -> None:
    """Perform TCPCLv3 handshake on an accepted connection and receive bundle."""
    conn.settimeout(10.0)
    try:
        conn.sendall(build_contact_header(local_eid=state.local_eid))
    except OSError as exc:
        state.errors.append(f"Server contact header send failed: {exc}")
        return

    parser = TCPCLStreamParser()
    ack_state = {"peer_flags": 0, "total": 0}

    while not state.received_event.is_set():
        try:
            data = conn.recv(4096)
        except TimeoutError:
            state.errors.append("Timed out waiting for bundle data from ION outduct")
            return
        if not data:
            state.errors.append(
                "Connection closed by peer before a bundle was received"
            )
            break

        try:
            events = parser.feed(data)
        except ValueError as exc:
            state.errors.append(f"TCPCLv3 parse error: {exc}")
            return

        for event in events:
            if _handle_event(event, conn, expected, state, ack_state):
                return


def run_tcp_server(
    host: str,
    port: int,
    expected: ExpectedBundle,
    state: ServerSessionState,
) -> None:
    """TCPCLv3 server that listens for bundles forwarded by ION's outduct."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(1)
        s.settimeout(10.0)
        state.ready_event.set()
        try:
            conn, _ = s.accept()
        except TimeoutError:
            state.errors.append(
                f"Timed out waiting for ION outduct connection on {host}:{port}"
            )
            return
        with conn:
            _handle_connection(conn, expected, state)


def _drain_peer(sock: socket.socket) -> None:
    """Best-effort read of ION's contact header and any ACK_SEGMENT.

    ACK reception is not required for the test to pass; returns on timeout or EOF.
    """
    parser = TCPCLStreamParser()
    while True:
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            return
        if not chunk:
            return
        for event in parser.feed(chunk):
            if isinstance(event, TCPCLv3ContactHeader):
                print(
                    f"Connected TCPCLv3 session to ION peer "
                    f"{event.local_eid} (flags=0x{event.flags:02x})"
                )
            elif isinstance(event, TCPCLv3DataAck):
                print(f"Received ACK_SEGMENT: {event.acknowledged_length} bytes")


def send_tcpcl_bundle(
    host: str,
    ion_port: int,
    bundle_bytes: bytes,
    local_eid: str = "ipn:3.0",
) -> None:
    """
    Connect to ION's tcpcli induct, complete the TCPCLv3 handshake, and send.

    Raises:
        RuntimeError: If the socket send fails (for example, ION reset the peer).

    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect((host, ion_port))
        try:
            s.sendall(build_contact_header(local_eid=local_eid))
            s.sendall(build_data_segment(bundle_bytes))
        except OSError as exc:
            # A peer reset here means ION closed the session; fail the test
            # with the cause instead of an unhandled socket error.
            msg = f"Failed to send TCPCL data to ION: {exc}"
            raise RuntimeError(msg) from exc

        # Best-effort drain of ION's contact header and any ACK_SEGMENT.
        # ACK reception is not required for the test to pass.
        s.settimeout(2.0)
        try:
            _drain_peer(s)
        except ValueError as exc:
            print(f"Ignoring unparsable bytes from ION: {exc}")

        with contextlib.suppress(OSError):
            s.sendall(build_shutdown())


def build_test_bundle(
    source_eid: str = "ipn:3.1",
    dest_eid: str = "ipn:3.2",
    payload: bytes = b"Valid Bundle Payload",
) -> bytes:
    """
    Build a valid RFC 9171 BPv7 bundle for ION (default ipn:3.1 -> ipn:3.2).

    Returns:
        Serialized BPv7 bundle bytes.

    """
    bundle = BPv7()
    bundle.primary_block.route.source_eid = source_eid
    bundle.primary_block.route.dest_eid = dest_eid
    bundle.primary_block.set_creation()
    bundle.primary_block.crc_type = CRCType.CRC16
    bundle.add_payload_block(payload)
    bundle.primary_block.update_crc()
    return bytes(bundle)


def test_bundle_transfer(args: argparse.Namespace) -> None:
    """
    Send a BPv7 bundle into ION and receive it via ION's outduct.

    Raises:
        server_bind_timeout: If the local server fails to bind in time.
        transfer_failed: If the bundle is not received or the session errors.

    """
    host = args.host
    outduct_port = args.port
    ion_port = args.ion_port
    expected = ExpectedBundle(
        source_eid="ipn:3.1",
        dest_eid="ipn:3.2",
        payload=b"Valid Bundle Payload",
    )
    state = ServerSessionState()

    bundle_bytes = build_test_bundle(
        source_eid=expected.source_eid,
        dest_eid=expected.dest_eid,
        payload=expected.payload,
    )

    server_thread = threading.Thread(
        target=run_tcp_server,
        args=(host, outduct_port, expected, state),
        daemon=True,
    )
    server_thread.start()

    if not state.ready_event.wait(timeout=3.0):
        raise TCPCLv3BundleTransferTestError.server_bind_timeout(host, outduct_port)

    send_tcpcl_bundle(host, ion_port, bundle_bytes)

    if not state.received_event.wait(timeout=10.0) or state.errors:
        raise TCPCLv3BundleTransferTestError.transfer_failed(state.errors)

    server_thread.join(timeout=2.0)


def _read_peer_eid(sock: socket.socket) -> str | None:
    """Read from the socket until a v3 contact header arrives; return the peer EID.

    Returns:
        The peer's EID from the contact header, or None on timeout or parse error.

    """
    parser = TCPCLStreamParser()
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return None
            for event in parser.feed(chunk):
                if isinstance(event, TCPCLv3ContactHeader):
                    return event.local_eid
    except (TimeoutError, ValueError):
        return None


def test_malformed_frame(args: argparse.Namespace) -> None:
    """
    Verify ION tcpcli rejects malformed TCPCLv3 frames without crashing.

    ION (RFC 7242 §4) sends its contact header immediately on connect,
    before receiving any bytes from us, so the greeting is consumed first;
    only the response to the garbage payload is asserted on.

    Raises:
        malformed_accepted: If ION replies with data to the garbage payload.
        peer_unresponsive: If ION fails to greet on connect or respond to a
            subsequent valid handshake.

    """
    host = args.host
    ion_port = args.ion_port

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(3.0)
        s.connect((host, ion_port))
        try:
            # Read the complete contact header before sending garbage; a single
            # recv() can return a partial greeting.
            _read_peer_eid(s)
        except TimeoutError:
            raise TCPCLv3BundleTransferTestError.peer_unresponsive() from None
        s.sendall(b"garbage data that is not tcpcl")
        with contextlib.suppress(TimeoutError, ConnectionResetError, BrokenPipeError):
            resp = s.recv(1024)
            if resp:
                raise TCPCLv3BundleTransferTestError.malformed_accepted()

    time.sleep(0.2)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(3.0)
        s.connect((host, ion_port))
        s.sendall(build_contact_header(local_eid="ipn:3.0"))
        peer_eid = _read_peer_eid(s)
        if not peer_eid:
            raise TCPCLv3BundleTransferTestError.peer_unresponsive()
        with contextlib.suppress(OSError):
            s.sendall(build_shutdown())


def main() -> None:
    """Stand up test server and run ION interoperability tests."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_OUTDUCT_PORT,
        help="Local port where ION's TCP outduct connects (default: 2113)",
    )
    parser.add_argument(
        "--ion-port",
        type=int,
        default=DEFAULT_INDUCT_PORT,
        help="ION tcpcli induct listening port (default: 3113)",
    )
    args = parser.parse_args()

    print(
        f"Running ION TCPCLv3 integration tests "
        f"(server={args.host}:{args.port}, ion_induct={args.host}:{args.ion_port})..."
    )
    test_bundle_transfer(args)
    print("Bundle transfer test passed.")
    test_malformed_frame(args)
    print("Malformed frame test passed.")
    print("All integration tests passed.")
    sys.exit(0)


if __name__ == "__main__":
    main()
