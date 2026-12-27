import socket
from time import monotonic

DEFAULT_SNI = "h3.speed.cloudflare.com"


def capture_quic_session(sni: str, timeout: float = 15.0, count: int = 5) -> list[bytes]:
    """Record the first count outbound UDP payloads of one live HTTP/3 session."""
    try:
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection
    except ImportError as error:
        raise RuntimeError("QUIC capture requires aioquic: pip install aioquic") from error

    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, ProtocolNegotiated

    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=H3_ALPN,
        server_name=sni,
        idle_timeout=timeout,
    )
    connection = QuicConnection(configuration=configuration)
    packets = []
    http = None
    handshake_complete = False
    requests_sent = 0
    request_stream = None

    def send_request(method: bytes):
        nonlocal requests_sent, request_stream
        request_stream = connection.get_next_available_stream_id()
        http.send_headers(
            stream_id=request_stream,
            headers=[
                (b":method", method),
                (b":scheme", b"https"),
                (b":authority", sni.encode("idna")),
                (b":path", b"/"),
            ],
            end_stream=True,
        )
        requests_sent += 1

    # One connected socket: no other flow or incoming packet enters the capture.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        address = (socket.gethostbyname(sni), 443)
        sock.connect(address)
        deadline = monotonic() + timeout
        connection.connect(address, now=monotonic())

        while monotonic() < deadline:
            event = connection.next_event()
            while event is not None:
                if isinstance(event, ConnectionTerminated):
                    raise RuntimeError(f"QUIC session terminated: {event.reason_phrase}")
                if isinstance(event, ProtocolNegotiated):
                    if event.alpn_protocol not in H3_ALPN:
                        raise RuntimeError("Server did not negotiate HTTP/3")
                    http = H3Connection(connection)
                if isinstance(event, HandshakeCompleted):
                    if http is None:
                        raise RuntimeError("HTTP/3 was not negotiated")
                    handshake_complete = True
                    send_request(b"GET")
                if http is not None:
                    for http_event in http.handle_event(event):
                        # A short response can finish before five UDP sends.
                        # Use up to two real follow-up HEADs on the same connection.
                        if (
                            isinstance(http_event, (DataReceived, HeadersReceived))
                            and http_event.stream_id == request_stream
                            and http_event.stream_ended
                            and len(packets) < count
                            and requests_sent < 3
                        ):
                            send_request(b"HEAD")
                event = connection.next_event()

            for data, destination in connection.datagrams_to_send(now=monotonic()):
                if destination[:2] != address:
                    raise RuntimeError("QUIC peer address changed during capture")
                if sock.send(data) != len(data):
                    raise RuntimeError("Incomplete UDP send")
                if len(packets) < count:
                    packets.append(data)

            if handshake_complete and len(packets) == count:
                return packets

            now = monotonic()
            timer = connection.get_timer()
            wake = min(deadline, timer) if timer is not None else deadline
            if wake <= now:
                if timer is not None and timer <= now:
                    connection.handle_timer(now=now)
                continue
            sock.settimeout(wake - now)
            try:
                data = sock.recv(65535)
            except socket.timeout:
                now = monotonic()
                if timer is not None and timer <= now:
                    connection.handle_timer(now=now)
            else:
                connection.receive_datagram(data, address, now=monotonic())

    raise RuntimeError(
        f"HTTP/3 capture timed out for {sni}: {len(packets)}/{count} outbound datagrams; "
        f"handshake completed: {handshake_complete}. Try an HTTP/3-capable domain."
    )


def _format_sequence(packets: list[bytes]) -> str:
    if not packets or any(not packet for packet in packets):
        raise RuntimeError("Capture returned an empty packet sequence")
    return "\n".join(
        f"I{index} = <b 0x{packet.hex()}>"
        for index, packet in enumerate(packets, start=1)
    )


def _webrtc_packet_type(packet: bytes) -> str:
    if len(packet) >= 20 and packet[0] < 4 and packet[4:8] == b"\x21\x12\xa4\x42":
        return "stun-request" if packet[:2] == b"\x00\x01" else "stun"
    if len(packet) >= 13 and 20 <= packet[0] <= 25 and packet[1] == 0xfe:
        return "dtls"
    if len(packet) >= 12 and packet[0] >> 6 == 2 and not 192 <= packet[1] <= 223:
        return "srtp"
    return "other"


def _select_webrtc_packets(packets: list[bytes], expected: tuple[str, ...]) -> list[bytes]:
    selected = []
    for packet in packets:
        kind = _webrtc_packet_type(packet)
        wanted = expected[len(selected)]
        if kind == wanted or (wanted == "stun" and kind == "stun-request"):
            selected.append(packet)
            if len(selected) == len(expected):
                break
    return selected


async def _capture_webrtc_session(timeout: float, expected: tuple[str, ...]) -> list[bytes]:
    import asyncio
    from unittest.mock import patch

    try:
        from aiortc import AudioStreamTrack, RTCConfiguration, RTCPeerConnection
        from aioice.ice import StunProtocol
    except ImportError as error:
        raise RuntimeError("STUN/DTLS/SRTP capture requires aiortc: pip install aiortc") from error

    configuration = RTCConfiguration(iceServers=[])
    sender = RTCPeerConnection(configuration)
    receiver = RTCPeerConnection(configuration)
    flows = {}
    result = []
    ready = asyncio.Event()
    receive_datagram = StunProtocol.datagram_received

    def capture_datagram(protocol, data, address):
        # Observe the actual UDP bytes delivered to the other local peer, not
        # a reconstructed STUN message or a generated template.
        receive_datagram(protocol, data, address)
        if ready.is_set() or not isinstance(data, bytes):
            return
        flow = flows.setdefault((protocol, address), [])
        flow.append(data)
        selected = _select_webrtc_packets(flow, expected)
        if len(selected) == len(expected):
            result.extend(selected)
            ready.set()
        elif len(flow) > 1024:
            # Keep the already matched prefix and discard irrelevant traffic.
            flow[:] = selected

    async def exchange():
        sender.addTrack(AudioStreamTrack())
        if expected.count("dtls") >= 3:
            # A real data channel supplies authenticated DTLS application data
            # if the handshake alone has fewer than three UDP datagrams.
            channel = sender.createDataChannel("capture")

            @channel.on("open")
            def on_open():
                channel.send("capture")
        await sender.setLocalDescription(await sender.createOffer())
        await receiver.setRemoteDescription(sender.localDescription)
        await receiver.setLocalDescription(await receiver.createAnswer())
        await sender.setRemoteDescription(receiver.localDescription)
        await ready.wait()
        return result

    try:
        with patch.object(StunProtocol, "datagram_received", capture_datagram):
            try:
                return await asyncio.wait_for(exchange(), timeout)
            except asyncio.TimeoutError as error:
                progress = max((len(_select_webrtc_packets(flow, expected)) for flow in flows.values()), default=0)
                raise RuntimeError(
                    f"Local WebRTC capture timed out: {progress}/{len(expected)} matching datagrams "
                    f"({', '.join(expected)})"
                ) from error
    finally:
        await asyncio.gather(sender.close(), receiver.close())


def capture_webrtc_session(timeout: float, expected: tuple[str, ...]) -> list[bytes]:
    import asyncio

    return asyncio.run(_capture_webrtc_session(timeout, expected))


def generate_quic_only(sni: str = DEFAULT_SNI, timeout: float = 15.0) -> str:
    return _format_sequence(capture_quic_session(sni, timeout))


def _capture_mix(sni: str, timeout: float) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    deadline = monotonic() + timeout
    quic = capture_quic_session(sni, timeout)
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise RuntimeError("Capture timeout exhausted before local WebRTC capture")
    stun, dtls, srtp = capture_webrtc_session(remaining, ("stun-request", "dtls", "srtp"))
    return quic[0], stun, quic[2], dtls, srtp


def generate_session_mix(sni: str = DEFAULT_SNI, timeout: float = 15.0) -> str:
    return _format_sequence(list(_capture_mix(sni, timeout)))


def generate_stun_first_mix(sni: str = DEFAULT_SNI, timeout: float = 15.0) -> str:
    quic1, stun, quic3, dtls, srtp = _capture_mix(sni, timeout)
    return _format_sequence([stun, quic1, quic3, dtls, srtp])


def generate_stun_dtls(timeout: float = 15.0) -> str:
    return _format_sequence(capture_webrtc_session(timeout, ("stun", "stun", "dtls", "dtls", "dtls")))


def generate_webrtc_session(timeout: float = 15.0) -> str:
    return _format_sequence(capture_webrtc_session(timeout, ("stun", "stun", "dtls", "dtls", "srtp")))


I1_GENERATORS = {
    "quic-only": generate_quic_only,
    "session-mix": generate_session_mix,
    "webrtc-session": generate_webrtc_session,
    "stun-first-mix": generate_stun_first_mix,
    "stun-dtls": generate_stun_dtls,
}
