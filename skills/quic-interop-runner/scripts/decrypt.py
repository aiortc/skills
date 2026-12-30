#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["aioquic==1.10.0"]
# ///
"""
Decrypt the QUIC packets of a pcapng capture, using TLS key logs.

  uv run --script decrypt.py sim/trace_node_left.pcap --keylog client/keys.log

This uses parts of aioquic which are not its public API and can change in any
release, so the version above is pinned.
"""

import argparse
import datetime
import ipaddress
import os
import struct
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from aioquic.buffer import Buffer, BufferReadError
from aioquic.quic.crypto import (
    CryptoContext,
    CryptoError,
    CryptoPair,
    next_key_phase,
)
from aioquic.quic.packet import QuicPacketType, QuicProtocolVersion, pull_quic_header
from aioquic.tls import CipherSuite

# Key log labels for each packet type, as (client to server, server to client).
LABELS = {
    QuicPacketType.ZERO_RTT: ("CLIENT_EARLY_TRAFFIC_SECRET", None),
    QuicPacketType.HANDSHAKE: (
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    ),
    QuicPacketType.ONE_RTT: ("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"),
}

# Packet number spaces, used to decode truncated packet numbers.
SPACES = {
    QuicPacketType.INITIAL: "initial",
    QuicPacketType.HANDSHAKE: "handshake",
    QuicPacketType.ZERO_RTT: "application",
    QuicPacketType.ONE_RTT: "application",
}

PACKET_NAMES = {
    QuicPacketType.INITIAL: "initial",
    QuicPacketType.ZERO_RTT: "0rtt",
    QuicPacketType.HANDSHAKE: "handshake",
    QuicPacketType.RETRY: "retry",
    QuicPacketType.VERSION_NEGOTIATION: "vn",
    QuicPacketType.ONE_RTT: "1rtt",
}

# Frames made only of variable-length integer fields.
VARINT_FRAMES = {
    0x04: ("reset_stream", ("id", "error", "final_size")),
    0x05: ("stop_sending", ("id", "error")),
    0x10: ("max_data", ("max",)),
    0x11: ("max_stream_data", ("id", "max")),
    0x12: ("max_streams_bidi", ("max",)),
    0x13: ("max_streams_uni", ("max",)),
    0x14: ("data_blocked", ("limit",)),
    0x15: ("stream_data_blocked", ("id", "limit")),
    0x16: ("streams_blocked_bidi", ("limit",)),
    0x17: ("streams_blocked_uni", ("limit",)),
    0x19: ("retire_connection_id", ("seq",)),
}


@dataclass
class Datagram:
    time: float
    src: tuple[str, int]
    dst: tuple[str, int]
    payload: bytes


@dataclass
class Connection:
    """
    Decryption state for one connection.
    """

    cipher_suite: CipherSuite | None = None
    client_random: str | None = None
    # Header lengths of the destination CIDs, by direction (True = to server).
    cid_lengths: dict[bool, int] = field(default_factory=dict)
    initial_dcids: list[bytes] = field(default_factory=list)
    server_cids: set[bytes] = field(default_factory=set)
    # The keys of every key phase seen, latest first, as packets can be reordered.
    keys: dict[tuple[QuicPacketType, bool], list[CryptoContext]] = field(
        default_factory=dict
    )
    largest_pn: dict[tuple[str, bool], int] = field(default_factory=dict)
    version: int = QuicProtocolVersion.VERSION_1


def read_pcapng(path: str) -> Iterator[Datagram]:
    """
    Yield the UDP datagrams of a pcapng file.
    """
    with open(path, "rb") as fp:
        data = fp.read()

    interfaces: list[tuple[int, float]] = []
    endian = "<"
    offset = 0
    while offset + 12 <= len(data):
        block_type = struct.unpack_from(endian + "I", data, offset)[0]
        if block_type == 0x0A0D0D0A:
            # Section Header Block: the byte-order magic sets the endianness.
            magic = data[offset + 8 : offset + 12]
            endian = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        block_length = struct.unpack_from(endian + "I", data, offset + 4)[0]
        if block_length < 12 or offset + block_length > len(data):
            print("warning: the capture is truncated", file=sys.stderr)
            return
        body = data[offset + 8 : offset + block_length - 4]
        offset += block_length

        if block_type == 1:
            # Interface Description Block.
            link_type = struct.unpack_from(endian + "H", body)[0]
            interfaces.append((link_type, parse_tsresol(body[8:], endian)))
        elif block_type == 6:
            # Enhanced Packet Block.
            interface_id, ts_high, ts_low, captured_length = struct.unpack_from(
                endian + "IIII", body
            )
            link_type, resolution = interfaces[interface_id]
            packet = body[20 : 20 + captured_length]
            datagram = parse_udp(link_type, packet)
            if datagram is not None:
                src, dst, payload = datagram
                time = ((ts_high << 32) | ts_low) * resolution
                yield Datagram(time=time, src=src, dst=dst, payload=payload)


def parse_tsresol(options: bytes, endian: str) -> float:
    """
    Return the timestamp resolution in seconds from an IDB's options.
    """
    offset = 0
    while offset + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, offset)
        if code == 0:
            break
        if code == 9:
            value = options[offset + 4]
            if value & 0x80:
                return 2.0 ** -(value & 0x7F)
            return 10.0**-value
        offset += 4 + (length + 3) // 4 * 4
    return 1e-6


def parse_udp(
    link_type: int, packet: bytes
) -> tuple[tuple[str, int], tuple[str, int], bytes] | None:
    if link_type == 1:
        # Ethernet, possibly with VLAN tags.
        ether_type = struct.unpack_from("!H", packet, 12)[0]
        offset = 14
        while ether_type == 0x8100:
            ether_type = struct.unpack_from("!H", packet, offset + 2)[0]
            offset += 4
        packet = packet[offset:]
    elif link_type == 113:
        # Linux cooked capture.
        packet = packet[16:]
    elif link_type == 276:
        # Linux cooked capture v2.
        packet = packet[20:]
    elif link_type not in (101, 228, 229):
        # Not raw IP.
        return None

    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        header_length = (packet[0] & 0x0F) * 4
        protocol = packet[9]
        src_ip = ipaddress.ip_address(packet[12:16])
        dst_ip = ipaddress.ip_address(packet[16:20])
    elif version == 6:
        header_length = 40
        protocol = packet[6]
        src_ip = ipaddress.ip_address(packet[8:24])
        dst_ip = ipaddress.ip_address(packet[24:40])
    else:
        return None
    if protocol != 17:
        return None

    udp = packet[header_length:]
    if len(udp) < 8:
        return None
    src_port, dst_port, length = struct.unpack_from("!HHH", udp)
    return (str(src_ip), src_port), (str(dst_ip), dst_port), udp[8:length]


def read_keylogs(paths: list[str]) -> dict[str, dict[str, bytes]]:
    """
    Return the key log secrets, as {client random: {label: secret}}.

    Missing key logs are skipped with a warning, as some servers (e.g. nginx,
    haproxy) do not write one.
    """
    secrets: dict[str, dict[str, bytes]] = {}
    for path in paths:
        try:
            fp = open(path)
        except FileNotFoundError:
            print(f"warning: key log {path} not found, skipping", file=sys.stderr)
            continue
        with fp:
            for line in fp:
                parts = line.split()
                if len(parts) == 3 and not line.startswith("#"):
                    label, client_random, secret = parts
                    secrets.setdefault(client_random, {})[label] = bytes.fromhex(secret)
    return secrets


def cipher_suites_for(secret: bytes) -> list[CipherSuite]:
    if len(secret) == 48:
        return [CipherSuite.TLS_AES_256_GCM_SHA384]
    return [
        CipherSuite.TLS_AES_128_GCM_SHA256,
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    ]


def describe_frames(payload: bytes) -> list[str]:
    buf = Buffer(data=payload)
    frames: list[str] = []
    try:
        while not buf.eof():
            frame_type = buf.pull_uint_var()
            if frame_type == 0x00:
                padding = 1
                while not buf.eof() and payload[buf.tell()] == 0:
                    buf.seek(buf.tell() + 1)
                    padding += 1
                frames.append(f"padding({padding})")
            elif frame_type == 0x01:
                frames.append("ping")
            elif frame_type in (0x02, 0x03):
                frames.append(describe_ack(buf, frame_type))
            elif frame_type == 0x06:
                offset = buf.pull_uint_var()
                length = buf.pull_uint_var()
                buf.pull_bytes(length)
                frames.append(f"crypto(off={offset},len={length})")
            elif frame_type == 0x07:
                buf.pull_bytes(buf.pull_uint_var())
                frames.append("new_token")
            elif 0x08 <= frame_type <= 0x0F:
                stream_id = buf.pull_uint_var()
                offset = buf.pull_uint_var() if frame_type & 0x04 else 0
                if frame_type & 0x02:
                    length = buf.pull_uint_var()
                else:
                    length = buf.capacity - buf.tell()
                data = buf.pull_bytes(length)
                fin = ",fin" if frame_type & 0x01 else ""
                frames.append(
                    f"stream(id={stream_id},off={offset},len={length}{fin},"
                    f"{data[:24]!r})"
                )
            elif frame_type in VARINT_FRAMES:
                name, fields = VARINT_FRAMES[frame_type]
                values = ",".join(f"{f}={buf.pull_uint_var()}" for f in fields)
                frames.append(f"{name}({values})")
            elif frame_type == 0x18:
                sequence_number = buf.pull_uint_var()
                retire_prior_to = buf.pull_uint_var()
                cid = buf.pull_bytes(buf.pull_uint8())
                buf.pull_bytes(16)
                retire = (
                    f",retire_prior_to={retire_prior_to}" if retire_prior_to else ""
                )
                frames.append(
                    f"new_connection_id(seq={sequence_number}{retire},cid={cid.hex()})"
                )
            elif frame_type in (0x1A, 0x1B):
                name = "path_challenge" if frame_type == 0x1A else "path_response"
                frames.append(f"{name}({buf.pull_bytes(8).hex()})")
            elif frame_type in (0x1C, 0x1D):
                error_code = buf.pull_uint_var()
                if frame_type == 0x1C:
                    triggering = buf.pull_uint_var()
                    name = f"connection_close(error={error_code},frame={triggering}"
                else:
                    name = f"application_close(error={error_code}"
                reason = buf.pull_bytes(buf.pull_uint_var())
                frames.append(f"{name},{reason!r})")
            elif frame_type == 0x1E:
                frames.append("handshake_done")
            elif frame_type in (0x30, 0x31):
                if frame_type == 0x31:
                    length = buf.pull_uint_var()
                else:
                    length = buf.capacity - buf.tell()
                buf.pull_bytes(length)
                frames.append(f"datagram(len={length})")
            else:
                frames.append(f"unknown({frame_type:#x})")
                break
    except BufferReadError:
        frames.append("truncated")
    return frames


def describe_ack(buf: Buffer, frame_type: int) -> str:
    largest = buf.pull_uint_var()
    delay = buf.pull_uint_var()
    range_count = buf.pull_uint_var()
    first_range = buf.pull_uint_var()
    smallest = largest - first_range
    ranges = [(smallest, largest)]
    for _ in range(range_count):
        gap = buf.pull_uint_var()
        length = buf.pull_uint_var()
        largest = smallest - gap - 2
        smallest = largest - length
        ranges.append((smallest, largest))
    ecn = ""
    if frame_type == 0x03:
        ect0, ect1, ce = (buf.pull_uint_var() for _ in range(3))
        ecn = f",ecn={ect0}/{ect1}/{ce}"
    text = " ".join(f"{lo}" if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)
    return f"ack({text},delay={delay}{ecn})"


class Decryptor:
    def __init__(
        self,
        secrets: dict[str, dict[str, bytes]],
        server_ports: set[int],
        cid_length: int | None,
    ) -> None:
        self.secrets = secrets
        self.server_ports = server_ports
        self.cid_length = cid_length
        # The latest connection of each client address.
        self.connections: dict[tuple[str, int], Connection] = {}

    def candidate_keys(
        self, conn: Connection, packet_type: QuicPacketType, to_server: bool
    ) -> Iterator[tuple[CryptoContext, str | None]]:
        """
        Yield the keys which may protect a packet, with the client random of the
        key log entry they come from.
        """
        if packet_type == QuicPacketType.INITIAL:
            # These keys change after a Retry, or when the version changes.
            for dcid in reversed(conn.initial_dcids):
                pair = CryptoPair()
                pair.setup_initial(cid=dcid, is_client=False, version=conn.version)
                yield (pair.recv if to_server else pair.send), None
            return

        key = (packet_type, to_server)
        if key in conn.keys:
            for crypto in conn.keys[key]:
                yield crypto, None
            return

        labels = LABELS.get(packet_type)
        label = labels and labels[0 if to_server else 1]
        if label is None:
            return
        if conn.client_random is not None:
            randoms = [conn.client_random]
        else:
            randoms = list(self.secrets)
        for client_random in randoms:
            secret = self.secrets[client_random].get(label)
            if secret is None:
                continue
            if conn.cipher_suite is not None:
                cipher_suites = [conn.cipher_suite]
            else:
                cipher_suites = cipher_suites_for(secret)
            for cipher_suite in cipher_suites:
                crypto = CryptoContext()
                crypto.setup(
                    cipher_suite=cipher_suite, secret=secret, version=conn.version
                )
                yield crypto, client_random

    def decrypt(
        self,
        conn: Connection,
        packet: bytes,
        header_length: int,
        packet_type: QuicPacketType,
        to_server: bool,
    ) -> tuple[int, bytes] | None:
        space = (SPACES[packet_type], to_server)
        expected = conn.largest_pn.get(space, -1) + 1
        for crypto, client_random in self.candidate_keys(conn, packet_type, to_server):
            try:
                _, payload, packet_number, update_key = crypto.decrypt_packet(
                    packet, header_length, expected
                )
            except CryptoError:
                continue
            keys = conn.keys.setdefault((packet_type, to_server), [crypto])
            if update_key:
                updated = next_key_phase(crypto)
                # A key update does not change the header protection key (RFC 9001
                # section 6.1).
                updated.hp = crypto.hp
                keys.insert(0, updated)
            if client_random is not None:
                conn.client_random = client_random
                conn.cipher_suite = crypto.cipher_suite
            conn.largest_pn[space] = max(conn.largest_pn.get(space, -1), packet_number)
            return packet_number, payload
        return None

    def decrypt_short(
        self, conn: Connection, packet: bytes, to_server: bool
    ) -> tuple[int, bytes] | None:
        cid_length = conn.cid_lengths.get(to_server, self.cid_length)
        # If the length of the connection ID is not known yet, try them all.
        cid_lengths = range(21) if cid_length is None else [cid_length]
        for cid_length in cid_lengths:
            result = self.decrypt(
                conn, packet, 1 + cid_length, QuicPacketType.ONE_RTT, to_server
            )
            if result is not None:
                conn.cid_lengths[to_server] = cid_length
                return result
        return None

    def process(self, datagram: Datagram) -> Iterator[str]:
        to_server = datagram.dst[1] in self.server_ports
        client = datagram.src if to_server else datagram.dst

        offset = 0
        data = datagram.payload
        while offset < len(data):
            packet = data[offset:]
            if not packet[0] & 0xC0:
                # Padding after the coalesced packets, which RFC 9000 §14.1 allows
                # in datagrams carrying Initial packets.
                yield f"trailing({len(packet)} bytes)"
                return
            elif packet[0] & 0x80:
                buf = Buffer(data=packet)
                try:
                    header = pull_quic_header(buf)
                except (BufferReadError, ValueError) as exc:
                    yield f"malformed long header ({exc})"
                    return
                packet_type = header.packet_type
                packet = packet[: header.packet_length]
                conn = self.connections.setdefault(client, Connection())
                if (
                    to_server
                    and packet_type == QuicPacketType.INITIAL
                    and header.destination_cid not in conn.initial_dcids
                ):
                    if (
                        conn.initial_dcids
                        and header.destination_cid not in conn.server_cids
                    ):
                        # The client reuses its port for a new connection.
                        conn = self.connections[client] = Connection()
                    conn.initial_dcids.append(header.destination_cid)
                if header.version:
                    conn.version = header.version
                conn.cid_lengths[not to_server] = len(header.source_cid)
                if not to_server:
                    conn.server_cids.add(header.source_cid)
                if packet_type in (
                    QuicPacketType.RETRY,
                    QuicPacketType.VERSION_NEGOTIATION,
                ):
                    yield PACKET_NAMES[packet_type]
                    return
                result = self.decrypt(conn, packet, buf.tell(), packet_type, to_server)
            else:
                packet_type = QuicPacketType.ONE_RTT
                if client in self.connections:
                    candidates = [self.connections[client]]
                else:
                    # Either a known connection whose client address changed, or one
                    # whose start was not captured.
                    candidates = [*reversed(self.connections.values()), Connection()]
                for conn in candidates:
                    result = self.decrypt_short(conn, packet, to_server)
                    if result is not None:
                        self.connections[client] = conn
                        break

            name = PACKET_NAMES[packet_type]
            if result is None:
                yield f"{name} undecryptable"
            else:
                packet_number, payload = result
                yield f"{name} pn={packet_number} {' '.join(describe_frames(payload))}"
            offset += len(packet)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("pcap", help="pcapng capture, e.g. sim/trace_node_left.pcap")
    parser.add_argument(
        "--keylog",
        action="append",
        required=True,
        help="SSLKEYLOGFILE, may be repeated (client and server keys.log)",
    )
    parser.add_argument("--port", type=int, help="only show this client port")
    parser.add_argument(
        "--server-port",
        type=int,
        action="append",
        help="server UDP port, may be repeated, e.g. for a preferred address "
        "(default: 443)",
    )
    parser.add_argument(
        "--cid-len",
        type=int,
        help="destination CID length for 1-RTT packets seen before any long header",
    )
    args = parser.parse_args()

    secrets = read_keylogs(args.keylog)
    if not secrets:
        sys.exit("decrypt: no secrets found in the key logs")

    server_ports = set(args.server_port or [443])
    decryptor = Decryptor(
        secrets=secrets,
        server_ports=server_ports,
        cid_length=args.cid_len,
    )
    ignored: Counter[tuple[int, int]] = Counter()
    for datagram in read_pcapng(args.pcap):
        to_server = datagram.dst[1] in server_ports
        if not to_server and datagram.src[1] not in server_ports:
            ignored[(datagram.src[1], datagram.dst[1])] += 1
            continue
        client, server = (
            (datagram.src, datagram.dst) if to_server else (datagram.dst, datagram.src)
        )
        client_port = client[1]
        # A connection can change ports, so decrypt what is not shown too.
        lines = list(decryptor.process(datagram))
        if args.port not in (None, client_port):
            continue
        time = datetime.datetime.fromtimestamp(datagram.time, datetime.timezone.utc)
        direction = "C->S" if to_server else "S->C"
        if len(server_ports) > 1:
            direction += f":{server[1]}"
        prefix = (
            f"{time:%H:%M:%S.%f} {client_port:5} {direction} {len(datagram.payload):5}"
        )
        for line in lines:
            print(f"{prefix} {line}")
            prefix = " " * len(prefix)
    if ignored:
        source, destination = ignored.most_common(1)[0][0]
        print(
            f"warning: ignored {ignored.total()} datagrams without a server port, e.g. "
            f"from port {source} to {destination}: see --server-port",
            file=sys.stderr,
        )


if __name__ == "__main__":
    try:
        main()
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader, such as "head", has all it wants.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
