import contextlib
import importlib.util
import io
import os
import re
import runpy
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import (
    QuicProtocolVersion,
    encode_quic_retry,
    pull_quic_header,
)
from aioquic.tls import CipherSuite
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / "skills/quic-interop-runner/scripts/decrypt.py"
module_spec = importlib.util.spec_from_file_location("decrypt", SCRIPT)
decrypt = importlib.util.module_from_spec(module_spec)
# Creating a dataclass looks for its module there.
sys.modules["decrypt"] = decrypt
module_spec.loader.exec_module(decrypt)

CLIENT = ("193.167.0.100", 50000)
SERVER = ("193.167.100.100", 443)
CLIENT_IPV6 = ("fd00:cafe:cafe::100", 50000)
SERVER_IPV6 = ("fd00:cafe:cafe:100::100", 443)
# 2030-01-01 10:00:00 UTC
START = 1893492000


def block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    body += bytes(-len(body) % 4)
    length = struct.pack(endian + "I", len(body) + 12)
    return struct.pack(endian + "I", block_type) + length + body + length


def section_block(endian: str = "<") -> bytes:
    return block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)


def interface_block(
    link_type: int = 1, options: bytes = b"", endian: str = "<"
) -> bytes:
    return block(1, struct.pack(endian + "HHI", link_type, 0, 0) + options, endian)


def packet_block(packet: bytes, ticks: int, endian: str = "<") -> bytes:
    header = struct.pack(
        endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(packet), len(packet)
    )
    return block(6, header + packet, endian)


def ip_packet(src, dst, payload: bytes) -> bytes:
    udp = struct.pack("!HHHH", src[1], dst[1], 8 + len(payload), 0) + payload
    src_ip, dst_ip = (decrypt.ipaddress.ip_address(a[0]) for a in (src, dst))
    if src_ip.version == 6:
        header = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64)
    else:
        header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
    return header + src_ip.packed + dst_ip.packed + udp


def ethernet(packet: bytes, vlan: bool = False) -> bytes:
    ether_type = 0x86DD if packet[0] >> 4 == 6 else 0x0800
    tag = struct.pack("!HH", 0x8100, 1) if vlan else b""
    return bytes(12) + tag + struct.pack("!H", ether_type) + packet


def capture(datagrams) -> bytes:
    """
    Build a capture of (source, destination, payload) datagrams, 1 ms apart.
    """
    return (
        section_block()
        + interface_block()
        + b"".join(
            packet_block(
                ethernet(ip_packet(src, dst, payload)), START * 10**6 + i * 1000
            )
            for i, (src, dst, payload) in enumerate(datagrams)
        )
    )


def generate_certificate():
    private_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "server")])
    now = decrypt.datetime.datetime.now(decrypt.datetime.timezone.utc)
    day = decrypt.datetime.timedelta(days=1)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(1)
        .not_valid_before(now - day)
        .not_valid_after(now + day)
        .sign(private_key, hashes.SHA256())
    )
    return certificate, private_key


class Exchange:
    """
    A client and a server which exchange datagrams, and what a capture would hold.
    """

    certificate, private_key = generate_certificate()

    def __init__(
        self,
        *,
        src=CLIENT,
        dst=SERVER,
        retry=False,
        tickets=None,
        ticket=None,
        versions=(QuicProtocolVersion.VERSION_1,),
        **options,
    ) -> None:
        self.keylog = io.StringIO()
        self.src, self.dst = src, dst
        self.datagrams: list[tuple] = []
        self.new_tickets: list = []
        self.client = QuicConnection(
            configuration=QuicConfiguration(
                alpn_protocols=["hq-interop"],
                secrets_log_file=self.keylog,
                original_version=QuicProtocolVersion.VERSION_1,
                session_ticket=ticket,
                supported_versions=list(versions),
                verify_mode=0,
                **options,
            ),
            session_ticket_handler=self.new_tickets.append,
        )
        self.now = 0.0
        self.client.connect(dst, now=self.now)
        original_cid = self.client.original_destination_connection_id
        if retry:
            self.retry(original_cid)

        tickets = {} if tickets is None else tickets
        self.tickets = tickets
        self.server = QuicConnection(
            configuration=QuicConfiguration(
                alpn_protocols=["hq-interop"],
                certificate=self.certificate,
                is_client=False,
                private_key=self.private_key,
                supported_versions=list(versions),
            ),
            original_destination_connection_id=original_cid,
            retry_source_connection_id=b"retrycid" if retry else None,
            session_ticket_fetcher=tickets.get,
            session_ticket_handler=lambda t: tickets.update({t.ticket: t}),
        )

    def retry(self, original_cid: bytes) -> None:
        """
        Answer the client's first datagrams with a Retry.
        """
        for data, _ in self.client.datagrams_to_send(now=self.now):
            self.datagrams.append((self.src, self.dst, data))
        header = pull_quic_header(decrypt.Buffer(data=data))
        data = encode_quic_retry(
            version=header.version,
            source_cid=b"retrycid",
            destination_cid=header.source_cid,
            original_destination_cid=original_cid,
            retry_token=b"token",
        )
        self.datagrams.append((self.dst, self.src, data))
        self.client.receive_datagram(data, self.dst, now=self.now)

    def run(self) -> None:
        """
        Deliver datagrams until both sides have nothing left to send.
        """
        idle = False
        while not idle:
            idle = True
            for sender, receiver, src, dst in (
                (self.client, self.server, self.src, self.dst),
                (self.server, self.client, self.dst, self.src),
            ):
                for data, _ in sender.datagrams_to_send(now=self.now):
                    self.datagrams.append((src, dst, data))
                    receiver.receive_datagram(data, src, now=self.now)
                    idle = False
            self.now += 0.05


class DecryptTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write_files(self, pcap: bytes, keylog: str) -> list[str]:
        (self.directory / "trace.pcap").write_bytes(pcap)
        (self.directory / "keys.log").write_text(keylog)
        return [
            str(self.directory / "trace.pcap"),
            "--keylog",
            str(self.directory / "keys.log"),
        ]

    def run_main(self, pcap: bytes, keylog: str, *args: str) -> list[str]:
        """
        Run the script on a capture, and return the lines which it prints.
        """
        output = io.StringIO()
        with (
            patch("sys.argv", ["decrypt.py", *self.write_files(pcap, keylog), *args]),
            contextlib.redirect_stdout(output),
        ):
            decrypt.main()
        return output.getvalue().splitlines()

    def test_broken_pipe(self) -> None:
        exchange = Exchange()
        exchange.run()
        args = self.write_files(capture(exchange.datagrams), exchange.keylog.getvalue())
        with (
            tempfile.TemporaryFile("w") as output,
            patch("sys.argv", ["decrypt.py", *args]),
            patch("sys.stdout") as stdout,
        ):
            original = os.dup(output.fileno())
            self.addCleanup(os.close, original)
            stdout.fileno.return_value = output.fileno()
            # The output is buffered, so the error only shows when flushing it.
            stdout.flush.side_effect = BrokenPipeError
            runpy.run_path(str(SCRIPT), run_name="__main__")
            stdout.flush.assert_called_once_with()

            # What is still written is discarded.
            output.write("More text.")
            output.flush()
            self.assertEqual(os.fstat(original).st_size, 0)

    def test_cipher_suites(self) -> None:
        for cipher_suite in (
            CipherSuite.TLS_AES_128_GCM_SHA256,
            CipherSuite.TLS_AES_256_GCM_SHA384,
            CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        ):
            with self.subTest(cipher_suite=cipher_suite):
                exchange = Exchange(cipher_suites=[cipher_suite])
                exchange.run()
                lines = self.run_main(
                    capture(exchange.datagrams), exchange.keylog.getvalue()
                )
                self.assertTrue(any("handshake_done" in line for line in lines))
                self.assertFalse(any("undecryptable" in line for line in lines))

    def test_client_address_change(self) -> None:
        other = Exchange(src=(CLIENT[0], 50002))
        other.run()
        exchange = Exchange(
            versions=[QuicProtocolVersion.VERSION_2, QuicProtocolVersion.VERSION_1]
        )
        exchange.run()
        exchange.client.request_key_update()
        exchange.client.send_ping(1)
        exchange.run()
        start = len(exchange.datagrams)
        exchange.src = (CLIENT[0], 50001)
        exchange.client.send_stream_data(0, b"tea")
        exchange.run()
        datagrams = [
            *exchange.datagrams[:start],
            # Another connection starts before the address changes.
            *other.datagrams,
            *exchange.datagrams[start:],
        ]
        pcap = capture(datagrams)
        keylog = exchange.keylog.getvalue() + other.keylog.getvalue()
        lines = self.run_main(pcap, keylog)
        text = "\n".join(lines)
        self.assertRegex(text, r" 50001 C->S +\d+ 1rtt pn=\d+ .*b'tea'")
        self.assertRegex(text, r" 50001 S->C +\d+ 1rtt pn=\d+ .*path_challenge")
        self.assertEqual(
            self.run_main(pcap, keylog, "--port", "50001"),
            [line for line in lines if " 50001 " in line],
        )
        # aioquic 1.10.0 protects one Initial packet with the keys of version 1.
        self.assertEqual(text.count("undecryptable"), 1)

    def test_connection(self) -> None:
        exchange = Exchange()
        exchange.run()
        exchange.client.send_stream_data(0, b"GET /teapot\r\n", end_stream=True)
        exchange.run()
        exchange.client.close(error_code=0, reason_phrase="bye")
        exchange.run()
        lines = self.run_main(capture(exchange.datagrams), exchange.keylog.getvalue())

        self.assertRegex(
            lines[0],
            r"^10:00:00\.000000 50000 C->S  1\d\d\d initial pn=0 crypto\(off=0,len=\d+",
        )
        text = "\n".join(lines)
        self.assertRegex(text, r"S->C +\d+ initial pn=\d+ ack\(0-1,delay=\d+\) crypto")
        # Coalesced packets are aligned with the first one of the datagram.
        self.assertRegex(text, r"\n {33}handshake pn=\d+ crypto\(off=0,len=")
        self.assertIn(r"stream(id=0,off=0,len=13,fin,b'GET /teapot\r\n')", text)
        self.assertIn("application_close(error=0,b'bye')", text)
        self.assertNotIn("undecryptable", text)

    def test_connection_id_length(self) -> None:
        exchange = Exchange()
        exchange.run()
        start = len(exchange.datagrams)
        exchange.client.send_ping(1)
        exchange.run()
        # The capture holds no long header to learn the lengths from.
        pcap = capture(exchange.datagrams[start:])
        keylog = exchange.keylog.getvalue()
        for args in ([], ["--cid-len", "8"]):
            with self.subTest(args=args):
                lines = self.run_main(pcap, keylog, *args)
                self.assertRegex(lines[0], r"1rtt pn=\d+ .*ping")
                self.assertFalse(any("undecryptable" in line for line in lines))
        lines = self.run_main(pcap, keylog, "--cid-len", "4")
        self.assertIn("1rtt undecryptable", lines[0])

    def test_corrupted_packets(self) -> None:
        exchange = Exchange()
        exchange.run()
        datagrams = [
            (src, dst, data[:-1] + bytes([data[-1] ^ 1]))
            if len(data) < 100
            else (src, dst, data)
            for src, dst, data in exchange.datagrams
        ]
        src, dst, data = datagrams[0]
        corrupted = (src, dst, data[:100] + b"tea" + data[103:])
        datagrams = [corrupted, *datagrams, corrupted]
        lines = self.run_main(capture(datagrams), exchange.keylog.getvalue())
        text = "\n".join(lines)
        self.assertIn("handshake_done", text)
        self.assertIn("1rtt undecryptable", text)
        self.assertIn("initial undecryptable", lines[0])
        self.assertIn("initial undecryptable", lines[-1])

    def test_early_data(self) -> None:
        first = Exchange()
        first.run()
        second = Exchange(tickets=first.tickets, ticket=first.new_tickets[0])
        second.client.send_stream_data(0, b"early", end_stream=True)
        second.run()
        lines = self.run_main(capture(second.datagrams), second.keylog.getvalue())
        self.assertRegex(
            "\n".join(lines), r"0rtt pn=\d+ .*stream\(id=0,off=0,len=5,fin,b'early'\)"
        )

    def test_frames(self) -> None:
        for data, expected in (
            ("00 00 00 01", ["padding(3)", "ping"]),
            ("02 0a 05 00 02", ["ack(8-10,delay=5)"]),
            ("02 0a 05 01 00 02 01", ["ack(10 5-6,delay=5)"]),
            ("03 0a 05 00 00 01 02 03", ["ack(10,delay=5,ecn=1/2/3)"]),
            ("04 04 05 06", ["reset_stream(id=4,error=5,final_size=6)"]),
            ("06 01 02 ff ff", ["crypto(off=1,len=2)"]),
            ("07 02 ff ff 01", ["new_token", "ping"]),
            ("08 04 61 62", ["stream(id=4,off=0,len=2,b'ab')"]),
            ("0f 04 03 01 61", ["stream(id=4,off=3,len=1,fin,b'a')"]),
            ("10 09", ["max_data(max=9)"]),
            (
                "18 01 00 02 abcd" + "00" * 16,
                ["new_connection_id(seq=1,cid=abcd)"],
            ),
            (
                "18 03 02 02 abcd" + "00" * 16,
                ["new_connection_id(seq=3,retire_prior_to=2,cid=abcd)"],
            ),
            ("1a 0102030405060708", ["path_challenge(0102030405060708)"]),
            ("1b 0102030405060708", ["path_response(0102030405060708)"]),
            ("1c 0a 06 02 6f6f", ["connection_close(error=10,frame=6,b'oo')"]),
            ("1d 0a 00", ["application_close(error=10,b'')"]),
            ("1e", ["handshake_done"]),
            ("30 01 02 03", ["datagram(len=3)"]),
            ("31 01 02 01", ["datagram(len=1)", "ping"]),
            ("21 01", ["unknown(0x21)"]),
            ("06 01 05 ff", ["truncated"]),
        ):
            with self.subTest(data=data):
                self.assertEqual(decrypt.describe_frames(bytes.fromhex(data)), expected)

    def test_ipv6(self) -> None:
        exchange = Exchange(src=CLIENT_IPV6, dst=SERVER_IPV6)
        exchange.run()
        lines = self.run_main(capture(exchange.datagrams), exchange.keylog.getvalue())
        self.assertTrue(any("handshake_done" in line for line in lines))

    def test_key_update(self) -> None:
        exchange = Exchange()
        exchange.run()
        exchange.client.send_stream_data(0, b"old keys")
        exchange.run()
        late = exchange.datagrams[-2]
        for data in (b"first update", b"second update"):
            exchange.client.request_key_update()
            for _ in range(2):
                exchange.client.send_stream_data(0, data)
                exchange.run()
        # Packets can arrive after the keys were updated.
        exchange.datagrams.remove(late)
        exchange.datagrams.append(late)
        lines = self.run_main(capture(exchange.datagrams), exchange.keylog.getvalue())
        text = "\n".join(lines)
        self.assertIn("b'old keys'", lines[-1])
        self.assertEqual(text.count("b'first update'"), 2)
        self.assertEqual(text.count("b'second update'"), 2)
        self.assertNotIn("undecryptable", text)

    def test_keylog_missing(self) -> None:
        args = [*self.write_files(capture([]), "# no secrets\n"), "--keylog", "absent"]
        stderr = io.StringIO()
        with (
            patch("sys.argv", ["decrypt.py", *args]),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as cm,
        ):
            decrypt.main()
        self.assertEqual(cm.exception.code, "decrypt: no secrets found in the key logs")
        self.assertEqual(
            stderr.getvalue(), "warning: key log absent not found, skipping\n"
        )

    def test_keys_missing(self) -> None:
        exchange = Exchange()
        exchange.run()
        # A program can stop before it logs all of its secrets.
        keylog = "".join(
            line
            for line in exchange.keylog.getvalue().splitlines(keepends=True)
            if not line.startswith("SERVER_HANDSHAKE_TRAFFIC_SECRET")
        )
        text = "\n".join(self.run_main(capture(exchange.datagrams), keylog))
        self.assertIn("handshake undecryptable", text)
        self.assertIn("handshake_done", text)

    def test_malformed_packets(self) -> None:
        exchange = Exchange()
        exchange.run()
        datagrams = [
            # A long header which stops after the version.
            (CLIENT, SERVER, bytes.fromhex("c000000001")),
            # A Handshake packet, for which there are no keys.
            (SERVER, CLIENT, bytes.fromhex("e0000000010000 4014") + bytes(20)),
            # A 0-RTT packet from the server, which never sends any.
            (SERVER, CLIENT, bytes.fromhex("d0000000010000 4014") + bytes(20)),
        ]
        lines = self.run_main(capture(datagrams), exchange.keylog.getvalue())
        self.assertIn("malformed long header", lines[0])
        self.assertIn("handshake undecryptable", lines[1])
        self.assertIn("0rtt undecryptable", lines[2])

    def test_pcapng(self) -> None:
        packet = ip_packet(CLIENT, SERVER, b"tea")
        # An option to skip, then the resolution of the timestamps.
        nanoseconds = struct.pack("<HH4sHHB3x", 2, 3, b"eth\0", 9, 1, 9)
        binary = struct.pack("<HHB3x", 9, 1, 0x80 | 10)
        end = struct.pack("<HH", 0, 0)
        for name, pcap in (
            ("ethernet", capture([(CLIENT, SERVER, b"tea")])),
            (
                "vlan",
                section_block()
                + interface_block()
                + packet_block(ethernet(packet, vlan=True), START * 10**6),
            ),
            (
                "big endian",
                section_block(">")
                + interface_block(endian=">")
                + packet_block(ethernet(packet), START * 10**6, ">"),
            ),
            (
                "linux cooked",
                section_block()
                + interface_block(113, nanoseconds)
                + packet_block(bytes(16) + packet, START * 10**9),
            ),
            (
                "linux cooked v2",
                section_block()
                + interface_block(276, binary)
                + packet_block(bytes(20) + packet, START * 2**10),
            ),
            (
                "raw",
                section_block()
                + interface_block(101, end)
                + packet_block(packet, START * 10**6),
            ),
        ):
            with self.subTest(name=name):
                path = self.directory / "trace.pcap"
                path.write_bytes(pcap)
                (datagram,) = decrypt.read_pcapng(str(path))
                self.assertAlmostEqual(datagram.time, START, places=3)
                self.assertEqual(datagram.src, CLIENT)
                self.assertEqual(datagram.dst, SERVER)
                self.assertEqual(datagram.payload, b"tea")

    def test_pcapng_other_packets(self) -> None:
        tcp = bytearray(ip_packet(CLIENT, SERVER, b"tea"))
        tcp[9] = 6
        for name, link_type, packet in (
            ("unknown link type", 147, b"tea"),
            ("empty", 101, b""),
            ("not IP", 101, b"\x00"),
            ("not UDP", 101, bytes(tcp)),
            ("fragment", 101, bytes(tcp[:9]) + b"\x11" + bytes(tcp[10:24])),
        ):
            with self.subTest(name=name):
                self.assertIsNone(decrypt.parse_udp(link_type, packet))

    def test_port_ignored(self) -> None:
        pcap = capture(
            [
                (CLIENT, (SERVER[0], 4443), b"tea"),
                ((SERVER[0], 4443), (CLIENT[0], 50001), b"tea"),
            ]
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(self.run_main(pcap, "CLIENT_RANDOM 00 00\n"), [])
        self.assertEqual(
            stderr.getvalue(),
            "warning: ignored 2 datagrams without a server port, e.g. from port 50000 "
            "to 4443: see --server-port\n",
        )

    def test_port_reused(self) -> None:
        exchanges = [Exchange(), Exchange()]
        for exchange in exchanges:
            exchange.run()
            exchange.client.send_stream_data(0, b"tea")
            exchange.run()
        lines = self.run_main(
            capture(exchanges[0].datagrams + exchanges[1].datagrams),
            "".join(exchange.keylog.getvalue() for exchange in exchanges),
        )
        text = "\n".join(lines)
        self.assertEqual(text.count("handshake_done"), 2)
        self.assertEqual(text.count("b'tea'"), 2)
        self.assertNotIn("undecryptable", text)

    def test_pcapng_truncated(self) -> None:
        pcap = capture([(CLIENT, SERVER, b"tea"), (CLIENT, SERVER, b"tea")])
        for name, data in (
            ("incomplete block", pcap[:-4]),
            ("invalid length", pcap[: -len(pcap) // 4] + bytes(64)),
        ):
            with self.subTest(name=name):
                path = self.directory / "trace.pcap"
                path.write_bytes(data)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    self.assertLessEqual(len(list(decrypt.read_pcapng(str(path)))), 1)
                self.assertEqual(
                    stderr.getvalue(), "warning: the capture is truncated\n"
                )

    def test_pinned_version(self) -> None:
        # The tests must run with the version which the script uses.
        dependency = re.search(r'"(aioquic==[\d.]+)"', SCRIPT.read_text())[1]
        requirements = (ROOT / "requirements/test.txt").read_text().splitlines()
        self.assertIn(dependency, requirements)

    def test_ports(self) -> None:
        exchange = Exchange()
        exchange.run()
        first = exchange.datagrams[0][2]
        datagrams = [
            (CLIENT, SERVER, first),
            ((CLIENT[0], 50001), SERVER, first),
            ((CLIENT[0], 50001), (SERVER[0], 4443), first),
        ]
        pcap, keylog = capture(datagrams), exchange.keylog.getvalue()
        with contextlib.redirect_stderr(io.StringIO()):
            lines = self.run_main(pcap, keylog, "--port", "50001")
        self.assertEqual(len(lines), 1)
        self.assertIn(" 50001 C->S  ", lines[0])
        lines = self.run_main(
            pcap, keylog, "--server-port", "443", "--server-port", "4443"
        )
        self.assertEqual(
            [line.split()[2] for line in lines], ["C->S:443", "C->S:443", "C->S:4443"]
        )

    def test_retry(self) -> None:
        exchange = Exchange(retry=True)
        exchange.run()
        lines = self.run_main(capture(exchange.datagrams), exchange.keylog.getvalue())
        text = "\n".join(lines)
        self.assertRegex(text, r"S->C +\d+ retry\n.* C->S +\d+ initial pn=2 crypto")
        self.assertIn("handshake_done", text)
        self.assertNotIn("undecryptable", text)

    def test_trailing_padding(self) -> None:
        exchange = Exchange()
        exchange.run()
        src, dst, data = exchange.datagrams[0]
        lines = self.run_main(
            capture([(src, dst, data + bytes(10))]), exchange.keylog.getvalue()
        )
        self.assertIn("initial pn=0", lines[0])
        self.assertEqual(lines[1].strip(), "trailing(10 bytes)")

    def test_version_change(self) -> None:
        exchange = Exchange(
            versions=[QuicProtocolVersion.VERSION_2, QuicProtocolVersion.VERSION_1]
        )
        exchange.run()
        self.assertEqual(exchange.client._version, QuicProtocolVersion.VERSION_2)
        exchange.client.request_key_update()
        exchange.client.send_ping(1)
        exchange.run()
        lines = self.run_main(capture(exchange.datagrams), exchange.keylog.getvalue())
        text = "\n".join(lines)
        self.assertRegex(text, r"S->C +\d+ initial pn=0 ack\(0-1,delay=0\) crypto")
        self.assertIn("handshake_done", text)
        self.assertRegex(lines[-2], r"C->S +\d+ 1rtt pn=\d+ ping")

    def test_version_negotiation(self) -> None:
        data = bytes.fromhex("80000000000000 00000001")
        lines = self.run_main(
            capture([(SERVER, CLIENT, data)]), "CLIENT_RANDOM 00 00\n"
        )
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith(" vn"))
