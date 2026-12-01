"""Unit tests for packet_parser and sniffer CLI helpers."""

import socket
import struct
import unittest

from packet_parser import (
    build_demo_packets,
    format_packet_display,
    format_payload,
    matches_filter,
    parse_ipv4_packet,
)
from sniffer import main as sniffer_main


class TestPacketParser(unittest.TestCase):
    def test_parse_tcp_http_packet(self) -> None:
        payload = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
        tcp_hdr = struct.pack("!HHLLHHHH", 50000, 80, 123, 456, (5 << 12) | 0x18, 65535, 0, 0)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(tcp_hdr) + len(payload),
            10,
            0,
            64,
            6,
            0,
            socket.inet_aton("10.0.0.5"),
            socket.inet_aton("93.184.216.34"),
        )
        pkt = parse_ipv4_packet(ip_hdr + tcp_hdr + payload, timestamp="12:00:00.000")

        self.assertEqual(pkt.protocol, "TCP")
        self.assertEqual(pkt.src_ip, "10.0.0.5")
        self.assertEqual(pkt.dst_ip, "93.184.216.34")
        self.assertEqual(pkt.src_port, 50000)
        self.assertEqual(pkt.dst_port, 80)
        self.assertEqual(pkt.service, "HTTP")
        self.assertIn("PSH", pkt.transport_details)
        self.assertIn("ACK", pkt.transport_details)
        self.assertEqual(pkt.payload_len, len(payload))
        self.assertIn("GET / HTTP/1.1", pkt.payload_ascii)

    def test_parse_udp_dns_packet(self) -> None:
        dns_bytes = b"\x12\x34\x01\x00\x00\x01"
        udp_hdr = struct.pack("!HHHH", 55111, 53, 8 + len(dns_bytes), 0)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp_hdr) + len(dns_bytes),
            11,
            0,
            64,
            17,
            0,
            socket.inet_aton("192.168.1.10"),
            socket.inet_aton("8.8.8.8"),
        )
        pkt = parse_ipv4_packet(ip_hdr + udp_hdr + dns_bytes)

        self.assertEqual(pkt.protocol, "UDP")
        self.assertEqual(pkt.src_port, 55111)
        self.assertEqual(pkt.dst_port, 53)
        self.assertEqual(pkt.service, "DNS")
        self.assertEqual(pkt.payload_len, len(dns_bytes))

    def test_parse_icmp_echo_request(self) -> None:
        icmp_payload = b"ping-data"
        icmp_hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 2)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(icmp_hdr) + len(icmp_payload),
            12,
            0,
            128,
            1,
            0,
            socket.inet_aton("192.168.1.10"),
            socket.inet_aton("1.1.1.1"),
        )
        pkt = parse_ipv4_packet(ip_hdr + icmp_hdr + icmp_payload)

        self.assertEqual(pkt.protocol, "ICMP")
        self.assertIn("Echo Request", pkt.transport_details)
        self.assertEqual(pkt.payload_ascii, "ping-data")

    def test_rejects_short_or_non_ipv4_packet(self) -> None:
        with self.assertRaises(ValueError):
            parse_ipv4_packet(b"\x45\x00\x00")
        with self.assertRaises(ValueError):
            parse_ipv4_packet(b"\x60" + b"\x00" * 19)  # IPv6 version nibble

    def test_format_payload_truncation(self) -> None:
        hex_str, ascii_str = format_payload(b"ABCDEF\x00\x01", max_bytes=4)
        self.assertEqual(hex_str, "41 42 43 44 ...")
        self.assertEqual(ascii_str, "ABCD...")

    def test_demo_packets_and_filtering(self) -> None:
        parsed = [parse_ipv4_packet(raw, timestamp="00:00:00.000") for raw in build_demo_packets()]
        self.assertEqual(len(parsed), 4)
        self.assertEqual(sum(1 for p in parsed if matches_filter(p, "TCP")), 2)
        self.assertEqual(sum(1 for p in parsed if matches_filter(p, "DNS")), 1)
        rendered = format_packet_display(1, parsed[0])
        self.assertIn("192.168.1.25:54321 -> 93.184.216.34:80", rendered)

    def test_cli_demo_mode(self) -> None:
        exit_code = sniffer_main(["--mode", "demo", "--count", "4"])
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
