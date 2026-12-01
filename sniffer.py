"""Basic Network Sniffer (Task 1).

Captures and analyzes network packets using either Python's built-in ``socket``
library, ``scapy`` (optional), or an offline ``demo`` mode for learning and
verification without administrator privileges.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import platform
import socket
import sys
from typing import Callable

from packet_parser import (
    ParsedPacket,
    build_demo_packets,
    format_packet_display,
    matches_filter,
    parse_ipv4_packet,
)
from scapy_capture import capture_with_scapy, is_scapy_available


def list_local_ipv4_addresses() -> list[str]:
    """Return non-loopback IPv4 addresses bound to the local machine."""
    addresses: list[str] = []
    hostname = socket.gethostname()
    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip not in addresses:
                addresses.append(ip)
    except socket.gaierror:
        pass

    # Fallback: determine primary outbound interface IP without sending traffic.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("8.8.8.8", 80))
            primary_ip = probe.getsockname()[0]
            if primary_ip not in addresses:
                addresses.insert(0, primary_ip)
    except OSError:
        pass

    if "127.0.0.1" not in addresses:
        addresses.append("127.0.0.1")
    return addresses


def detect_default_host() -> str:
    """Pick the most likely active local IPv4 address for Windows raw sockets."""
    ips = list_local_ipv4_addresses()
    for ip in ips:
        if not ip.startswith("127."):
            return ip
    return "127.0.0.1"


def capture_with_raw_socket(
    host: str,
    count: int,
    max_payload_bytes: int,
    on_packet: Callable[[ParsedPacket], None],
) -> None:
    """Capture IPv4 packets using Python's standard-library raw socket."""
    system = platform.system()
    if system == "Windows":
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sniffer.bind((host, 0))
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    else:
        # On Linux/Unix, AF_PACKET captures Ethernet frames (14-byte header).
        sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))

    captured = 0
    try:
        while count <= 0 or captured < count:
            raw_buffer, _addr = sniffer.recvfrom(65535)
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            ip_bytes = raw_buffer if system == "Windows" else raw_buffer[14:]
            try:
                parsed = parse_ipv4_packet(
                    ip_bytes,
                    timestamp=ts,
                    max_payload_bytes=max_payload_bytes,
                )
            except ValueError:
                continue
            captured += 1
            on_packet(parsed)
    finally:
        if system == "Windows":
            try:
                sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        sniffer.close()


def run_demo_capture(
    count: int,
    max_payload_bytes: int,
    on_packet: Callable[[ParsedPacket], None],
) -> None:
    """Replay built-in sample packets so users can inspect parsing without admin rights."""
    packets = list(build_demo_packets())
    limit = len(packets) if count <= 0 else min(count, len(packets))
    for raw_pkt in packets[:limit]:
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        parsed = parse_ipv4_packet(raw_pkt, timestamp=ts, max_payload_bytes=max_payload_bytes)
        on_packet(parsed)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Basic Network Sniffer: capture and analyze IPv4 packets in Python."
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "socket", "scapy", "demo"),
        default="auto",
        help="Capture backend: auto (prefers scapy if installed, else raw socket), socket, scapy, or demo.",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Local IPv4 address to bind in socket mode (default: auto-detected active IP).",
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Network interface name for scapy mode (e.g., Wi-Fi, Ethernet, eth0).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=20,
        help="Number of matching packets to display (0 = capture until Ctrl+C). Default: 20.",
    )
    parser.add_argument(
        "--protocol",
        default="ALL",
        help="Filter displayed packets by protocol or service (ALL, TCP, UDP, ICMP, DNS, HTTP, HTTPS).",
    )
    parser.add_argument(
        "--payload-bytes",
        type=int,
        default=64,
        help="Maximum payload bytes to print in hex/ASCII preview. Default: 64.",
    )
    parser.add_argument(
        "--save-json",
        default=None,
        help="Optional file path to save captured packet summaries as JSON.",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List detected local IPv4 addresses and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.list_interfaces:
        print("Detected local IPv4 addresses:")
        for ip in list_local_ipv4_addresses():
            print(f"  - {ip}")
        print(f"Scapy installed: {'yes' if is_scapy_available() else 'no'}")
        return 0

    mode = args.mode
    if mode == "auto":
        mode = "scapy" if is_scapy_available() else "socket"

    host = args.host or detect_default_host()
    matched_packets: list[ParsedPacket] = []
    proto_counts: Counter[str] = Counter()

    def handle_packet(packet: ParsedPacket) -> None:
        if not matches_filter(packet, args.protocol):
            return
        index = len(matched_packets) + 1
        matched_packets.append(packet)
        proto_counts[packet.protocol] += 1
        print(format_packet_display(index, packet))
        print("-" * 72)

    print("=== Basic Network Sniffer ===")
    print(f"Mode     : {mode}")
    if mode == "socket":
        print(f"Bind IP  : {host}")
    elif mode == "scapy":
        print(f"Interface: {args.interface or 'default'}")
    print(f"Filter   : {args.protocol.upper()}")
    print(f"Count    : {'unlimited (Ctrl+C to stop)' if args.count == 0 else args.count}")
    print("=" * 72)

    try:
        if mode == "demo":
            run_demo_capture(args.count, args.payload_bytes, handle_packet)
        elif mode == "scapy":
            capture_with_scapy(args.interface, args.count, args.payload_bytes, handle_packet)
        else:
            # Note: socket count counts raw captured IPv4 packets before protocol filtering;
            # pass 0 when filtering if you want to wait for N filtered packets.
            raw_limit = 0 if args.protocol.upper() != "ALL" else args.count

            def _filtered_stop(packet: ParsedPacket) -> None:
                handle_packet(packet)
                if args.count > 0 and len(matched_packets) >= args.count:
                    raise StopIteration

            try:
                capture_with_raw_socket(host, raw_limit, args.payload_bytes, _filtered_stop)
            except StopIteration:
                pass

    except PermissionError:
        print(
            "\n[!] Permission denied opening a raw socket.\n"
            "    On Windows: run PowerShell or Command Prompt as Administrator.\n"
            "    On Linux/macOS: run with sudo.\n"
            "    To test the packet analyzer right now without admin rights, run:\n"
            "      python sniffer.py --mode demo",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"\n[!] Capture error ({exc}).", file=sys.stderr)
        if mode == "scapy":
            print(
                "    Tip: On Windows, Scapy live sniffing requires Npcap (https://npcap.com).\n"
                "    You can also use the built-in socket mode as Administrator:\n"
                "      python sniffer.py --mode socket",
                file=sys.stderr,
            )
        return 1
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")

    print("\n=== Capture Summary ===")
    print(f"Total displayed packets: {len(matched_packets)}")
    for proto, total in proto_counts.most_common():
        print(f"  {proto}: {total}")

    if args.save_json:
        out_path = Path(args.save_json)
        out_path.write_text(
            json.dumps([pkt.to_dict() for pkt in matched_packets], indent=2),
            encoding="utf-8",
        )
        print(f"Saved JSON report to: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
