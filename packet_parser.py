"""Pure-Python IPv4 packet parser and formatter.

Decodes raw IPv4 packets (IP, TCP, UDP, ICMP headers and payloads) using
the standard library ``struct`` module so learners can see exactly how
bytes on the wire map to protocol fields.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import socket
import struct
from typing import Iterable

PROTOCOL_NAMES: dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS/TLS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    8080: "HTTP-ALT",
}

ICMP_TYPES: dict[tuple[int, int], str] = {
    (0, 0): "Echo Reply (Ping)",
    (3, 0): "Destination Net Unreachable",
    (3, 1): "Destination Host Unreachable",
    (3, 3): "Destination Port Unreachable",
    (8, 0): "Echo Request (Ping)",
    (11, 0): "Time Exceeded (TTL=0)",
}


@dataclass
class ParsedPacket:
    """Structured representation of a decoded IPv4 packet."""

    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    protocol_num: int
    ttl: int
    ip_header_len: int
    total_length: int
    src_port: int | None = None
    dst_port: int | None = None
    service: str | None = None
    transport_details: str = ""
    payload_len: int = 0
    payload_hex: str = ""
    payload_ascii: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def format_ipv4(raw_addr: bytes) -> str:
    """Convert 4 raw bytes into dotted-decimal IPv4 string."""
    return socket.inet_ntoa(raw_addr)


def detect_service(src_port: int | None, dst_port: int | None) -> str | None:
    """Infer an application protocol hint from well-known TCP/UDP ports."""
    for port in (dst_port, src_port):
        if port in WELL_KNOWN_PORTS:
            return WELL_KNOWN_PORTS[port]
    return None


def format_payload(payload: bytes, max_bytes: int = 64) -> tuple[str, str]:
    """Return truncated hex and printable-ASCII views of a packet payload."""
    if not payload or max_bytes <= 0:
        return "", ""
    snippet = payload[:max_bytes]
    hex_str = " ".join(f"{byte:02x}" for byte in snippet)
    ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in snippet)
    if len(payload) > max_bytes:
        hex_str += " ..."
        ascii_str += "..."
    return hex_str, ascii_str


def _parse_tcp_flags(flags: int) -> str:
    flag_bits = (
        (0x20, "URG"),
        (0x10, "ACK"),
        (0x08, "PSH"),
        (0x04, "RST"),
        (0x02, "SYN"),
        (0x01, "FIN"),
    )
    active = [name for bit, name in flag_bits if flags & bit]
    return "|".join(active) if active else "NONE"


def parse_ipv4_packet(
    raw_data: bytes,
    timestamp: str = "",
    max_payload_bytes: int = 64,
) -> ParsedPacket:
    """Decode an IPv4 packet (starting at the IP header) into a ParsedPacket."""
    if len(raw_data) < 20:
        raise ValueError(f"Packet too short for IPv4 header: {len(raw_data)} bytes")

    ver_ihl, _tos, total_length, _ident, _flags_frag, ttl, proto_num, _checksum, src_raw, dst_raw = (
        struct.unpack("!BBHHHBBH4s4s", raw_data[:20])
    )
    version = ver_ihl >> 4
    if version != 4:
        raise ValueError(f"Unsupported IP version: {version}")

    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw_data) < ihl:
        raise ValueError(f"Invalid IPv4 header length: {ihl}")

    # Trim trailing padding if the buffer is larger than total_length
    packet_end = min(len(raw_data), total_length) if total_length >= ihl else len(raw_data)
    body = raw_data[ihl:packet_end]

    protocol = PROTOCOL_NAMES.get(proto_num, f"IP-{proto_num}")
    src_ip = format_ipv4(src_raw)
    dst_ip = format_ipv4(dst_raw)

    src_port: int | None = None
    dst_port: int | None = None
    service: str | None = None
    transport_details = ""
    payload = body

    if proto_num == 6 and len(body) >= 20:  # TCP
        src_port, dst_port, seq, ack, offset_reserved_flags = struct.unpack("!HHLLH", body[:14])
        tcp_header_len = (offset_reserved_flags >> 12) * 4
        flags = offset_reserved_flags & 0x3F
        if tcp_header_len < 20 or tcp_header_len > len(body):
            tcp_header_len = 20
        payload = body[tcp_header_len:]
        service = detect_service(src_port, dst_port)
        transport_details = f"Flags=[{_parse_tcp_flags(flags)}] Seq={seq} Ack={ack}"

    elif proto_num == 17 and len(body) >= 8:  # UDP
        src_port, dst_port, udp_len, _udp_sum = struct.unpack("!HHHH", body[:8])
        payload = body[8:]
        service = detect_service(src_port, dst_port)
        transport_details = f"UDP_Len={udp_len}"

    elif proto_num == 1 and len(body) >= 4:  # ICMP
        if len(body) >= 8:
            icmp_type, icmp_code, _icmp_sum, icmp_id, icmp_seq = struct.unpack("!BBHHH", body[:8])
            payload = body[8:]
            meaning = ICMP_TYPES.get((icmp_type, icmp_code), "Other")
            if icmp_type in (0, 8):
                transport_details = (
                    f"Type={icmp_type} Code={icmp_code} ({meaning}) ID={icmp_id} Seq={icmp_seq}"
                )
            else:
                transport_details = f"Type={icmp_type} Code={icmp_code} ({meaning})"
        else:
            icmp_type, icmp_code, _icmp_sum = struct.unpack("!BBH", body[:4])
            payload = body[4:]
            meaning = ICMP_TYPES.get((icmp_type, icmp_code), "Other")
            transport_details = f"Type={icmp_type} Code={icmp_code} ({meaning})"

    payload_hex, payload_ascii = format_payload(payload, max_bytes=max_payload_bytes)

    return ParsedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        protocol_num=proto_num,
        ttl=ttl,
        ip_header_len=ihl,
        total_length=total_length,
        src_port=src_port,
        dst_port=dst_port,
        service=service,
        transport_details=transport_details,
        payload_len=len(payload),
        payload_hex=payload_hex,
        payload_ascii=payload_ascii,
    )


def matches_filter(packet: ParsedPacket, protocol_filter: str) -> bool:
    """Return True if the packet matches the requested protocol/service filter."""
    target = protocol_filter.strip().upper()
    if not target or target == "ALL":
        return True
    if packet.protocol.upper() == target:
        return True
    if packet.service and target in packet.service.upper():
        return True
    return False


def format_packet_display(index: int, packet: ParsedPacket) -> str:
    """Render a human-readable multi-line packet breakdown."""
    src_ep = f"{packet.src_ip}:{packet.src_port}" if packet.src_port is not None else packet.src_ip
    dst_ep = f"{packet.dst_ip}:{packet.dst_port}" if packet.dst_port is not None else packet.dst_ip
    proto_label = f"{packet.protocol} ({packet.service})" if packet.service else packet.protocol

    lines = [
        f"[#{index}] {packet.timestamp} | {proto_label} | {src_ep} -> {dst_ep}",
        f"     IP: TTL={packet.ttl}, IHL={packet.ip_header_len}B, TotalLen={packet.total_length}B",
    ]
    if packet.transport_details:
        lines.append(f"     Transport: {packet.transport_details}")
    if packet.payload_len > 0:
        lines.append(f"     Payload ({packet.payload_len} bytes):")
        lines.append(f"       HEX  : {packet.payload_hex}")
        lines.append(f"       ASCII: {packet.payload_ascii}")
    else:
        lines.append("     Payload: <empty>")
    return "\n".join(lines)


def build_demo_packets() -> Iterable[bytes]:
    """Generate realistic raw IPv4 packets for offline testing and learning."""
    # 1. TCP HTTP GET packet
    http_payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    tcp_hdr = struct.pack("!HHLLHHHH", 54321, 80, 1001, 2002, (5 << 12) | 0x18, 65535, 0, 0)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp_hdr) + len(http_payload),
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton("192.168.1.25"),
        socket.inet_aton("93.184.216.34"),
    )
    yield ip_hdr + tcp_hdr + http_payload

    # 2. UDP DNS query packet
    dns_payload = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    udp_hdr = struct.pack("!HHHH", 51423, 53, 8 + len(dns_payload), 0)
    ip_hdr_udp = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp_hdr) + len(dns_payload),
        2,
        0,
        64,
        17,
        0,
        socket.inet_aton("192.168.1.25"),
        socket.inet_aton("8.8.8.8"),
    )
    yield ip_hdr_udp + udp_hdr + dns_payload

    # 3. ICMP Echo Request (Ping)
    icmp_payload = b"abcdefghijklmnopqrstuvwabcdefghi"
    icmp_hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    ip_hdr_icmp = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(icmp_hdr) + len(icmp_payload),
        3,
        0,
        128,
        1,
        0,
        socket.inet_aton("192.168.1.25"),
        socket.inet_aton("1.1.1.1"),
    )
    yield ip_hdr_icmp + icmp_hdr + icmp_payload

    # 4. TCP SYN packet to HTTPS (port 443)
    tcp_syn = struct.pack("!HHLLHHHH", 60112, 443, 999001, 0, (5 << 12) | 0x02, 64240, 0, 0)
    ip_hdr_syn = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp_syn),
        4,
        0,
        64,
        6,
        0,
        socket.inet_aton("192.168.1.25"),
        socket.inet_aton("142.250.190.78"),
    )
    yield ip_hdr_syn + tcp_syn
