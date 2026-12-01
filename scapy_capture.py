"""Optional Scapy capture backend.

Provides packet capture via ``scapy`` when installed (along with Npcap on
Windows), converting captured IPv4 packets into raw bytes for unified parsing
with ``packet_parser.py`` or extracting Layer 2 Ethernet/ARP details.
"""

from __future__ import annotations

from datetime import datetime
import importlib
from typing import Any, Callable

from packet_parser import ParsedPacket, format_payload, parse_ipv4_packet


def is_scapy_available() -> bool:
    """Return True if scapy can be imported."""
    try:
        importlib.import_module("scapy.all")
        return True
    except ImportError:
        return False


def capture_with_scapy(
    interface: str | None,
    count: int,
    max_payload_bytes: int,
    on_packet: Callable[[ParsedPacket], None],
) -> None:
    """Capture live packets using Scapy and pass ParsedPacket objects to callback."""
    try:
        scapy_all = importlib.import_module("scapy.all")
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Run `pip install -r requirements.txt` or use `--mode socket`."
        ) from exc

    ARP = scapy_all.ARP
    Ether = scapy_all.Ether
    IP = scapy_all.IP
    Raw = scapy_all.Raw
    sniff = scapy_all.sniff

    def _handle_scapy_packet(pkt: Any) -> None:
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        if pkt.haslayer(IP):
            raw_ip = bytes(pkt[IP])
            parsed = parse_ipv4_packet(raw_ip, timestamp=ts, max_payload_bytes=max_payload_bytes)
            on_packet(parsed)
            return

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            payload_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            hex_str, ascii_str = format_payload(payload_bytes, max_bytes=max_payload_bytes)
            parsed = ParsedPacket(
                timestamp=ts,
                src_ip=str(arp.psrc),
                dst_ip=str(arp.pdst),
                protocol="ARP",
                protocol_num=0,
                ttl=0,
                ip_header_len=0,
                total_length=len(pkt),
                transport_details=f"op={arp.op} src_mac={arp.hwsrc} dst_mac={arp.hwdst}",
                payload_len=len(payload_bytes),
                payload_hex=hex_str,
                payload_ascii=ascii_str,
            )
            on_packet(parsed)
            return

        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            payload_bytes = bytes(pkt.payload)
            hex_str, ascii_str = format_payload(payload_bytes, max_bytes=max_payload_bytes)
            parsed = ParsedPacket(
                timestamp=ts,
                src_ip=str(eth.src),
                dst_ip=str(eth.dst),
                protocol=f"ETH-0x{eth.type:04x}",
                protocol_num=0,
                ttl=0,
                ip_header_len=0,
                total_length=len(pkt),
                payload_len=len(payload_bytes),
                payload_hex=hex_str,
                payload_ascii=ascii_str,
            )
            on_packet(parsed)

    sniff_kwargs: dict[str, Any] = {
        "prn": _handle_scapy_packet,
        "store": False,
    }
    if interface:
        sniff_kwargs["iface"] = interface
    if count > 0:
        sniff_kwargs["count"] = count

    sniff(**sniff_kwargs)
