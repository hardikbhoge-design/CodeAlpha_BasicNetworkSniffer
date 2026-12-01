# Task 1: Basic Network Sniffer (Python)

A modular Python network packet sniffer and protocol analyzer built for learning how network traffic flows and how packet headers are structured.

It supports:
- **Standard-library raw `socket` mode** (zero external dependencies; parses IPv4, TCP, UDP, and ICMP headers byte-by-byte with `struct`)
- **Optional `scapy` mode** (Layer 2 Ethernet/ARP + IPv4 capture when `scapy` and Npcap/libpcap are installed)
- **Offline `demo` mode** (replays sample HTTP/TCP, DNS/UDP, ICMP, and TLS/TCP packets so you can inspect packet dissection immediately without administrator rights)

---

## Project Structure

- `sniffer.py` — Main CLI program for capturing, filtering, displaying, and exporting packets.
- `packet_parser.py` — Pure-Python binary packet decoder (`struct.unpack`) for IPv4, TCP, UDP, ICMP, service port detection, and Hex/ASCII payload previews.
- `scapy_capture.py` — Optional Scapy capture backend.
- `tests/test_packet_parser.py` — Unit tests verifying packet decoding, filtering, and formatting.
- `requirements.txt` — Optional `scapy` dependency.
- `assets/sample_capture.jpg` — Sample screenshot of live packet capture output.

---

## How Packet Structure & Data Flow Work

When data moves across an IPv4 network, it is encapsulated in layers:

```text
[ IPv4 Header (20+ bytes) ] -> [ Transport Header (TCP / UDP / ICMP) ] -> [ Application Payload ]
```

1. **IPv4 Header (`20` bytes minimum)**
   - **Source IP & Destination IP**: Where the packet came from and where it is going.
   - **Protocol Number**: Identifies the next layer (`1` = ICMP, `6` = TCP, `17` = UDP).
   - **TTL (Time To Live)**: Decremented by each router hop to prevent infinite routing loops.
2. **Transport Layer**
   - **TCP (Transmission Control Protocol)**: Connection-oriented; tracks `Src/Dst Port`, `Seq/Ack` numbers, and control flags (`SYN`, `ACK`, `PSH`, `FIN`, `RST`).
   - **UDP (User Datagram Protocol)**: Lightweight, connectionless; carries `Src/Dst Port` and length (commonly used for DNS on port `53`).
   - **ICMP (Internet Control Message Protocol)**: Diagnostic/control messages such as `Echo Request` / `Echo Reply` (`ping`).
3. **Payload**
   - The actual application data (e.g., plaintext HTTP headers, DNS queries, or encrypted TLS bytes).

---

## Quick Start

### 1. Test immediately with Demo Mode (no admin required)
```bash
python sniffer.py --mode demo
```

Filter demo output by protocol or service:
```bash
python sniffer.py --mode demo --protocol TCP
python sniffer.py --mode demo --protocol DNS
```

Save captured output to JSON:
```bash
python sniffer.py --mode demo --save-json capture_report.json
```

### 2. Live Capture with Built-in `socket` Mode (Windows & Linux)
Raw sockets require elevated privileges:
- **Windows**: Open PowerShell or Command Prompt **as Administrator**
- **Linux / macOS**: Prefix with `sudo`

List available local IPv4 interfaces:
```bash
python sniffer.py --list-interfaces
```

Run live capture (captures 20 packets by default):
```bash
python sniffer.py --mode socket --count 20
```

Bind to a specific local IP and filter only TCP traffic:
```bash
python sniffer.py --mode socket --host 192.168.1.25 --protocol TCP --count 15
```

Capture continuously until `Ctrl+C`:
```bash
python sniffer.py --mode socket --count 0
```

### 3. Optional: Live Capture with `scapy`
On Windows, install [Npcap](https://npcap.com/) (enable *"Install Npcap in WinPcap API-compatible Mode"*), then install `scapy`:
```bash
pip install -r requirements.txt
python sniffer.py --mode scapy --count 20
```

---

## Sample Output

Live packet capture showing ICMP Echo Request/Reply packets, UDP DNS queries/responses, and capture summary statistics:

![Sample live packet capture output](assets/sample_capture.jpg)

---

## Running Unit Tests

```bash
python -m unittest discover -s tests -v
```
