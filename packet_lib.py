"""
packet_lib.py
Minimal, dependency-free packet-crafting helpers used to build a valid
PCAP file byte-by-byte (no scapy/tshark required). Produces correctly
checksummed Ethernet / ARP / IPv4 / TCP / UDP / DNS frames so the
resulting .pcap opens cleanly in real Wireshark.
"""
import struct
import socket

# ---------------------------------------------------------------------------
# Checksums
# ---------------------------------------------------------------------------

def checksum(data: bytes) -> int:
    """Standard Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def mac_to_bytes(mac: str) -> bytes:
    return bytes(int(b, 16) for b in mac.split(":"))


def ip_to_bytes(ip: str) -> bytes:
    return socket.inet_aton(ip)


# ---------------------------------------------------------------------------
# Layer 2: Ethernet / ARP
# ---------------------------------------------------------------------------

ETHERTYPE_IP = 0x0800
ETHERTYPE_ARP = 0x0806


def build_eth(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    return mac_to_bytes(dst_mac) + mac_to_bytes(src_mac) + struct.pack("!H", ethertype) + payload


def build_arp(op: int, sha: str, spa: str, tha: str, tpa: str) -> bytes:
    """op: 1 = request, 2 = reply"""
    tha_bytes = mac_to_bytes(tha) if tha != "00:00:00:00:00:00" else b"\x00" * 6
    return struct.pack("!HHBBH", 1, ETHERTYPE_IP, 6, 4, op) + \
        mac_to_bytes(sha) + ip_to_bytes(spa) + tha_bytes + ip_to_bytes(tpa)


# ---------------------------------------------------------------------------
# Layer 3: IPv4
# ---------------------------------------------------------------------------

def build_ip(src: str, dst: str, proto: int, payload: bytes, ident: int, ttl: int = 64) -> bytes:
    version_ihl = (4 << 4) | 5
    tos = 0
    total_len = 20 + len(payload)
    flags_frag = 0x4000  # Don't Fragment
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, tos, total_len, ident, flags_frag,
        ttl, proto, 0, ip_to_bytes(src), ip_to_bytes(dst),
    )
    csum = checksum(header)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, tos, total_len, ident, flags_frag,
        ttl, proto, csum, ip_to_bytes(src), ip_to_bytes(dst),
    )
    return header + payload


PROTO_TCP = 6
PROTO_UDP = 17


# ---------------------------------------------------------------------------
# Layer 4: TCP / UDP
# ---------------------------------------------------------------------------

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def _pseudo_header(src: str, dst: str, proto: int, seg_len: int) -> bytes:
    return ip_to_bytes(src) + ip_to_bytes(dst) + struct.pack("!BBH", 0, proto, seg_len)


def build_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int,
              flags: int, payload: bytes = b"", window: int = 64240) -> bytes:
    offset_reserved = (5 << 4)
    header_no_csum = struct.pack(
        "!HHIIBBHHH",
        sport, dport, seq, ack, offset_reserved, flags, window, 0, 0,
    )
    segment = header_no_csum + payload
    pseudo = _pseudo_header(src_ip, dst_ip, PROTO_TCP, len(segment))
    csum = checksum(pseudo + segment)
    header = struct.pack(
        "!HHIIBBHHH",
        sport, dport, seq, ack, offset_reserved, flags, window, csum, 0,
    )
    return header + payload


def build_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header_no_csum = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = _pseudo_header(src_ip, dst_ip, PROTO_UDP, length)
    csum = checksum(pseudo + header_no_csum + payload)
    if csum == 0:
        csum = 0xFFFF
    header = struct.pack("!HHHH", sport, dport, length, csum)
    return header + payload


# ---------------------------------------------------------------------------
# Application layer: minimal DNS message builder
# ---------------------------------------------------------------------------

def encode_dns_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        out += struct.pack("!B", len(label)) + label.encode()
    return out + b"\x00"


def build_dns_query(txn_id: int, qname: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txn_id, 0x0100, 1, 0, 0, 0)  # standard query, recursion desired
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, 1)  # QTYPE, QCLASS=IN
    return header + question


def build_dns_response(txn_id: int, qname: str, answer_ip: str, qtype: int = 1, ttl: int = 300) -> bytes:
    header = struct.pack("!HHHHHH", txn_id, 0x8180, 1, 1, 0, 0)  # standard response, no error
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    # answer uses a pointer (0xC00C) back to the name in the question section
    answer = struct.pack("!HHHIH", 0xC00C, qtype, 1, ttl, 4) + ip_to_bytes(answer_ip)
    return header + question + answer


# ---------------------------------------------------------------------------
# PCAP file writer
# ---------------------------------------------------------------------------

class PcapWriter:
    """Writes a classic (libpcap) format .pcap file, Ethernet link type."""

    def __init__(self, path: str):
        self.f = open(path, "wb")
        # magic, version_major, version_minor, thiszone, sigfigs, snaplen, network(1=Ethernet)
        self.f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

    def write_packet(self, ts: float, data: bytes):
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        self.f.write(struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data)))
        self.f.write(data)

    def close(self):
        self.f.close()
