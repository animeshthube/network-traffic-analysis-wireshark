"""
analyze_pcap.py
A dependency-free PCAP reader/analyzer (no scapy/pyshark required).
Parses pcap/sample_capture.pcap and prints the same kind of summary
statistics you'd pull from Wireshark's Statistics > Protocol Hierarchy
and various display filters.

Usage:
    python analysis/analyze_pcap.py
"""
import struct
import socket
import sys
import os
from collections import Counter, defaultdict

PCAP_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pcap", "sample_capture.pcap")


def read_pcap(path):
    """Yields (timestamp, raw_bytes) for each packet in a classic-format pcap file."""
    with open(path, "rb") as f:
        global_header = f.read(24)
        magic = struct.unpack("<I", global_header[:4])[0]
        if magic != 0xa1b2c3d4:
            raise ValueError("Not a little-endian classic pcap file")
        while True:
            rec_header = f.read(16)
            if len(rec_header) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", rec_header)
            data = f.read(incl_len)
            yield ts_sec + ts_usec / 1_000_000, data


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_ethernet(data):
    dst = mac_str(data[0:6])
    src = mac_str(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    return dst, src, ethertype, data[14:]


def parse_arp(payload):
    op = struct.unpack("!H", payload[6:8])[0]
    sha = mac_str(payload[8:14])
    spa = socket.inet_ntoa(payload[14:18])
    tpa = socket.inet_ntoa(payload[24:28])
    return {"op": "request" if op == 1 else "reply", "sha": sha, "spa": spa, "tpa": tpa}


def parse_ip(payload):
    ihl = (payload[0] & 0x0F) * 4
    proto = payload[9]
    src = socket.inet_ntoa(payload[12:16])
    dst = socket.inet_ntoa(payload[16:20])
    return proto, src, dst, payload[ihl:]


TCP_FLAG_NAMES = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK")]


def parse_tcp(payload):
    sport, dport, seq, ack, offset_reserved = struct.unpack("!HHIIB", payload[0:13])
    flags = payload[13]
    data_offset = (offset_reserved >> 4) * 4
    flag_names = [name for bit, name in TCP_FLAG_NAMES if flags & bit]
    return {"sport": sport, "dport": dport, "flags": flag_names, "payload": payload[data_offset:]}


def parse_udp(payload):
    sport, dport, length = struct.unpack("!HHH", payload[0:6])
    return {"sport": sport, "dport": dport, "payload": payload[8:]}


def decode_dns_name(data, offset):
    labels = []
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset + length].decode(errors="replace"))
        offset += length
    return ".".join(labels), offset


def parse_dns(payload):
    if len(payload) < 12:
        return None
    txn_id, flags, qdcount, ancount = struct.unpack("!HHHH", payload[0:8])
    is_response = bool(flags & 0x8000)
    qname = ""
    if qdcount > 0:
        qname, _ = decode_dns_name(payload, 12)
    return {"is_response": is_response, "qname": qname, "ancount": ancount}


def analyze():
    packets = list(read_pcap(PCAP_PATH))

    proto_counter = Counter()
    arp_events = []
    dns_events = []
    http_events = []
    tls_events = []
    tcp_handshakes = 0
    syn_no_synack = defaultdict(set)  # src_ip -> set(dst_ports) with SYN sent
    synack_seen = defaultdict(set)
    port_scan_candidates = defaultdict(set)

    for ts, raw in packets:
        dst_mac, src_mac, ethertype, payload = parse_ethernet(raw)

        if ethertype == 0x0806:
            proto_counter["ARP"] += 1
            arp_events.append((ts, parse_arp(payload)))
            continue

        if ethertype != 0x0800:
            proto_counter["Other"] += 1
            continue

        proto, src_ip, dst_ip, ip_payload = parse_ip(payload)

        if proto == 6:  # TCP
            tcp = parse_tcp(ip_payload)
            proto_counter["TCP"] += 1

            if "SYN" in tcp["flags"] and "ACK" not in tcp["flags"]:
                port_scan_candidates[src_ip].add(tcp["dport"])
            if set(tcp["flags"]) == {"SYN", "ACK"}:
                tcp_handshakes += 1

            if tcp["dport"] == 80 or tcp["sport"] == 80:
                if tcp["payload"].startswith((b"GET", b"POST", b"HTTP/")):
                    proto_counter["HTTP"] += 1
                    first_line = tcp["payload"].split(b"\r\n")[0].decode(errors="replace")
                    http_events.append((ts, src_ip, dst_ip, first_line))
            if tcp["dport"] == 443 or tcp["sport"] == 443:
                if tcp["payload"][:1] in (b"\x16", b"\x17"):
                    proto_counter["TLS/HTTPS"] += 1
                    record_type = "Handshake" if tcp["payload"][:1] == b"\x16" else "Application Data"
                    tls_events.append((ts, src_ip, dst_ip, record_type))

        elif proto == 17:  # UDP
            udp = parse_udp(ip_payload)
            if udp["sport"] == 53 or udp["dport"] == 53:
                proto_counter["DNS"] += 1
                dns = parse_dns(udp["payload"])
                if dns:
                    dns_events.append((ts, src_ip, dst_ip, dns))
            else:
                proto_counter["UDP (other)"] += 1

    # Suspicious: any source IP that sent SYNs to 5+ distinct ports = likely port scan
    suspicious_scanners = {ip: ports for ip, ports in port_scan_candidates.items() if len(ports) >= 5}

    # Suspicious: ARP replies claiming the same IP from different MACs = possible spoofing
    ip_to_macs = defaultdict(set)
    for ts, ev in arp_events:
        if ev["op"] == "reply":
            ip_to_macs[ev["spa"]].add(ev["sha"])
    spoofed_ips = {ip: macs for ip, macs in ip_to_macs.items() if len(macs) > 1}

    return {
        "total_packets": len(packets),
        "proto_counter": proto_counter,
        "arp_events": arp_events,
        "dns_events": dns_events,
        "http_events": http_events,
        "tls_events": tls_events,
        "tcp_handshakes": tcp_handshakes,
        "suspicious_scanners": suspicious_scanners,
        "spoofed_ips": spoofed_ips,
    }


def print_report(r):
    print("=" * 60)
    print("NETWORK TRAFFIC ANALYSIS SUMMARY")
    print("=" * 60)
    print(f"Total packets captured: {r['total_packets']}")
    print()
    print("Protocol breakdown:")
    for proto, count in r["proto_counter"].most_common():
        print(f"  {proto:15s} {count}")
    print()
    print(f"TCP three-way handshakes observed (SYN-ACK seen): {r['tcp_handshakes']}")
    print()
    print(f"DNS queries/responses: {len(r['dns_events'])}")
    for ts, src, dst, dns in r["dns_events"]:
        kind = "response" if dns["is_response"] else "query"
        print(f"  [{kind}] {src} -> {dst}  {dns['qname']}")
    print()
    print(f"HTTP requests/responses seen: {len(r['http_events'])}")
    for ts, src, dst, line in r["http_events"]:
        print(f"  {src} -> {dst}: {line}")
    print()
    print(f"TLS/HTTPS records seen: {len(r['tls_events'])}")
    for ts, src, dst, kind in r["tls_events"]:
        print(f"  {src} -> {dst}: {kind}")
    print()
    print(f"ARP events: {len(r['arp_events'])}")
    for ts, ev in r["arp_events"]:
        print(f"  {ev['op']:8s} sha={ev['sha']} spa={ev['spa']} tpa={ev['tpa']}")
    print()
    print("=" * 60)
    print("SUSPICIOUS ACTIVITY")
    print("=" * 60)
    if r["suspicious_scanners"]:
        for ip, ports in r["suspicious_scanners"].items():
            print(f"  [PORT SCAN] {ip} sent SYNs to {len(ports)} distinct ports: {sorted(ports)}")
    else:
        print("  No port scan patterns detected.")
    if r["spoofed_ips"]:
        for ip, macs in r["spoofed_ips"].items():
            print(f"  [ARP SPOOFING] IP {ip} claimed by multiple MACs: {sorted(macs)}")
    else:
        print("  No ARP spoofing patterns detected.")


if __name__ == "__main__":
    report = analyze()
    print_report(report)
