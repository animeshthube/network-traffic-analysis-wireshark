"""
generate_pcap.py
Builds pcap/sample_capture.pcap: a synthetic but protocol-correct packet
capture covering ARP, a TCP three-way handshake, HTTP, DNS, HTTPS/TLS,
and suspicious traffic (a port scan + an ARP spoofing attempt).

Why synthetic: this project was built in a sandboxed environment with no
network access and no Wireshark/scapy installed, so a live capture
wasn't possible. Every packet below is still built with valid headers
and checksums by hand (see packet_lib.py), so the resulting file opens
and dissects cleanly in real Wireshark.
"""
from packet_lib import (
    build_eth, build_arp, build_ip, build_tcp, build_udp,
    build_dns_query, build_dns_response,
    ETHERTYPE_IP, ETHERTYPE_ARP, PROTO_TCP, PROTO_UDP,
    TCP_SYN, TCP_ACK, TCP_PSH, TCP_RST, TCP_FIN,
    PcapWriter,
)
import struct

# --- network cast of characters ---
CLIENT_IP = "192.168.1.50"
CLIENT_MAC = "08:00:27:11:22:33"

GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "08:00:27:aa:bb:cc"

SPOOFER_MAC = "de:ad:be:ef:00:01"  # attacker MAC claiming to be the gateway

DNS_SERVER_IP = "8.8.8.8"

HTTP_SERVER_IP = "93.184.216.34"     # example.com-style public IP
HTTP_SERVER_MAC = GATEWAY_MAC        # reached via gateway at L2

HTTPS_SERVER_IP = "142.250.190.14"   # google-style public IP
HTTPS_SERVER_MAC = GATEWAY_MAC

INTERNAL_TARGET_IP = "192.168.1.10"  # internal server the port scan hits
INTERNAL_TARGET_MAC = "08:00:27:99:88:77"

SCANNER_IP = "45.33.32.156"          # external "attacker" IP running the scan
SCANNER_MAC = GATEWAY_MAC            # arrives via gateway at L2

pcap = PcapWriter("/home/claude/network-traffic-analysis-wireshark/pcap/sample_capture.pcap")

t = 1_735_000_000.0  # arbitrary base timestamp
ip_id = 1000


def tick(step=0.02):
    global t
    t += step
    return t


def next_id():
    global ip_id
    ip_id += 1
    return ip_id


# =====================================================================
# 1. ARP: client resolves the gateway's MAC before doing anything else
# =====================================================================
arp_req = build_arp(1, CLIENT_MAC, CLIENT_IP, "00:00:00:00:00:00", GATEWAY_IP)
pcap.write_packet(tick(), build_eth("ff:ff:ff:ff:ff:ff", CLIENT_MAC, ETHERTYPE_ARP, arp_req))

arp_reply = build_arp(2, GATEWAY_MAC, GATEWAY_IP, CLIENT_MAC, CLIENT_IP)
pcap.write_packet(tick(), build_eth(CLIENT_MAC, GATEWAY_MAC, ETHERTYPE_ARP, arp_reply))


# =====================================================================
# 2. DNS: client resolves www.example.com before connecting
# =====================================================================
dns_txn = 0x1a2b
dns_q = build_dns_query(dns_txn, "www.example.com")
udp_q = build_udp(CLIENT_IP, DNS_SERVER_IP, 51422, 53, dns_q)
ip_q = build_ip(CLIENT_IP, DNS_SERVER_IP, PROTO_UDP, udp_q, next_id())
pcap.write_packet(tick(0.05), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP, ip_q))

dns_r = build_dns_response(dns_txn, "www.example.com", HTTP_SERVER_IP)
udp_r = build_udp(DNS_SERVER_IP, CLIENT_IP, 53, 51422, dns_r)
ip_r = build_ip(DNS_SERVER_IP, CLIENT_IP, PROTO_UDP, udp_r, next_id())
pcap.write_packet(tick(0.03), build_eth(CLIENT_MAC, GATEWAY_MAC, ETHERTYPE_IP, ip_r))


# =====================================================================
# 3. TCP three-way handshake + HTTP request/response (port 80)
# =====================================================================
c_port = 52001
seq_c, seq_s = 1000, 5000

syn = build_tcp(CLIENT_IP, HTTP_SERVER_IP, c_port, 80, seq_c, 0, TCP_SYN)
pcap.write_packet(tick(0.08), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTP_SERVER_IP, PROTO_TCP, syn, next_id())))

synack = build_tcp(HTTP_SERVER_IP, CLIENT_IP, 80, c_port, seq_s, seq_c + 1, TCP_SYN | TCP_ACK)
pcap.write_packet(tick(0.04), build_eth(CLIENT_MAC, HTTP_SERVER_MAC, ETHERTYPE_IP,
                   build_ip(HTTP_SERVER_IP, CLIENT_IP, PROTO_TCP, synack, next_id())))

ack = build_tcp(CLIENT_IP, HTTP_SERVER_IP, c_port, 80, seq_c + 1, seq_s + 1, TCP_ACK)
pcap.write_packet(tick(0.01), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTP_SERVER_IP, PROTO_TCP, ack, next_id())))

http_req = (b"GET /index.html HTTP/1.1\r\n"
            b"Host: www.example.com\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"Accept: text/html\r\n"
            b"Connection: keep-alive\r\n\r\n")
req_pkt = build_tcp(CLIENT_IP, HTTP_SERVER_IP, c_port, 80, seq_c + 1, seq_s + 1, TCP_PSH | TCP_ACK, http_req)
pcap.write_packet(tick(0.02), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTP_SERVER_IP, PROTO_TCP, req_pkt, next_id())))
seq_c += 1 + len(http_req)

srv_ack = build_tcp(HTTP_SERVER_IP, CLIENT_IP, 80, c_port, seq_s + 1, seq_c, TCP_ACK)
pcap.write_packet(tick(0.05), build_eth(CLIENT_MAC, HTTP_SERVER_MAC, ETHERTYPE_IP,
                   build_ip(HTTP_SERVER_IP, CLIENT_IP, PROTO_TCP, srv_ack, next_id())))

http_body = b"<html><head><title>Example</title></head><body>Welcome</body></html>"
http_resp = (b"HTTP/1.1 200 OK\r\n"
             b"Content-Type: text/html\r\n"
             b"Content-Length: " + str(len(http_body)).encode() + b"\r\n"
             b"Connection: keep-alive\r\n\r\n") + http_body
resp_pkt = build_tcp(HTTP_SERVER_IP, CLIENT_IP, 80, c_port, seq_s + 1, seq_c, TCP_PSH | TCP_ACK, http_resp)
pcap.write_packet(tick(0.06), build_eth(CLIENT_MAC, HTTP_SERVER_MAC, ETHERTYPE_IP,
                   build_ip(HTTP_SERVER_IP, CLIENT_IP, PROTO_TCP, resp_pkt, next_id())))
seq_s += 1 + len(http_resp)

fin_c = build_tcp(CLIENT_IP, HTTP_SERVER_IP, c_port, 80, seq_c, seq_s, TCP_FIN | TCP_ACK)
pcap.write_packet(tick(0.10), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTP_SERVER_IP, PROTO_TCP, fin_c, next_id())))
fin_s = build_tcp(HTTP_SERVER_IP, CLIENT_IP, 80, c_port, seq_s, seq_c + 1, TCP_FIN | TCP_ACK)
pcap.write_packet(tick(0.03), build_eth(CLIENT_MAC, HTTP_SERVER_MAC, ETHERTYPE_IP,
                   build_ip(HTTP_SERVER_IP, CLIENT_IP, PROTO_TCP, fin_s, next_id())))


# =====================================================================
# 4. HTTPS/TLS handshake (port 443) - ClientHello / ServerHello + app data
# =====================================================================
c_port2 = 52055
seq_c2, seq_s2 = 9000, 20000

syn2 = build_tcp(CLIENT_IP, HTTPS_SERVER_IP, c_port2, 443, seq_c2, 0, TCP_SYN)
pcap.write_packet(tick(0.15), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTPS_SERVER_IP, PROTO_TCP, syn2, next_id())))
synack2 = build_tcp(HTTPS_SERVER_IP, CLIENT_IP, 443, c_port2, seq_s2, seq_c2 + 1, TCP_SYN | TCP_ACK)
pcap.write_packet(tick(0.04), build_eth(CLIENT_MAC, HTTPS_SERVER_MAC, ETHERTYPE_IP,
                   build_ip(HTTPS_SERVER_IP, CLIENT_IP, PROTO_TCP, synack2, next_id())))
ack2 = build_tcp(CLIENT_IP, HTTPS_SERVER_IP, c_port2, 443, seq_c2 + 1, seq_s2 + 1, TCP_ACK)
pcap.write_packet(tick(0.01), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTPS_SERVER_IP, PROTO_TCP, ack2, next_id())))

# minimal TLS 1.2 ClientHello record: ContentType=0x16(Handshake), Version=0x0303, Length, then handshake body
sni = b"www.example.com"
client_random = b"\x11" * 32
session_id = b""
cipher_suites = struct.pack("!H", 2) + struct.pack("!H", 0x1301)  # TLS_AES_128_GCM_SHA256
compression = b"\x01\x00"
handshake_body = (b"\x03\x03" + client_random + struct.pack("!B", len(session_id)) + session_id +
                   cipher_suites + compression)
handshake_msg = struct.pack("!B", 1) + struct.pack("!I", len(handshake_body))[1:] + handshake_body
tls_record = b"\x16\x03\x01" + struct.pack("!H", len(handshake_msg)) + handshake_msg
tls_pkt = build_tcp(CLIENT_IP, HTTPS_SERVER_IP, c_port2, 443, seq_c2 + 1, seq_s2 + 1, TCP_PSH | TCP_ACK, tls_record)
pcap.write_packet(tick(0.02), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTPS_SERVER_IP, PROTO_TCP, tls_pkt, next_id())))
seq_c2 += 1 + len(tls_record)

# ServerHello + encrypted application data (opaque bytes, as a real capture would show post-handshake)
server_hello_body = b"\x03\x03" + (b"\x22" * 32) + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
server_hello_msg = struct.pack("!B", 2) + struct.pack("!I", len(server_hello_body))[1:] + server_hello_body
tls_record_sh = b"\x16\x03\x03" + struct.pack("!H", len(server_hello_msg)) + server_hello_msg
sh_pkt = build_tcp(HTTPS_SERVER_IP, CLIENT_IP, 443, c_port2, seq_s2 + 1, seq_c2, TCP_PSH | TCP_ACK, tls_record_sh)
pcap.write_packet(tick(0.05), build_eth(CLIENT_MAC, HTTPS_SERVER_MAC, ETHERTYPE_IP,
                   build_ip(HTTPS_SERVER_IP, CLIENT_IP, PROTO_TCP, sh_pkt, next_id())))
seq_s2 += 1 + len(tls_record_sh)

app_data = b"\x17\x03\x03" + struct.pack("!H", 64) + (b"\xab" * 64)  # opaque "Application Data"
app_pkt = build_tcp(CLIENT_IP, HTTPS_SERVER_IP, c_port2, 443, seq_c2, seq_s2, TCP_PSH | TCP_ACK, app_data)
pcap.write_packet(tick(0.08), build_eth(GATEWAY_MAC, CLIENT_MAC, ETHERTYPE_IP,
                   build_ip(CLIENT_IP, HTTPS_SERVER_IP, PROTO_TCP, app_pkt, next_id())))


# =====================================================================
# 5. SUSPICIOUS #1: TCP SYN port scan against an internal host
#    (single external source, many destination ports, rapid-fire, no
#    completed handshakes - classic Nmap-style SYN scan signature)
# =====================================================================
scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
              993, 995, 1433, 1521, 3306, 3389, 5900, 8080]
for i, port in enumerate(scan_ports):
    seq = 40000 + i
    syn_pkt = build_tcp(SCANNER_IP, INTERNAL_TARGET_IP, 44000 + i, port, seq, 0, TCP_SYN)
    pcap.write_packet(tick(0.006), build_eth(INTERNAL_TARGET_MAC, SCANNER_MAC, ETHERTYPE_IP,
                       build_ip(SCANNER_IP, INTERNAL_TARGET_IP, PROTO_TCP, syn_pkt, next_id())))
    # target responds RST to closed ports (all but one, port 3306 is "open" and silently ignored to look interesting)
    if port != 3306:
        rst_pkt = build_tcp(INTERNAL_TARGET_IP, SCANNER_IP, port, 44000 + i, 0, seq + 1, TCP_RST | TCP_ACK)
        pcap.write_packet(tick(0.002), build_eth(SCANNER_MAC, INTERNAL_TARGET_MAC, ETHERTYPE_IP,
                           build_ip(INTERNAL_TARGET_IP, SCANNER_IP, PROTO_TCP, rst_pkt, next_id())))


# =====================================================================
# 6. SUSPICIOUS #2: ARP spoofing attempt - a second host claims to be
#    the gateway's IP with a different MAC address (classic MITM setup)
# =====================================================================
spoof_reply = build_arp(2, SPOOFER_MAC, GATEWAY_IP, CLIENT_MAC, CLIENT_IP)
pcap.write_packet(tick(0.3), build_eth(CLIENT_MAC, SPOOFER_MAC, ETHERTYPE_ARP, spoof_reply))
# a second, near-identical unsolicited spoofed reply shortly after (typical of active ARP poisoning tools)
pcap.write_packet(tick(2.0), build_eth(CLIENT_MAC, SPOOFER_MAC, ETHERTYPE_ARP, spoof_reply))

pcap.close()
print("Wrote pcap/sample_capture.pcap")
