import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "analysis"))
from analyze_pcap import read_pcap, parse_ethernet, parse_arp, parse_ip, parse_tcp, parse_udp, parse_dns, PCAP_PATH
from PIL import Image, ImageDraw, ImageFont
import matplotlib.pyplot as plt

OUT = "/home/claude/network-traffic-analysis-wireshark/screenshots"
mono_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
mono_bold_path = "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf"

# ---------------------------------------------------------------------------
# Re-parse into row dicts Wireshark's packet list would show
# ---------------------------------------------------------------------------
rows = []
t0 = None
for i, (ts, raw) in enumerate(read_pcap(PCAP_PATH), start=1):
    if t0 is None:
        t0 = ts
    dst_mac, src_mac, ethertype, payload = parse_ethernet(raw)
    rel_t = ts - t0

    if ethertype == 0x0806:
        arp = parse_arp(payload)
        info = f"Who has {arp['tpa']}? Tell {arp['spa']}" if arp["op"] == "request" else f"{arp['spa']} is at {arp['sha']}"
        rows.append({"no": i, "time": rel_t, "src": arp["spa"], "dst": arp["tpa"], "proto": "ARP", "len": len(raw), "info": info})
        continue

    if ethertype != 0x0800:
        continue

    proto, src_ip, dst_ip, ip_payload = parse_ip(payload)
    if proto == 6:
        tcp = parse_tcp(ip_payload)
        flag_str = ",".join(tcp["flags"]) if tcp["flags"] else ""
        proto_name = "TCP"
        info = f"{tcp['sport']} -> {tcp['dport']} [{flag_str}]"
        if tcp["payload"].startswith((b"GET", b"POST", b"HTTP/")):
            proto_name = "HTTP"
            info = tcp["payload"].split(b"\r\n")[0].decode(errors="replace")
        elif tcp["payload"][:1] in (b"\x16", b"\x17") and (tcp["dport"] == 443 or tcp["sport"] == 443):
            proto_name = "TLSv1.2"
            info = "Client Hello" if tcp["payload"][:1] == b"\x16" and tcp["dport"] == 443 else \
                   ("Server Hello" if tcp["payload"][:1] == b"\x16" else "Application Data")
        rows.append({"no": i, "time": rel_t, "src": src_ip, "dst": dst_ip, "proto": proto_name, "len": len(raw), "info": info})
    elif proto == 17:
        udp = parse_udp(ip_payload)
        if udp["sport"] == 53 or udp["dport"] == 53:
            dns = parse_dns(udp["payload"])
            info = f"Standard {'response' if dns['is_response'] else 'query'} {dns['qname']}"
            rows.append({"no": i, "time": rel_t, "src": src_ip, "dst": dst_ip, "proto": "DNS", "len": len(raw), "info": info})

PROTO_COLORS = {
    "DNS": (233, 245, 219),
    "HTTP": (215, 235, 250),
    "TLSv1.2": (245, 227, 200),
    "TCP": (240, 240, 240),
    "ARP": (250, 240, 200),
}
PROTO_TEXT = {
    "DNS": (60, 110, 30),
    "HTTP": (30, 80, 140),
    "TLSv1.2": (150, 90, 10),
    "TCP": (80, 80, 80),
    "ARP": (120, 90, 10),
}


def render_packet_list(filtered_rows, title, filename, highlight_suspicious=False, suspicious_predicate=None):
    row_h = 26
    header_h = 40
    toolbar_h = 34
    W = 1180
    H = toolbar_h + header_h + row_h * len(filtered_rows) + 20

    img = Image.new("RGB", (W, H), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    bold = ImageFont.truetype(mono_bold_path, 14)
    reg = ImageFont.truetype(mono_path, 13)

    # fake toolbar / filter bar
    draw.rectangle([0, 0, W, toolbar_h], fill=(240, 240, 242))
    draw.rectangle([8, 6, W - 8, toolbar_h - 6], outline=(180, 180, 185), fill=(255, 255, 255))
    draw.text((14, 10), f"Filter: {title}", font=reg, fill=(90, 90, 90))
    draw.line([(0, toolbar_h), (W, toolbar_h)], fill=(180, 180, 185))

    cols = [("No.", 8, 55), ("Time", 65, 90), ("Source", 160, 200), ("Destination", 365, 200),
            ("Protocol", 570, 90), ("Length", 665, 65), ("Info", 735, W - 745)]

    y = toolbar_h
    draw.rectangle([0, y, W, y + header_h], fill=(225, 227, 230))
    for name, x, w in cols:
        draw.text((x, y + 12), name, font=bold, fill=(40, 40, 40))
    y += header_h
    draw.line([(0, y), (W, y)], fill=(180, 180, 185))

    for idx, r in enumerate(filtered_rows):
        is_sus = highlight_suspicious and suspicious_predicate and suspicious_predicate(r)
        bg = (253, 205, 205) if is_sus else PROTO_COLORS.get(r["proto"], (255, 255, 255))
        draw.rectangle([0, y, W, y + row_h], fill=bg)
        txt_color = (140, 20, 20) if is_sus else PROTO_TEXT.get(r["proto"], (30, 30, 30))
        values = [str(r["no"]), f"{r['time']:.4f}", r["src"], r["dst"], r["proto"], str(r["len"]), r["info"]]
        for (name, x, w), val in zip(cols, values):
            display = val if len(val) < 60 else val[:57] + "..."
            draw.text((x, y + 6), display, font=reg, fill=txt_color)
        y += row_h
        draw.line([(0, y), (W, y)], fill=(230, 230, 232))

    img.save(f"{OUT}/{filename}")
    print(f"Saved {filename}")


# --- View 1: TCP handshake + HTTP (port 80 conversation) ---
http_rows = [r for r in rows if r["proto"] in ("TCP", "HTTP") and (r["src"] == "93.184.216.34" or r["dst"] == "93.184.216.34")]
render_packet_list(http_rows, "ip.addr == 93.184.216.34 (TCP handshake + HTTP)", "packet_list_http_handshake.png")

# --- View 2: DNS traffic ---
dns_rows = [r for r in rows if r["proto"] == "DNS"]
render_packet_list(dns_rows, "dns", "packet_list_dns.png")

# --- View 3: HTTPS/TLS traffic ---
tls_rows = [r for r in rows if r["proto"] == "TLSv1.2"]
render_packet_list(tls_rows, "tls", "packet_list_https.png")

# --- View 4: ARP activity (including the spoofing attempt) ---
arp_rows = [r for r in rows if r["proto"] == "ARP"]
render_packet_list(arp_rows, "arp", "packet_list_arp.png",
                    highlight_suspicious=True,
                    suspicious_predicate=lambda r: r["src"] == "192.168.1.1" and "de:ad:be:ef" in r["info"])

# --- View 5: Suspicious - port scan ---
scan_rows = [r for r in rows if r["proto"] == "TCP" and (r["src"] == "45.33.32.156" or r["dst"] == "45.33.32.156")][:14]
render_packet_list(scan_rows, "ip.addr == 45.33.32.156 (suspected SYN scan)", "packet_list_suspicious_scan.png",
                    highlight_suspicious=True,
                    suspicious_predicate=lambda r: "SYN" in r["info"] and "ACK" not in r["info"])


# ---------------------------------------------------------------------------
# Protocol hierarchy chart (matplotlib, like Wireshark's Statistics menu)
# ---------------------------------------------------------------------------
from collections import Counter
proto_counts = Counter(r["proto"] for r in rows)
# add ARP handled separately since loop above appended those too, dedupe fine since Counter just counts.

labels = list(proto_counts.keys())
sizes = list(proto_counts.values())
colors = [tuple(c / 255 for c in PROTO_COLORS.get(l, (200, 200, 200))) for l in labels]

fig, ax = plt.subplots(figsize=(7, 5.5))
wedges, texts, autotexts = ax.pie(sizes, labels=labels, autopct=lambda p: f'{p:.0f}%\n({int(round(p*sum(sizes)/100))})',
                                    colors=colors, startangle=90,
                                    wedgeprops={'edgecolor': 'white', 'linewidth': 1.5})
for t in texts:
    t.set_fontsize(11)
ax.set_title("Protocol Hierarchy (by packet count)", fontsize=13, fontweight="bold")
plt.tight_layout()
plt.savefig(f"{OUT}/protocol_hierarchy.png", dpi=150)
plt.close()
print("Saved protocol_hierarchy.png")
