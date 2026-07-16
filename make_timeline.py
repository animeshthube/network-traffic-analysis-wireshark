import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "analysis"))
from analyze_pcap import read_pcap, parse_ethernet, parse_arp, parse_ip, parse_tcp, parse_udp, parse_dns, PCAP_PATH
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

OUT = "/home/claude/network-traffic-analysis-wireshark/screenshots"

packets = list(read_pcap(PCAP_PATH))
t0 = packets[0][0]

CATEGORY_ORDER = ["ARP", "DNS", "HTTP", "TLS/HTTPS", "TCP", "Suspicious: Port Scan", "Suspicious: ARP Spoof"]
CATEGORY_Y = {c: i for i, c in enumerate(CATEGORY_ORDER)}
COLORS = {
    "ARP": "#DB9C00", "DNS": "#4C9A5B", "HTTP": "#2E75CC", "TLS/HTTPS": "#B2660E",
    "TCP": "#8C8C8C", "Suspicious: Port Scan": "#D64545", "Suspicious: ARP Spoof": "#B0202E",
}

points = []
for ts, raw in packets:
    rel = ts - t0
    dst_mac, src_mac, ethertype, payload = parse_ethernet(raw)
    if ethertype == 0x0806:
        arp = parse_arp(payload)
        if arp["op"] == "reply" and arp["sha"] == "de:ad:be:ef:00:01":
            points.append((rel, "Suspicious: ARP Spoof"))
        else:
            points.append((rel, "ARP"))
        continue
    if ethertype != 0x0800:
        continue
    proto, src_ip, dst_ip, ip_payload = parse_ip(payload)
    if proto == 6:
        tcp = parse_tcp(ip_payload)
        if src_ip == "45.33.32.156" and "SYN" in tcp["flags"] and "ACK" not in tcp["flags"]:
            points.append((rel, "Suspicious: Port Scan"))
            continue
        if tcp["payload"].startswith((b"GET", b"POST", b"HTTP/")):
            points.append((rel, "HTTP"))
            continue
        if tcp["payload"][:1] in (b"\x16", b"\x17") and (tcp["dport"] == 443 or tcp["sport"] == 443):
            points.append((rel, "TLS/HTTPS"))
            continue
        if src_ip == "45.33.32.156" or dst_ip == "45.33.32.156":
            continue  # RST responses to the scan - skip, already represented by the SYNs
        points.append((rel, "TCP"))
    elif proto == 17:
        udp = parse_udp(ip_payload)
        if udp["sport"] == 53 or udp["dport"] == 53:
            points.append((rel, "DNS"))

fig, ax = plt.subplots(figsize=(11, 4.8))

for cat in CATEGORY_ORDER:
    xs = [p[0] for p in points if p[1] == cat]
    ys = [CATEGORY_Y[cat]] * len(xs)
    is_sus = cat.startswith("Suspicious")
    ax.scatter(xs, ys, color=COLORS[cat], s=90 if is_sus else 45,
               marker="X" if is_sus else "o", edgecolor="white" if is_sus else "none",
               linewidth=1.2, zorder=3, alpha=0.95)

ax.set_yticks(range(len(CATEGORY_ORDER)))
ax.set_yticklabels(CATEGORY_ORDER, fontsize=10.5)
ax.set_xlabel("Time (seconds since capture start)", fontsize=11)
ax.set_title("Incident Timeline \u2014 All Captured Events", fontsize=14, fontweight="bold", pad=14)
ax.grid(axis="x", linestyle="--", alpha=0.3)
for spine in ["top", "right", "left"]:
    ax.spines[spine].set_visible(False)
ax.set_ylim(-0.7, len(CATEGORY_ORDER) - 0.3)

# annotate the two incidents
scan_xs = [p[0] for p in points if p[1] == "Suspicious: Port Scan"]
if scan_xs:
    ax.annotate("20-port SYN scan\nfrom 45.33.32.156", xy=(scan_xs[0], CATEGORY_Y["Suspicious: Port Scan"]),
                xytext=(scan_xs[0] + 0.05, CATEGORY_Y["Suspicious: Port Scan"] + 0.9),
                fontsize=9, color="#B0202E", fontweight="bold",
                arrowprops=dict(arrowstyle="->", color="#B0202E", lw=1.2))

spoof_xs = [p[0] for p in points if p[1] == "Suspicious: ARP Spoof"]
if spoof_xs:
    ax.annotate("ARP spoofing:\ngateway IP claimed\nby 2nd MAC", xy=(spoof_xs[0], CATEGORY_Y["Suspicious: ARP Spoof"]),
                xytext=(spoof_xs[0] - 0.9, CATEGORY_Y["Suspicious: ARP Spoof"] - 0.9),
                fontsize=9, color="#B0202E", fontweight="bold",
                arrowprops=dict(arrowstyle="->", color="#B0202E", lw=1.2))

plt.tight_layout()
plt.savefig(f"{OUT}/incident_timeline.png", dpi=150)
plt.close()
print("Saved incident_timeline.png")
