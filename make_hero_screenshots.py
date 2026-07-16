import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "analysis"))
from analyze_pcap import read_pcap, parse_ethernet, parse_arp, parse_ip, parse_tcp, PCAP_PATH
from PIL import Image, ImageDraw, ImageFont

OUT = "/home/claude/network-traffic-analysis-wireshark/screenshots"
mono = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
mono_bold = "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf"

F10 = ImageFont.truetype(mono, 12)
F10B = ImageFont.truetype(mono_bold, 12)
F11 = ImageFont.truetype(mono, 13)
F11B = ImageFont.truetype(mono_bold, 13)

WHITE = (255, 255, 255)
BORDER = (190, 190, 195)
HEADER_BG = (240, 240, 242)
SELECT_BG = (51, 117, 187)   # Wireshark's classic selection blue
SELECT_FG = (255, 255, 255)
TREE_HIGHLIGHT = (255, 240, 130)
LIST_ROW_ALT = (245, 245, 247)

packets = list(read_pcap(PCAP_PATH))
t0 = packets[0][0]


def get_rows_and_raw():
    rows = []
    for i, (ts, raw) in enumerate(packets, start=1):
        dst_mac, src_mac, ethertype, payload = parse_ethernet(raw)
        rel_t = ts - t0
        if ethertype == 0x0806:
            arp = parse_arp(payload)
            info = f"Who has {arp['tpa']}? Tell {arp['spa']}" if arp["op"] == "request" else f"{arp['spa']} is at {arp['sha']}"
            rows.append({"idx": i - 1, "no": i, "time": rel_t, "src": arp["spa"], "dst": arp["tpa"], "proto": "ARP", "len": len(raw), "info": info, "raw": raw})
            continue
        if ethertype != 0x0800:
            continue
        proto, src_ip, dst_ip, ip_payload = parse_ip(payload)
        if proto == 6:
            tcp = parse_tcp(ip_payload)
            flag_str = ",".join(tcp["flags"]) if tcp["flags"] else ""
            info = f"{tcp['sport']} \u2192 {tcp['dport']} [{flag_str}]"
            rows.append({"idx": i - 1, "no": i, "time": rel_t, "src": src_ip, "dst": dst_ip, "proto": "TCP", "len": len(raw), "info": info, "raw": raw})
    return rows


rows = get_rows_and_raw()


def hex_dump_lines(data, highlight_range=None):
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_parts = []
        for j, b in enumerate(chunk):
            pos = offset + j
            is_hl = highlight_range and highlight_range[0] <= pos < highlight_range[1]
            hex_parts.append((f"{b:02x}", is_hl))
        ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append((offset, hex_parts, ascii_repr))
    return lines


def draw_hex_pane(draw, x0, y0, w, h, raw, highlight_range=None):
    draw.rectangle([x0, y0, x0 + w, y0 + h], fill=WHITE, outline=BORDER)
    lines = hex_dump_lines(raw, highlight_range)
    y = y0 + 8
    for offset, hex_parts, ascii_repr in lines:
        x = x0 + 10
        draw.text((x, y), f"{offset:04x}", font=F10, fill=(120, 120, 120))
        x += 55
        for i, (hx, is_hl) in enumerate(hex_parts):
            if is_hl:
                draw.rectangle([x - 1, y - 1, x + 17, y + 13], fill=TREE_HIGHLIGHT)
            draw.text((x, y), hx, font=F10, fill=(20, 20, 20))
            x += 21 if i != 7 else 23
            if i == 7:
                x += 4
        x_ascii = x0 + 60 + 21 * 16 + 20
        for i, ch in enumerate(ascii_repr):
            pos = offset + i
            is_hl = highlight_range and highlight_range[0] <= pos < highlight_range[1]
            if is_hl:
                draw.rectangle([x_ascii - 1, y - 1, x_ascii + 8, y + 13], fill=TREE_HIGHLIGHT)
            draw.text((x_ascii, y), ch, font=F10, fill=(20, 20, 20))
            x_ascii += 8
        y += 16


def render_hero(selected_idx, title, tree_lines, highlight_byte_range, filename, filter_text):
    W = 1180
    list_h = 26 * 9
    # find position of the selected packet within the filtered `rows` list
    pos = next(i for i, r in enumerate(rows) if r["idx"] == selected_idx)
    raw = rows[pos]["raw"]
    n_hex_lines = (len(raw) + 15) // 16
    tree_h = 22 * len(tree_lines) + 20
    hex_h = n_hex_lines * 16 + 20
    H = 34 + 26 + list_h + tree_h + hex_h + 30

    img = Image.new("RGB", (W, H), WHITE)
    draw = ImageDraw.Draw(img)

    draw.rectangle([0, 0, W, 34], fill=HEADER_BG)
    draw.rectangle([8, 6, W - 8, 28], outline=BORDER, fill=WHITE)
    draw.text((14, 10), f"Filter: {filter_text}", font=F11, fill=(90, 90, 90))
    y = 34

    cols = [("No.", 8, 50), ("Time", 60, 85), ("Source", 148, 190), ("Destination", 340, 190),
            ("Protocol", 535, 80), ("Length", 618, 60), ("Info", 682, W - 692)]
    draw.rectangle([0, y, W, y + 26], fill=(225, 227, 230))
    for name, x, w in cols:
        draw.text((x, y + 6), name, font=F11B, fill=(40, 40, 40))
    y += 26
    top_pane_start = y

    start_pos = max(0, pos - 4)
    visible = rows[start_pos:start_pos + 9]
    for r in visible:
        is_sel = r["idx"] == selected_idx
        is_bad = (r["proto"] == "TCP" and "SYN" in r["info"] and "ACK" not in r["info"] and r["src"] == "45.33.32.156") or \
                 (r["proto"] == "ARP" and "de:ad:be:ef" in r["info"])
        bg = SELECT_BG if is_sel else (LIST_ROW_ALT if (r["no"] % 2 == 0) else WHITE)
        fg = SELECT_FG if is_sel else ((140, 20, 20) if is_bad else (30, 30, 30))
        draw.rectangle([0, y, W, y + 26], fill=bg)
        values = [str(r["no"]), f"{r['time']:.4f}", r["src"], r["dst"], r["proto"], str(r["len"]), r["info"]]
        for (name, x, w), val in zip(cols, values):
            draw.text((x, y + 6), val[:40], font=F11, fill=fg)
        y += 26
    draw.rectangle([0, top_pane_start, W, y], outline=BORDER)

    tree_y0 = y + 4
    draw.rectangle([0, tree_y0, W, tree_y0 + tree_h], fill=(250, 250, 251), outline=BORDER)
    ty = tree_y0 + 8
    for depth, text, is_hl in tree_lines:
        x = 14 + depth * 22
        if is_hl:
            bbox = draw.textbbox((x, ty), text, font=F11B)
            draw.rectangle([bbox[0] - 3, bbox[1] - 2, bbox[2] + 3, bbox[3] + 2], fill=TREE_HIGHLIGHT)
            draw.text((x, ty), text, font=F11B, fill=(20, 20, 20))
        else:
            draw.text((x, ty), text, font=F11, fill=(30, 30, 30))
        ty += 22

    hex_y0 = tree_y0 + tree_h + 4
    draw_hex_pane(draw, 0, hex_y0, W, hex_h, raw, highlight_byte_range)

    img.save(f"{OUT}/{filename}")
    print(f"Saved {filename}")


# Hero 1: SYN port scan packet
scan_idx = None
for r in rows:
    if r["proto"] == "TCP" and r["src"] == "45.33.32.156" and "SYN" in r["info"] and "ACK" not in r["info"]:
        scan_idx = r["idx"]
        break

tcp_start = 14 + 20
flags_offset = tcp_start + 13

tree_lines = [
    (0, "Frame 19: 54 bytes on wire", False),
    (0, "Ethernet II, Src: gateway, Dst: internal-target", False),
    (0, "Internet Protocol Version 4, Src: 45.33.32.156, Dst: 192.168.1.10", False),
    (0, "Transmission Control Protocol, Src Port: 44000, Dst Port: 21, Seq: 40000", False),
    (1, "Source Port: 44000", False),
    (1, "Destination Port: 21", False),
    (1, "Sequence Number: 40000", False),
    (1, "Header Length: 20 bytes", False),
    (1, "Flags: 0x002 (SYN)", True),
    (2, "0... .... = Congestion Window Reduced: Not set", False),
    (2, "..0. .... = ECN-Echo: Not set", False),
    (2, ".... ..1. = Syn: Set", True),
    (2, ".... ...0 = Fin: Not set", False),
    (1, "Window: 64240", False),
    (0, "[Expert Info (Warning/Sequence): Possible SYN scan detected]", True),
]
render_hero(scan_idx, "SYN Port Scan", tree_lines, (flags_offset, flags_offset + 1),
            "packet_list_syn_scan_detail.png", "ip.src == 45.33.32.156 && tcp.flags.syn == 1")


# Hero 2: ARP spoofing reply
spoof_idx = None
for r in rows:
    if r["proto"] == "ARP" and "de:ad:be:ef" in r["info"]:
        spoof_idx = r["idx"]
        break

sha_offset = 14 + 8

tree_lines2 = [
    (0, "Frame 58: 42 bytes on wire", False),
    (0, "Ethernet II, Src: de:ad:be:ef:00:01, Dst: 08:00:27:11:22:33", False),
    (0, "Address Resolution Protocol (reply)", False),
    (1, "Hardware type: Ethernet (1)", False),
    (1, "Protocol type: IPv4 (0x0800)", False),
    (1, "Opcode: reply (2)", False),
    (1, "Sender MAC address: de:ad:be:ef:00:01", True),
    (1, "Sender IP address: 192.168.1.1", True),
    (1, "Target MAC address: 08:00:27:11:22:33", False),
    (1, "Target IP address: 192.168.1.50", False),
    (0, "[Expert Info (Warning): Duplicate IP address configured", True),
    (1, "192.168.1.1 previously seen at 08:00:27:aa:bb:cc]", True),
]
render_hero(spoof_idx, "ARP Spoofing", tree_lines2, (sha_offset, sha_offset + 6),
            "packet_list_arp_spoof_detail.png", "arp && eth.src == de:ad:be:ef:00:01")
