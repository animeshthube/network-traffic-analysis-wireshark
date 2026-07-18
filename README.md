# Network Traffic Analysis using Wireshark

![Wireshark](https://img.shields.io/badge/Wireshark-Network%20Analysis-blue)
![Cyber Security](https://img.shields.io/badge/Cyber%20Security-Threat%20Detection-red)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Completed-success)

![Network Traffic Analysis Banner](screenshots/banner.png)

A packet capture (PCAP) analysis identifying DNS traffic, HTTP
requests, HTTPS traffic, TCP handshakes, ARP activity, and suspicious
packets — including a simulated port scan and an ARP spoofing attempt.

## ⚠️ A note on how this capture was made

This project was built in a sandboxed environment with **no network
access and no Wireshark/scapy installed**, so a live packet capture
wasn't possible. Instead, `pcap/sample_capture.pcap` was generated with
a **custom, dependency-free Python packet crafter** (`packet_lib.py` +
`generate_pcap.py`) that hand-builds valid Ethernet/ARP/IPv4/TCP/UDP/
DNS frames with correct checksums from scratch — no scapy required.

The file is a real, valid `.pcap` — **open it in your own copy of
Wireshark** to explore it interactively; everything in this README and
the analysis report reflects what you'll actually see when you do.
The "screenshots" in this repo are styled recreations of Wireshark's
packet list view (built from the same parsed data), not real screen
captures, since there's no GUI available in this environment — see
`make_screenshots.py`.

## Executive Incident Report (interactive)

Open [`incident-report/index.html`](incident-report/index.html) for a
polished, SOC-style incident report: severity badges, executive
summary, the incident timeline, MITRE ATT&CK mapping, and
recommendations — the same format a real analyst would hand to a
manager or client.

## Skills Demonstrated

- ✔ Packet Analysis (Wireshark-style filters and workflow)
- ✔ TCP/IP Protocol Knowledge (Ethernet, ARP, IPv4, TCP, UDP, DNS, TLS)
- ✔ Python (binary/byte-level protocol construction and parsing)
- ✔ Threat Detection (port scan and ARP spoofing identification)
- ✔ Security Reporting
- ✔ Incident Investigation Workflow

## Project Overview

Analyze a packet capture to identify:

- DNS traffic
- HTTP requests
- HTTPS traffic
- TCP handshakes
- ARP activity
- Suspicious packets

## Business Value

- Practicing the exact workflow SOC/network analysts use to triage
  a capture: identify normal traffic first, then look for anomalies
- Demonstrates ability to recognize port-scan and ARP-spoofing
  signatures at the packet level, not just from a dashboard alert
- Shows understanding of the TCP/IP stack deeply enough to hand-build
  valid packets, not just read pre-made captures

## Technologies Used

## Technologies Used

| Technology | Purpose |
|------------|---------|
| Wireshark | Packet capture analysis |
| Python | Packet generation and analysis |
| HTML/CSS/JavaScript | Interactive incident report |
| TCP/IP Protocol Suite | Network traffic analysis |
| Git & GitHub | Version control and portfolio management |

## How to Use This Repo

**Option A — Open it in real Wireshark (recommended):**
```
Open pcap/sample_capture.pcap in Wireshark
Try these filters:
  dns
  http
  tls
  arp
  tcp.flags.syn == 1 && tcp.flags.ack == 0
  ip.addr == 45.33.32.156
```

**Option B — Use the included Python analyzer (no Wireshark needed):**
```bash
python analysis/analyze_pcap.py
```
This prints a full protocol breakdown, every DNS/HTTP/TLS/ARP event,
and flags the suspicious activity automatically.

**Regenerate the capture from scratch:**
```bash
python generate_pcap.py
```

## What's in the Capture

| Traffic Type | What's Included |
|---|---|
| **ARP** | Normal resolution (client → gateway) + a spoofed reply claiming the gateway's IP from a second MAC |
| **DNS** | One query/response resolving `www.example.com` |
| **HTTP** | A full GET request + 200 OK response on port 80 (plaintext, fully visible) |
| **HTTPS/TLS** | A TLS 1.2-style handshake (Client Hello / Server Hello) + encrypted application data on port 443 |
| **TCP Handshakes** | Two complete 3-way handshakes (for the HTTP and HTTPS conversations), both cleanly closed with FIN/ACK |
| **Suspicious traffic** | A simulated SYN port scan (1 source IP → 20 destination ports on an internal host) + a repeated ARP spoofing attempt |

## Wireshark-Style Views

**DNS traffic** (`dns`)
![DNS traffic](screenshots/packet_list_dns.png)

**TCP handshake + HTTP** (`ip.addr == 93.184.216.34`)
![HTTP conversation](screenshots/packet_list_http_handshake.png)

**HTTPS/TLS traffic** (`tls`)
![TLS traffic](screenshots/packet_list_https.png)

**ARP activity, including the spoofing attempt** (`arp`)
![ARP traffic](screenshots/packet_list_arp.png)

**Suspicious: SYN port scan** (`ip.addr == 45.33.32.156`)
![Port scan](screenshots/packet_list_suspicious_scan.png)

**Protocol hierarchy**
![Protocol hierarchy](screenshots/protocol_hierarchy.png)

**Incident timeline (all events, suspicious activity flagged)**
![Incident timeline](screenshots/incident_timeline.png)

**SYN scan — packet detail + hex dump**
![SYN scan detail](screenshots/packet_list_syn_scan_detail.png)

**ARP spoofing — packet detail + hex dump**
![ARP spoof detail](screenshots/packet_list_arp_spoof_detail.png)

## MITRE ATT&CK Mapping

| Finding | Severity | Technique | ID | Tactic |
|---|---|---|---|---|
| ARP spoofing / gateway impersonation | Critical | Adversary-in-the-Middle: ARP Cache Poisoning | T1557.002 | Credential Access, Collection |
| TCP SYN port scan | High | Network Service Discovery | T1046 | Discovery |

## Key Findings

- **One confirmed port scan:** external IP `45.33.32.156` sent SYN
  packets to **20 different ports** on internal host `192.168.1.10`
  in rapid succession — a classic Nmap-style SYN scan. 19 ports
  responded RST (closed); port 3306 (MySQL) gave no response at all.
- **One confirmed ARP spoofing attempt:** MAC `de:ad:be:ef:00:01`
  claimed to own the gateway's IP (`192.168.1.1`), sent twice — the
  same signature used to set up a man-in-the-middle attack.
- **90% of all packets were TCP** (53 of 59), reflecting the
  handshake-heavy nature of the HTTP/HTTPS conversations and the scan.
- Normal DNS → HTTP and DNS → TLS-handshake sequences were also
  captured, providing a clean baseline to contrast the suspicious
  traffic against.

Full write-up with tables and packet-level detail:
[`analysis/analysis_report.md`](analysis/analysis_report.md)

## Recommendations

- ✔ Block or rate-limit source IP `45.33.32.156` at the perimeter
- ✔ Alert on any host sending SYNs to 5+ distinct ports in a short window
- ✔ Enable Dynamic ARP Inspection (DAI) or static ARP entries for critical hosts
- ✔ Investigate the device behind MAC `de:ad:be:ef:00:01`
- ✔ Firewall port 3306 (MySQL) from this segment unless explicitly required
- ✔ Continue enforcing HTTPS for anything carrying credentials or sensitive data

## Project Structure

```
network-traffic-analysis-wireshark/
├── pcap/
│   └── sample_capture.pcap        # the packet capture (open in Wireshark)
├── analysis/
│   ├── analyze_pcap.py            # dependency-free pcap parser + analyzer
│   └── analysis_report.md         # full written analysis report
├── incident-report/
│   └── index.html                 # interactive executive incident report
├── screenshots/
│   ├── banner.png
│   ├── packet_list_dns.png
│   ├── packet_list_http_handshake.png
│   ├── packet_list_https.png
│   ├── packet_list_arp.png
│   ├── packet_list_suspicious_scan.png
│   ├── packet_list_syn_scan_detail.png
│   ├── packet_list_arp_spoof_detail.png
│   ├── incident_timeline.png
│   └── protocol_hierarchy.png
├── packet_lib.py                  # low-level packet-crafting library
├── generate_pcap.py                # builds the sample capture
├── make_screenshots.py             # builds the Wireshark-style views + chart
├── make_hero_screenshots.py        # builds the 3-pane detail screenshots
├── make_timeline.py                # builds the incident timeline chart
├── make_banner.py                  # builds the banner image
└── README.md
```

## GitHub Topics

`wireshark` `pcap` `network-analysis` `packet-analysis` `cybersecurity`
`tcp-ip` `dns` `arp-spoofing` `port-scan-detection` `soc`
`threat-detection` `portfolio`

## Future Enhancements

- Capture real traffic on your own network (with permission) and
  compare it against this baseline
- Add a Suricata/Zeek rule set that would flag the same suspicious
  traffic automatically
- Extend `analyze_pcap.py` to export a Wireshark-compatible
  `.pcapng` annotation file or comments on flagged packets
- Add IPv6 and ICMP traffic to broaden protocol coverage

## Author

**Animesh Thube**

Aspiring Cybersecurity Analyst | Network Security | SOC | Wireshark

GitHub:
https://github.com/animeshthube

---

*This project uses a synthetically generated packet capture built for
practice/portfolio purposes — no real network or user traffic is
included.*
