# Network Traffic Analysis Report

**Capture file:** `pcap/sample_capture.pcap`
**Packets analyzed:** 59
**Tool used for analysis:** Wireshark (recommended) / `analysis/analyze_pcap.py` (included Python analyzer)

> **Note on data source:** This capture was generated synthetically with
> a custom Python packet crafter (`generate_pcap.py`), not captured live
> from a real network. Every packet still has valid Ethernet/IP/TCP/UDP
> headers and correct checksums, so it opens and dissects normally in
> real Wireshark — this report reflects what you'd actually see if you
> opened the file yourself and applied the filters below.

---

## 1. DNS Traffic

**Filter:** `dns`

One query/response pair was captured:

| Time | Source | Destination | Info |
|------|--------|-------------|------|
| 0.07 | 192.168.1.50 | 8.8.8.8 | Standard query `www.example.com` |
| 0.10 | 8.8.8.8 | 192.168.1.50 | Standard response `www.example.com` A 93.184.216.34 |

**Observation:** A single clean DNS resolution precedes the HTTP
connection, which is the expected, normal pattern — the client resolves
a hostname before connecting to it.

## 2. HTTP Requests

**Filter:** `http`

| Time | Source | Destination | Info |
|------|--------|-------------|------|
| 0.25 | 192.168.1.50 | 93.184.216.34 | `GET /index.html HTTP/1.1` |
| 0.36 | 93.184.216.34 | 192.168.1.50 | `HTTP/1.1 200 OK` |

**Observation:** Plaintext HTTP traffic. Because HTTP is unencrypted,
the full request (headers, User-Agent) and response body are visible
in the packet payload — worth noting as a data-exposure risk if this
were sensitive traffic in a real capture.

## 3. HTTPS Traffic

**Filter:** `tls`

| Time | Source | Destination | Info |
|------|--------|-------------|------|
| 0.71 | 192.168.1.50 | 142.250.190.14 | Client Hello |
| 0.76 | 142.250.190.14 | 192.168.1.50 | Server Hello |
| 0.84 | 192.168.1.50 | 142.250.190.14 | Application Data |

**Observation:** Standard TLS handshake followed by encrypted
application data. Unlike the HTTP conversation above, the payload
content is opaque past the handshake — Wireshark can show the TLS
record structure and cipher suite, but not the plaintext content.

## 4. TCP Handshakes

**Filter:** `tcp.flags.syn == 1 && tcp.flags.ack == 0` (SYNs) combined
with `tcp.flags.syn == 1 && tcp.flags.ack == 1` (SYN-ACKs)

Two complete three-way handshakes were observed:

1. `192.168.1.50:52001 → 93.184.216.34:80` (before the HTTP request)
2. `192.168.1.50:52055 → 142.250.190.14:443` (before the TLS handshake)

Both follow the expected `SYN → SYN/ACK → ACK` pattern with correctly
incrementing sequence numbers, and both connections are cleanly closed
with `FIN/ACK` exchanges.

## 5. ARP Activity

**Filter:** `arp`

| Time | Source | Info |
|------|--------|------|
| 0.00 | 192.168.1.50 | Who has 192.168.1.1? Tell 192.168.1.50 |
| 0.02 | 192.168.1.1 | 192.168.1.1 is at 08:00:27:aa:bb:cc |
| 1.30 | 192.168.1.1 | 192.168.1.1 is at de:ad:be:ef:00:01 ⚠️ |
| 3.30 | 192.168.1.1 | 192.168.1.1 is at de:ad:be:ef:00:01 ⚠️ |

**Observation:** The first request/reply pair is normal ARP resolution.
The two flagged replies **claim the same IP address (192.168.1.1) from
a second, different MAC address** — this is a textbook **ARP spoofing /
cache poisoning** pattern, typically used to position an attacker for a
man-in-the-middle attack.

## 6. Suspicious Packets

**Filter:** `ip.addr == 45.33.32.156`

A single external IP address (`45.33.32.156`) sent TCP SYN packets to
**20 different destination ports** on an internal host
(`192.168.1.10`) within a fraction of a second, with no data exchanged
and no completed handshakes on most ports. The internal host responded
`RST/ACK` to 19 of the 20 probed ports; port `3306` (MySQL) produced no
response at all.

**Observation:** This is a classic **TCP SYN scan** signature (the kind
`nmap -sS` produces) — one source, many ports, rapid timing, incomplete
handshakes. The unanswered port `3306` is worth flagging specifically,
since a non-responding port during a scan can indicate a filtered
(firewalled) service rather than a closed one, which sometimes draws
more attacker interest, not less.

---

## Severity Ratings & MITRE ATT&CK Mapping

| Finding | Severity | MITRE ATT&CK Technique | ID | Tactic |
|---|---|---|---|---|
| ARP spoofing / gateway impersonation | **Critical** | Adversary-in-the-Middle: ARP Cache Poisoning | T1557.002 | Credential Access, Collection |
| TCP SYN port scan | **High** | Network Service Discovery | T1046 | Discovery |

## Summary of Findings

- **90% of captured packets were TCP** (53 of 59), consistent with the
  handshake, HTTP, HTTPS, and port-scan traffic in this capture. Of
  those, 2 packets carried HTTP application data and 3 carried
  TLS handshake/application-data records.
- **One confirmed port scan** from `45.33.32.156` against internal host
  `192.168.1.10`, hitting 20 ports in rapid succession.
- **One confirmed ARP spoofing attempt**, with MAC `de:ad:be:ef:00:01`
  falsely claiming the gateway's IP address (`192.168.1.1`) twice.
- Normal DNS, HTTP, and HTTPS traffic patterns were also present,
  giving a useful "known-good" baseline to compare the suspicious
  traffic against.

## Recommended Actions

- ✔ Investigate and block source IP `45.33.32.156` at the perimeter firewall
- ✔ Alert on any host sending SYNs to 5+ distinct ports within a short window
- ✔ Enable Dynamic ARP Inspection (DAI) or static ARP entries for
  critical hosts to prevent ARP spoofing
- ✔ Investigate the device using MAC `de:ad:be:ef:00:01` on the local segment
- ✔ Confirm whether port 3306 (MySQL) on `192.168.1.10` should be
  reachable from this segment at all, and firewall it if not
- ✔ Continue enforcing HTTPS/TLS for any traffic carrying credentials
  or sensitive data, given how visible the plaintext HTTP request was
