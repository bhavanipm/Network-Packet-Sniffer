# Network-Packet-Sniffer

A command-line packet sniffer written in pure Python. It reads raw bytes from a network interface, **parses the IPv4, TCP, UDP and ICMP headers by hand** using `struct` (no scapy, no libpcap), prints a live summary, and writes a per-packet log plus end-of-run traffic statistics.

Built as a hands-on project in network protocols and traffic analysis.

>  **Authorized use only.** Capture traffic only on networks you own or have explicit permission to monitor. Packet payloads can contain passwords and personal data. Use `--payload 0` to avoid recording any payload bytes.

---

## Features

| Feature | Detail |
|---|---|
| **Raw socket capture** | Windows (`SIO_RCVALL`) and Linux (`AF_PACKET`) |
| **IPv4 header parsing** | Version, header length, TTL, protocol, source/destination IP, ID, fragmentation flags, header checksum validation |
| **TCP decoding** | Ports, sequence/ack numbers, flags (SYN, ACK, FIN, RST, PSH, URG, ECE, CWR), window size, payload |
| **UDP decoding** | Ports, length, payload |
| **ICMP decoding** | Type, code and name (Echo Request, Destination Unreachable, ...) |
| **Payload preview** | Hex plus ASCII, with a configurable byte limit |
| **Filters** | By protocol, host, or port |
| **Statistics log** | Protocol breakdown, bytes, rates, top talkers, top ports, TCP flags, top conversations |
| **Robust parsing** | Truncated or malformed packets are rejected and counted, never crash the sniffer |
| **Selftest** | Parses hand-crafted packets with no admin rights or network needed |

---

## Requirements

- Python 3.8+
- **No third-party packages** (standard library only)
- **Elevated privileges** for live capture:
  - Windows: Command Prompt run as **Administrator**
  - Linux: `sudo`
- macOS is not supported (Python raw sockets can't capture all traffic there)

---

## Quick start

### Windows (Administrator Command Prompt)
```
python packet_sniffer.py --selftest
python packet_sniffer.py --duration 30 --log my_network_log.txt
```


While it runs, generate some traffic (open websites, run `ping`) so there is something to capture. Press **Ctrl+C** to stop early; the summary is still written.

### Options

| Option | Description |
|---|---|
| `--iface NAME` | Linux interface (e.g. `eth0`, `wlan0`, `lo`) |
| `--bind-ip IP` | Windows: local IP of the interface to sniff (auto-detected by default) |
| `--count N` | Stop after N matching packets |
| `--duration SEC` | Stop after SEC seconds |
| `--proto {all,tcp,udp,icmp}` | Protocol filter |
| `--host IP` | Only packets to or from this IPv4 address |
| `--port N` | Only packets using this TCP/UDP port |
| `--payload N` | Payload bytes to log per packet (default 32, `0` = none) |
| `--log FILE` | Log file path (default `sniffer_log_<timestamp>.txt`) |
| `--quiet` | Don't print packets to the console (still logged) |
| `--selftest` | Run the parser tests |

Examples:
```
python packet_sniffer.py --proto tcp --port 443 --count 200
python packet_sniffer.py --host 192.168.1.10 --payload 64
python packet_sniffer.py --proto icmp --quiet --log icmp_only.txt
```

---

## Output

Excerpt of a capture of a local web request (loopback):

```
[2026-12-19 12:43:36.101] #1 TCP 127.0.0.1:54316 -> 127.0.0.1:8000 len=60 ttl=64 id=0x5283 flags=SYN seq=2528558196 ack=0 win=65495
[2026-12-19 12:43:36.101] #2 TCP 127.0.0.1:8000 -> 127.0.0.1:54316 len=60 ttl=64 id=0x0000 flags=SYN,ACK seq=2445225292 ack=2528558197 win=65483
[2026-12-19 12:43:36.101] #3 TCP 127.0.0.1:54316 -> 127.0.0.1:8000 len=52 ttl=64 id=0x5284 flags=ACK seq=2528558197 ack=2445225293 win=128
[2026-12-19 12:43:36.101] #4 TCP 127.0.0.1:54316 -> 127.0.0.1:8000 len=129 ttl=64 id=0x5285 flags=PSH,ACK ...
    payload (77 bytes): 474554202f20485454502f31... |GET / HTTP/1.1..Host: 127.0.0.1:8000..User-Agent| ...(+29B)
[2026-12-19 12:43:36.783] #26 ICMP 127.0.0.1 -> 127.0.0.1 len=45 ttl=64 id=0xe4a9 icmp="Echo Request" code=0
```

The three first lines are the **TCP three-way handshake** (SYN, SYN-ACK, ACK) followed by the HTTP request.

End-of-run summary:

```
==============================================================
 TRAFFIC SUMMARY
==============================================================
 Duration            : 7.0 s
 IPv4 packets        : 32
 Total IP bytes      : 2994
 Average packet size : 93.6 B
 Rate                : 4.6 pkt/s, 3.4 kbit/s
 Parse errors        : 0
 Bad IP checksums    : 0

 Protocol breakdown:
   TCP           24 pkts   75.0%        2560 B
   ICMP           6 pkts   18.8%         335 B
   UDP            2 pkts    6.2%          99 B

 TCP flags seen: ACK=22, PSH=6, SYN=4, FIN=4
 ...
```

A complete sample is in [`sample_network_log.txt`](sample_network_log.txt).

---

## How it works

### Capture pipeline

```
raw socket ──► (Ethernet header, Linux only) ──► IPv4 header ──► TCP / UDP / ICMP header ──► payload
                                                    │
                                                    └─► filters ─► console + log file + statistics
```

- **Linux** captures whole Ethernet frames, so the 14-byte Ethernet header (and an optional 802.1Q VLAN tag) is parsed first. ARP and IPv6 frames are counted but not decoded.
- **Windows** raw sockets deliver IP packets directly, so parsing starts at the IPv4 header.

### Header layouts parsed

**IPv4** (`struct` format `!BBHHHBBH4s4s`, 20 bytes + options)
```
| ver/IHL | TOS | total length | identification | flags/frag offset | TTL | protocol | checksum | src IP | dst IP |
```

**TCP** (`!HHLLBBHHH`, 20 bytes + options)
```
| src port | dst port | seq | ack | data offset | flags | window | checksum | urgent |
```

**UDP** (`!HHHH`, 8 bytes)
```
| src port | dst port | length | checksum |
```

### Design notes

- **Network byte order** (`!`) is used for every multi-byte field.
- **Header length is read from the packet** (IHL, TCP data offset), not assumed, so IP/TCP options are skipped correctly.
- **Bounds checks everywhere.** Truncated headers, bad lengths, and wrong IP versions raise a `ParseError`, which is logged and counted instead of crashing.
- **IP header checksum validation** flags corrupted packets (`ip_csum=BAD`).
- **Padding trimmed.** The IP total-length field is used to drop Ethernet padding; a zero length (caused by TCP segmentation offload) falls back to the buffer size.
- **Fragments.** Non-first fragments have no transport header, so they are logged as IP only.
- **Loopback duplicates.** On Linux `lo`, the duplicate outgoing copy of each packet is dropped.
- **1-second socket timeout** keeps Ctrl+C and the `--duration` limit responsive.
- **Windows cleanup.** Promiscuous mode (`RCVALL_OFF`) is switched off in a `finally` block.

---

## Testing

```bash
python packet_sniffer.py --selftest
```

The selftest needs no privileges. It builds packets with correct checksums and asserts the parser reads them correctly:

- TCP SYN and a TCP data packet carrying an HTTP request
- UDP DNS query and an ICMP echo request
- A deliberately corrupted IP header is flagged as a bad checksum
- Truncated IP/TCP headers and an IPv6 packet are rejected
- Ethernet header parsing

It also runs the statistics summary so you can see the output format. A live capture was additionally verified on a Linux loopback interface using generated HTTP, UDP and ICMP traffic.

---

## Interpreting the statistics

| What you see | What it may indicate |
|---|---|
| Many `SYN` with few `ACK` from one source | Port scan or SYN flood |
| Single IP dominating the top talkers | Large download, backup, or a noisy/compromised host |
| Many `RST` flags | Closed ports being probed, or connection problems |
| Repeated ICMP `Destination Unreachable` | Traffic sent to closed UDP ports or blocked services |
| Unusual destination ports | Non-standard services or possible backdoors |
| Plain `HTTP` payloads with readable text | Unencrypted traffic that exposes data |

---

## Limitations

- **IPv4 only.** IPv6 frames are counted (Linux) but not decoded.
- **No TCP stream reassembly** and no application-layer decoding (HTTP, DNS, TLS).
- **TCP/UDP checksums are not verified** (only the IP header checksum is).
- **Windows** sees IP traffic only (no Ethernet/MAC data), and results depend on adapter, firewall and VPN configuration. The capture may miss some traffic compared to a driver-level tool such as Npcap.
- **Performance.** Pure Python can drop packets under very high traffic. It is meant for learning, not line-rate capture.
- Payload previews of encrypted traffic (HTTPS/TLS) show ciphertext only.

---

## Future work

- [ ] IPv6 and ARP decoding
- [ ] Save captures in `.pcap` format so they open in Wireshark
- [ ] TCP/UDP checksum verification
- [ ] DNS and HTTP request decoding
- [ ] Simple anomaly alerts (port-scan and SYN-flood detection)
- [ ] BPF-style filter expressions
- [ ] Live statistics dashboard
- [ ] Unit tests with `pytest` and CI

---

## Related tools

For production use, prefer mature tools: [Wireshark](https://www.wireshark.org), `tcpdump`, [Scapy](https://scapy.net), or [Zeek](https://zeek.org).

---

## Author

K Bhavani
