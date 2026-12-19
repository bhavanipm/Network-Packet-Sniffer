import argparse
import os
import platform
import socket
import struct
import sys
import time
from collections import Counter
from datetime import datetime

IS_WINDOWS = os.name == "nt"

ETH_IPV4, ETH_ARP, ETH_IPV6, ETH_VLAN = 0x0800, 0x0806, 0x86DD, 0x8100
PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
             (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]
ICMP_TYPES = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request",
              11: "Time Exceeded", 5: "Redirect"}


class ParseError(Exception):
    """Raised when a captured buffer is too short or malformed."""


# --------------------------------------------------------------------------
# Header parsing
# --------------------------------------------------------------------------
def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def ip_header_checksum_ok(header: bytes) -> bool:
    """A valid IPv4 header sums (one's complement) to 0xFFFF."""
    total = 0
    for i in range(0, len(header) - 1, 2):
        total += (header[i] << 8) + header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def parse_ethernet(frame: bytes) -> dict:
    if len(frame) < 14:
        raise ParseError("truncated Ethernet header")
    dst, src, etype = struct.unpack("!6s6sH", frame[:14])
    offset = 14
    if etype == ETH_VLAN:                       # skip 802.1Q tag
        if len(frame) < 18:
            raise ParseError("truncated VLAN tag")
        etype = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    return {"src_mac": mac_str(src), "dst_mac": mac_str(dst),
            "ethertype": etype, "payload": frame[offset:]}


def parse_ipv4(data: bytes) -> dict:
    if len(data) < 20:
        raise ParseError("truncated IPv4 header")
    (ver_ihl, tos, total_len, ident, flags_frag,
     ttl, proto, csum, src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])
    version, ihl = ver_ihl >> 4, (ver_ihl & 0x0F) * 4
    if version != 4:
        raise ParseError(f"not IPv4 (version={version})")
    if ihl < 20 or len(data) < ihl:
        raise ParseError(f"bad IPv4 header length ({ihl})")
    # total_len can be 0 with TCP segmentation offload; fall back to buffer size
    end = total_len if ihl <= total_len <= len(data) else len(data)
    return {
        "version": version, "ihl": ihl, "tos": tos, "total_len": end,
        "ident": ident, "df": bool(flags_frag & 0x4000), "mf": bool(flags_frag & 0x2000),
        "frag_offset": (flags_frag & 0x1FFF) * 8, "ttl": ttl, "proto_num": proto,
        "proto": PROTO_NAMES.get(proto, f"PROTO-{proto}"),
        "checksum_ok": ip_header_checksum_ok(data[:ihl]),
        "src": socket.inet_ntoa(src), "dst": socket.inet_ntoa(dst),
        "payload": data[ihl:end],
    }


def parse_tcp(seg: bytes) -> dict:
    if len(seg) < 20:
        raise ParseError("truncated TCP header")
    sport, dport, seq, ack, off_res, flags, win, csum, urg = struct.unpack("!HHLLBBHHH", seg[:20])
    doff = (off_res >> 4) * 4
    if doff < 20 or len(seg) < doff:
        raise ParseError(f"bad TCP data offset ({doff})")
    names = [n for bit, n in TCP_FLAGS if flags & bit]
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack, "window": win,
            "flags": ",".join(names) or "NONE", "flag_list": names, "data": seg[doff:]}


def parse_udp(seg: bytes) -> dict:
    if len(seg) < 8:
        raise ParseError("truncated UDP header")
    sport, dport, length, csum = struct.unpack("!HHHH", seg[:8])
    end = length if 8 <= length <= len(seg) else len(seg)
    return {"sport": sport, "dport": dport, "udp_len": length, "data": seg[8:end]}


def parse_icmp(seg: bytes) -> dict:
    if len(seg) < 4:
        raise ParseError("truncated ICMP header")
    itype, code, csum = struct.unpack("!BBH", seg[:4])
    return {"icmp_type": itype, "icmp_code": code,
            "icmp_name": ICMP_TYPES.get(itype, f"type {itype}"), "data": seg[4:]}


def parse_ip_packet(data: bytes) -> dict:
    """IPv4 packet bytes -> flat dict with network + transport fields."""
    pkt = parse_ipv4(data)
    l4 = pkt.pop("payload")
    pkt["data"], pkt["sport"], pkt["dport"], pkt["flags"] = b"", None, None, ""
    if pkt["frag_offset"] > 0:                   # non-first fragment: no L4 header
        pkt["data"] = l4
        return pkt
    if pkt["proto_num"] == 6:
        pkt.update(parse_tcp(l4))
    elif pkt["proto_num"] == 17:
        pkt.update(parse_udp(l4))
    elif pkt["proto_num"] == 1:
        pkt.update(parse_icmp(l4))
    else:
        pkt["data"] = l4
    return pkt


# --------------------------------------------------------------------------
# Formatting
# --------------------------------------------------------------------------
def payload_preview(data: bytes, limit: int) -> str:
    chunk = data[:limit]
    hexpart = chunk.hex()
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    more = f" ...(+{len(data) - limit}B)" if len(data) > limit else ""
    return f"{hexpart} |{text}|{more}"


def format_packet(n: int, ts: datetime, p: dict, payload_limit: int) -> list:
    stamp = ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    if p["sport"] is not None:
        endpoints = f'{p["src"]}:{p["sport"]} -> {p["dst"]}:{p["dport"]}'
    else:
        endpoints = f'{p["src"]} -> {p["dst"]}'
    line = (f'[{stamp}] #{n} {p["proto"]} {endpoints} len={p["total_len"]} ttl={p["ttl"]} '
            f'id=0x{p["ident"]:04x}')
    if p["proto"] == "TCP":
        line += f' flags={p["flags"]} seq={p["seq"]} ack={p["ack"]} win={p["window"]}'
    elif p["proto"] == "ICMP" and "icmp_name" in p:
        line += f' icmp="{p["icmp_name"]}" code={p["icmp_code"]}'
    if p["frag_offset"] or p["mf"]:
        line += f' frag_off={p["frag_offset"]}{" MF" if p["mf"] else ""}'
    line += "" if p["checksum_ok"] else " ip_csum=BAD"
    lines = [line]
    if payload_limit > 0 and p["data"]:
        lines.append(f'    payload ({len(p["data"])} bytes): {payload_preview(p["data"], payload_limit)}')
    return lines


# --------------------------------------------------------------------------
# Statistics
# --------------------------------------------------------------------------
def service_name(port: int, proto: str) -> str:
    try:
        return socket.getservbyport(port, proto.lower())
    except (OSError, OverflowError):
        return "?"


class Stats:
    def __init__(self):
        self.start = time.monotonic()
        self.packets = 0
        self.bytes = 0
        self.proto = Counter()
        self.proto_bytes = Counter()
        self.src_ips, self.dst_ips = Counter(), Counter()
        self.dst_ports = Counter()
        self.tcp_flags = Counter()
        self.convs = Counter()
        self.non_ip = Counter()
        self.parse_errors = 0
        self.bad_csum = 0
        self.largest = 0

    def record(self, p: dict) -> None:
        self.packets += 1
        self.bytes += p["total_len"]
        self.largest = max(self.largest, p["total_len"])
        self.proto[p["proto"]] += 1
        self.proto_bytes[p["proto"]] += p["total_len"]
        self.src_ips[p["src"]] += 1
        self.dst_ips[p["dst"]] += 1
        if not p["checksum_ok"]:
            self.bad_csum += 1
        if p["sport"] is not None:
            self.dst_ports[(p["proto"], p["dport"])] += 1
            self.convs[f'{p["proto"]} {p["src"]}:{p["sport"]} -> {p["dst"]}:{p["dport"]}'] += 1
        for f in p.get("flag_list", []):
            self.tcp_flags[f] += 1

    def summary(self) -> str:
        dur = max(time.monotonic() - self.start, 1e-9)
        L = ["", "=" * 62, " TRAFFIC SUMMARY", "=" * 62,
             f" Duration            : {dur:.1f} s",
             f" IPv4 packets        : {self.packets}",
             f" Total IP bytes      : {self.bytes}",
             f" Average packet size : {self.bytes / self.packets:.1f} B" if self.packets else
             " Average packet size : n/a",
             f" Largest packet      : {self.largest} B",
             f" Rate                : {self.packets / dur:.1f} pkt/s, {self.bytes * 8 / dur / 1000:.1f} kbit/s",
             f" Parse errors        : {self.parse_errors}",
             f" Bad IP checksums    : {self.bad_csum}"]
        if self.non_ip:
            L.append(" Non-IPv4 frames     : " + ", ".join(f"{k}={v}" for k, v in self.non_ip.most_common()))
        L += ["", " Protocol breakdown:"]
        for name, cnt in self.proto.most_common():
            pct = 100 * cnt / self.packets
            L.append(f"   {name:<8} {cnt:>7} pkts  {pct:5.1f}%  {self.proto_bytes[name]:>10} B")
        if self.tcp_flags:
            L += ["", " TCP flags seen: " + ", ".join(f"{k}={v}" for k, v in self.tcp_flags.most_common())]
        L += ["", " Top source IPs:"]
        L += [f"   {ip:<16} {c:>7}" for ip, c in self.src_ips.most_common(5)]
        L += ["", " Top destination IPs:"]
        L += [f"   {ip:<16} {c:>7}" for ip, c in self.dst_ips.most_common(5)]
        L += ["", " Top destination ports:"]
        L += [f"   {pr}/{port:<6} ({service_name(port, pr)}) {c:>7}"
              for (pr, port), c in self.dst_ports.most_common(5)]
        L += ["", " Top conversations:"]
        L += [f"   {c:>6}  {conv}" for conv, c in self.convs.most_common(5)]
        L.append("=" * 62)
        return "\n".join(L)


# --------------------------------------------------------------------------
# Capture
# --------------------------------------------------------------------------
def local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))           # UDP connect: sends nothing
        return s.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


def open_capture_socket(iface, bind_ip):
    """Return (socket, mode) where mode is 'eth' (frames) or 'ip' (IP packets)."""
    if IS_WINDOWS:
        host = bind_ip or local_ip()
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind((host, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(f"[*] Windows raw socket bound to {host}")
        s.settimeout(1.0)
        return s, "ip"
    if hasattr(socket, "AF_PACKET"):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # ETH_P_ALL
        if iface:
            s.bind((iface, 0))
        print(f"[*] Linux AF_PACKET socket on {iface or 'all interfaces'}")
        s.settimeout(1.0)
        return s, "eth"
    raise SystemExit("[ERROR] Raw packet capture is not supported on this OS (use Windows or Linux).")


def matches(p: dict, args) -> bool:
    if args.proto != "all" and p["proto"].lower() != args.proto:
        return False
    if args.host and args.host not in (p["src"], p["dst"]):
        return False
    if args.port and args.port not in (p["sport"], p["dport"]):
        return False
    return True


def run_capture(args) -> None:
    log_path = args.log or datetime.now().strftime("sniffer_log_%Y%m%d_%H%M%S.txt")
    try:
        sock, mode = open_capture_socket(args.iface, args.bind_ip)
    except PermissionError:
        raise SystemExit("[ERROR] Permission denied. Run as Administrator (Windows) or with sudo (Linux).")
    except OSError as e:
        raise SystemExit(f"[ERROR] Could not open raw socket: {e}")

    stats = Stats()
    logf = open(log_path, "w", encoding="utf-8")
    header = [f"# Packet sniffer log - started {datetime.now():%Y-%m-%d %H:%M:%S}",
              f"# Host: {platform.node()}  OS: {platform.system()} {platform.release()}",
              f"# Interface: {args.iface or 'default'}  Filter: proto={args.proto} host={args.host} port={args.port}",
              f"# Payload bytes logged per packet: {args.payload}", "#" + "-" * 70]
    for h in header:
        logf.write(h + "\n")
    print(f"[*] Logging to {log_path}   (Ctrl+C to stop)\n")

    seen = 0
    deadline = time.monotonic() + args.duration if args.duration else None
    try:
        while True:
            if args.count and seen >= args.count:
                break
            if deadline and time.monotonic() >= deadline:
                break
            try:
                if mode == "eth":
                    raw, addr = sock.recvfrom(65535)
                    if addr[0] == "lo" and addr[2] == 4:      # drop duplicate PACKET_OUTGOING copy on loopback
                        continue
                else:
                    raw, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            try:
                if mode == "eth":
                    eth = parse_ethernet(raw)
                    if eth["ethertype"] != ETH_IPV4:
                        stats.non_ip[{ETH_ARP: "ARP", ETH_IPV6: "IPv6"}.get(eth["ethertype"], "other")] += 1
                        continue
                    raw = eth["payload"]
                pkt = parse_ip_packet(raw)
            except ParseError as e:
                stats.parse_errors += 1
                logf.write(f"# parse error: {e}\n")
                continue
            if not matches(pkt, args):
                continue
            seen += 1
            stats.record(pkt)
            for line in format_packet(seen, datetime.now(), pkt, args.payload):
                logf.write(line + "\n")
                if not args.quiet:
                    print(line)
            logf.flush()
    except KeyboardInterrupt:
        print("\n[*] Stopped by user.")
    finally:
        if IS_WINDOWS:
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        sock.close()
        text = stats.summary()
        print(text)
        logf.write(text + "\n")
        logf.close()
        print(f"\n[+] Log saved to {os.path.abspath(log_path)}")


# --------------------------------------------------------------------------
# Self-test (no privileges, no network needed)
# --------------------------------------------------------------------------
def _checksum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\x00"
    t = sum((b[i] << 8) + b[i + 1] for i in range(0, len(b), 2))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def _build_ip(proto: int, payload: bytes, src: str, dst: str, ttl: int = 64) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0x4000, ttl, proto,
                      0, socket.inet_aton(src), socket.inet_aton(dst))
    csum = _checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:] + payload


def selftest() -> None:
    print("=== SELFTEST: parsing hand-crafted packets ===\n")
    stats = Stats()

    tcp = struct.pack("!HHLLBBHHH", 51234, 80, 1000, 0, 5 << 4, 0x02, 65535, 0, 0)
    p = parse_ip_packet(_build_ip(6, tcp, "192.168.1.5", "93.184.216.34"))
    assert (p["src"], p["dst"], p["proto"]) == ("192.168.1.5", "93.184.216.34", "TCP")
    assert (p["sport"], p["dport"], p["flags"], p["seq"]) == (51234, 80, "SYN", 1000)
    assert p["checksum_ok"] and p["ttl"] == 64
    stats.record(p)
    print("[PASS] TCP SYN  :", format_packet(1, datetime.now(), p, 16)[0])

    body = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    tcp = struct.pack("!HHLLBBHHH", 51234, 80, 1001, 1, 5 << 4, 0x18, 65535, 0, 0) + body
    p = parse_ip_packet(_build_ip(6, tcp, "192.168.1.5", "93.184.216.34"))
    assert p["flags"] == "PSH,ACK" and p["data"] == body
    stats.record(p)
    print("[PASS] TCP data :", format_packet(2, datetime.now(), p, 32)[1])

    udp_body = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    udp = struct.pack("!HHHH", 54000, 53, 8 + len(udp_body), 0) + udp_body
    p = parse_ip_packet(_build_ip(17, udp, "192.168.1.5", "8.8.8.8"))
    assert (p["proto"], p["sport"], p["dport"], p["data"]) == ("UDP", 54000, 53, udp_body)
    stats.record(p)
    print("[PASS] UDP/DNS  :", format_packet(3, datetime.now(), p, 8)[0])

    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"abcdefgh"
    p = parse_ip_packet(_build_ip(1, icmp, "10.0.0.1", "10.0.0.2", ttl=128))
    assert p["proto"] == "ICMP" and p["icmp_name"] == "Echo Request" and p["ttl"] == 128
    stats.record(p)
    print("[PASS] ICMP     :", format_packet(4, datetime.now(), p, 0)[0])

    bad = bytearray(_build_ip(17, udp, "1.1.1.1", "2.2.2.2"))
    bad[8] ^= 0xFF                                       # corrupt TTL -> checksum no longer matches
    assert parse_ip_packet(bytes(bad))["checksum_ok"] is False
    print("[PASS] Corrupted IP header detected (bad checksum)")

    for blob, label in [(b"\x45\x00\x00", "short IP header"), (_build_ip(6, b"\x00" * 10, "1.1.1.1", "2.2.2.2"), "short TCP header"),
                        (b"\x60" + b"\x00" * 39, "IPv6 given to IPv4 parser")]:
        try:
            parse_ip_packet(blob)
            raise AssertionError(f"{label}: no error raised")
        except ParseError:
            print(f"[PASS] Rejected malformed input: {label}")

    eth = parse_ethernet(b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00" + b"payload")
    assert eth["ethertype"] == ETH_IPV4 and eth["src_mac"] == "11:22:33:44:55:66"
    print("[PASS] Ethernet header parsed")

    print(stats.summary())
    print("\n=== ALL SELFTESTS PASSED ===")


# --------------------------------------------------------------------------
def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Raw socket packet sniffer (IPv4: TCP/UDP/ICMP)")
    ap.add_argument("--iface", help="Linux interface name (e.g. eth0, wlan0, lo)")
    ap.add_argument("--bind-ip", help="Windows: local IP of the interface to sniff")
    ap.add_argument("--count", type=int, default=0, help="stop after N matching packets")
    ap.add_argument("--duration", type=float, default=0, help="stop after N seconds")
    ap.add_argument("--proto", choices=["all", "tcp", "udp", "icmp"], default="all")
    ap.add_argument("--host", help="only packets to/from this IPv4 address")
    ap.add_argument("--port", type=int, help="only packets using this TCP/UDP port")
    ap.add_argument("--payload", type=int, default=32, help="payload bytes to log per packet (0 = none)")
    ap.add_argument("--log", help="log file path (default: sniffer_log_<timestamp>.txt)")
    ap.add_argument("--quiet", action="store_true", help="don't print packets to the console")
    ap.add_argument("--selftest", action="store_true", help="run parser tests (no privileges needed)")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return
    print("[!] Only capture traffic on networks you own or are authorized to monitor.\n")
    run_capture(args)


if __name__ == "__main__":
    main()
