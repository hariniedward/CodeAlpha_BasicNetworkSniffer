#!/usr/bin/env python3
"""
CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer
Author : Harini E
Purpose: Capture network packets, show source/destination IPs, protocols,
         ports and a safe preview of the payload, and keep a log file.

Use ONLY on networks and devices you own or have permission to monitor.
"""

import argparse
import datetime
import sys
from collections import Counter

from scapy.all import (
    ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw,
    get_if_list, sniff,
)

LOG_FILE = "sniffer_log.txt"
stats = Counter()
packet_no = 0


def payload_preview(pkt, limit=60):
    """Return printable characters of the payload (non-printable shown as '.')."""
    if not pkt.haslayer(Raw):
        return "(no payload)"
    data = bytes(pkt[Raw].load)[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return f"{text}  [{len(pkt[Raw].load)} bytes]"


def describe(pkt):
    """Build a one-packet summary dictionary, or None if we skip it."""
    info = {"src": "?", "dst": "?", "proto": "OTHER", "ports": "", "extra": ""}

    if pkt.haslayer(ARP):
        info.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst, proto="ARP",
                    extra="who-has" if pkt[ARP].op == 1 else "is-at")
        return info

    if pkt.haslayer(IP):
        info["src"], info["dst"] = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info["src"], info["dst"] = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return None

    if pkt.haslayer(TCP):
        info["proto"] = "TCP"
        info["ports"] = f"{pkt[TCP].sport} -> {pkt[TCP].dport}"
        info["extra"] = f"flags={pkt[TCP].flags}"
    elif pkt.haslayer(UDP):
        info["proto"] = "UDP"
        info["ports"] = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            info["proto"] = "DNS"
            info["extra"] = "query=" + pkt[DNSQR].qname.decode(errors="ignore")
    elif pkt.haslayer(ICMP):
        info["proto"] = "ICMP"
        info["extra"] = f"type={pkt[ICMP].type}"
    return info


def handle(pkt):
    global packet_no
    info = describe(pkt)
    if info is None:
        return
    packet_no += 1
    stats[info["proto"]] += 1
    now = datetime.datetime.now().strftime("%H:%M:%S")

    lines = [
        f"[{packet_no}] {now}  {info['proto']}  {info['src']} -> {info['dst']}"
        + (f"  ports {info['ports']}" if info["ports"] else "")
        + (f"  {info['extra']}" if info["extra"] else ""),
        f"     payload: {payload_preview(pkt)}",
    ]
    out = "\n".join(lines)
    print(out)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(out + "\n")


def main():
    ap = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    ap.add_argument("-i", "--iface", help="network interface to sniff on")
    ap.add_argument("-c", "--count", type=int, default=0,
                    help="stop after N packets (0 = until Ctrl+C)")
    ap.add_argument("-f", "--filter", default="",
                    help="BPF filter, e.g. 'tcp', 'udp port 53', 'icmp'")
    ap.add_argument("--list", action="store_true", help="list interfaces and exit")
    args = ap.parse_args()

    if args.list:
        for name in get_if_list():
            print(name)
        return

    print("=== Basic Network Sniffer | Harini E | CodeAlpha Task 1 ===")
    print(f"Interface: {args.iface or 'default'} | Filter: {args.filter or 'none'}")
    print(f"Logging to {LOG_FILE}. Press Ctrl+C to stop.\n")

    try:
        sniff(iface=args.iface, filter=args.filter or None,
              prn=handle, store=False, count=args.count)
    except PermissionError:
        sys.exit("Permission denied. Run the terminal as Administrator (or use sudo).")
    except KeyboardInterrupt:
        pass
    except Exception as e:
        sys.exit(f"Capture error: {e}\nOn Windows, make sure Npcap is installed.")

    print("\n=== Summary ===")
    print(f"Total packets: {packet_no}")
    for proto, n in stats.most_common():
        print(f"  {proto}: {n}")


if __name__ == "__main__":
    main()
