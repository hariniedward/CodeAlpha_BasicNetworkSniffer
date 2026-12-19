<p align="center">
  <img src="banner.svg" alt="Basic Network Sniffer banner" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/CodeAlpha-Cyber%20Security%20Internship-7c4dff?style=for-the-badge" alt="CodeAlpha">
  <img src="https://img.shields.io/badge/Task-1-00e5ff?style=for-the-badge" alt="Task 1">
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Scapy-2.8-orange?style=for-the-badge" alt="Scapy">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey?style=for-the-badge&logo=windows&logoColor=white" alt="Platform">
</p>

<p align="center"><b>A lightweight packet sniffer that shows who is talking to whom on your network, and what they are saying.</b></p>

---

## What it does

Every time your computer sends or receives data, it travels as small **packets**. This tool listens to those packets live and explains each one in plain, readable lines.

| Feature | Details |
|---|---|
| Source and destination | IPv4, IPv6 and ARP addresses |
| Protocols detected | TCP, UDP, ICMP, DNS, ARP |
| Port and flag view | `61955 -> 80  flags=FA` style output |
| Safe payload preview | First 60 bytes, non-printable shown as `.` |
| Smart filters | Use any BPF filter such as `tcp` or `udp port 53` |
| Auto logging | Every packet is saved to `sniffer_log.txt` |
| Live summary | Packet count per protocol when you stop |

## How it works

```
 Network card  -->  Npcap driver  -->  Scapy (sniff)  -->  Decoder  -->  Screen + Log
```

1. **Capture**: Scapy asks Npcap/libpcap for raw packets.
2. **Decode**: each packet is split into layers (IP, then TCP/UDP/ICMP, then payload).
3. **Display**: key fields are printed, and the payload gets a safe preview.
4. **Record**: the same line is written to a log file, then a summary is shown.

## Live demo output

Captured on my own laptop while running `ping -4 google.com`:

```text
=== Basic Network Sniffer | Harini E | CodeAlpha Task 1 ===
Interface: default | Filter: icmp

[1] 09:30:22  ICMP  10.11.194.193 -> 142.251.223.14  type=8
     payload: abcdefghijklmnopqrstuvwabcdefghi  [32 bytes]
[2] 09:30:22  ICMP  142.251.223.14 -> 10.11.194.193  type=0
     payload: abcdefghijklmnopqrstuvwabcdefghi  [32 bytes]

=== Summary ===
Total packets: 8
  ICMP: 8
```

`type=8` is the ping request and `type=0` is Google's reply.

## Quick start

```bash
pip install scapy
python sniffer.py -c 10
```

> **Windows:** install [Npcap](https://npcap.com) first (tick *WinPcap API-compatible mode*) and run the terminal as **Administrator**.
> **Linux:** use `sudo python3 sniffer.py`.

## Commands

| Goal | Command |
|---|---|
| List network interfaces | `python sniffer.py --list` |
| Capture 20 packets | `python sniffer.py -c 20` |
| Only web (TCP) traffic | `python sniffer.py -f "tcp"` |
| Only DNS lookups | `python sniffer.py -f "udp port 53"` |
| Only pings | `python sniffer.py -f "icmp"` |
| Choose an interface | `python sniffer.py -i "<interface name>"` |

## What I learned

- Packets are layered, like envelopes inside envelopes.
- TCP flags (`S`, `SA`, `A`, `FA`) reveal how a connection starts and ends.
- HTTPS and QUIC payloads look like random bytes because they are encrypted, while old protocols leak readable data.
- IPv6 traffic needs its own handling, which is why an `icmp` filter misses IPv6 pings.

## Ethical use

This project is for learning. Capture traffic **only on networks and devices you own or have written permission to monitor.**

---

<p align="center">
  Built by <b>Harini E</b> | CodeAlpha Cyber Security Intern<br>
  <a href="https://github.com/hariniedward">GitHub: hariniedward</a>
</p>
